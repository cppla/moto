package controller

import (
	"context"
	"errors"
	"fmt"
	"moto/config"
	xhttp2 "moto/internal/browserhttp2"
	"moto/utils"
	"net"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"
)

var (
	errConnectProxyProtocolUnavailable = errors.New("CONNECT proxy protocol is unavailable in this build")
	errConnectProxyProtocolCoolingDown = errors.New("CONNECT proxy protocol is cooling down after a transport failure")
	errConnectProxyProtocolCapacity    = errors.New("CONNECT proxy protocol stream capacity is exhausted")
)

const (
	http3FallbackCooldownBase    = 5 * time.Second
	http3FallbackCooldownMax     = time.Minute
	http3DegradedCooldownBase    = time.Minute
	http3DegradedCooldownMax     = 5 * time.Minute
	http3DegradationStrikeWindow = 5 * time.Minute
	http3DegradationPenaltyBase  = time.Second
	http3DegradationPenaltyMax   = 4 * time.Second
	http3BoostCanaryInterval     = 30 * time.Second
)

type connectProxyDialFunc func(context.Context, *config.Target, string) (net.Conn, error)

type connectProxyRuleContextKey struct{}
type http3ManagedProbeContextKey struct{}
type cachedBoostFailoverKey struct{}

type http3FallbackCause uint8

const (
	http3FallbackCauseNone http3FallbackCause = iota
	http3FallbackCauseTransport
	http3FallbackCauseDegradation
)

func withConnectProxyRuleName(ctx context.Context, rule string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if rule == "" {
		return ctx
	}
	return context.WithValue(ctx, connectProxyRuleContextKey{}, rule)
}

func connectProxyRuleNameFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	rule, ok := ctx.Value(connectProxyRuleContextKey{}).(string)
	return rule, ok && rule != ""
}

func withHTTP3ManagedProbe(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, http3ManagedProbeContextKey{}, true)
}

func http3ManagedProbeFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	managed, _ := ctx.Value(http3ManagedProbeContextKey{}).(bool)
	return managed
}

// connectProxyManager owns protocol transports for one routing generation.
// Protocol preference is independent of normal/boost target selection.
type connectProxyManager struct {
	dialers                map[string]connectProxyDialFunc
	h2                     *http2ConnectManager
	h3                     *http3ConnectManager
	h3FallbackMu           sync.Mutex
	h2First                map[http2FirstKey]*http2FirstState
	h3Fallback             map[http3ConnectTransportKey]*http3FallbackState
	h3Epoch                uint64
	h3BoostCanaryEpoch     uint64
	now                    func() time.Time
	cooldownBase           time.Duration
	cooldownMax            time.Duration
	degradedCooldownBase   time.Duration
	degradedCooldownMax    time.Duration
	degradationWindow      time.Duration
	degradationPenaltyBase time.Duration
	degradationPenaltyMax  time.Duration
	h3RuleBreaker          *http3RuleBreaker
	maintenanceCtx         context.Context
	cancelMaintenance      context.CancelFunc
	maintenanceMu          sync.Mutex
	maintenanceWG          sync.WaitGroup
	maintenanceClosed      bool
}

// http3PendingRetry bounds H3 suppression while overlapping H2 results
// are inconclusive. These fields belong to a single endpoint epoch.
type http3PendingRetry struct {
	next         time.Time
	canceled     bool
	retried      bool
	failoverUsed bool
}

type http3FallbackState struct {
	epoch           uint64
	failures        int
	retryAt         time.Time
	probing         bool
	pending         bool
	h3InFlight      int
	fallbackPending int
	fallbackReady   bool
	pendingCause    http3FallbackCause
	cooldownCause   http3FallbackCause
	pendingRetry    http3PendingRetry

	degradationStrikes  int
	lastDegradation     time.Time
	degradationActive   bool
	degradationReason   http3DegradationReason
	degradationRetryAt  time.Time
	degradationNeedsH3  bool
	lastBoostCanary     time.Time
	boostCanaryInFlight bool
	boostCanaryToken    uint64
}

func newConnectProxyManager() *connectProxyManager {
	h2 := newHTTP2ConnectManager(nil)
	h3 := newHTTP3ConnectManager(nil)
	maintenanceCtx, cancelMaintenance := context.WithCancel(context.Background())
	manager := &connectProxyManager{
		h2:                     h2,
		h3:                     h3,
		h3Fallback:             make(map[http3ConnectTransportKey]*http3FallbackState),
		now:                    time.Now,
		cooldownBase:           http3FallbackCooldownBase,
		cooldownMax:            http3FallbackCooldownMax,
		degradedCooldownBase:   http3DegradedCooldownBase,
		degradedCooldownMax:    http3DegradedCooldownMax,
		degradationWindow:      http3DegradationStrikeWindow,
		degradationPenaltyBase: http3DegradationPenaltyBase,
		degradationPenaltyMax:  http3DegradationPenaltyMax,
		maintenanceCtx:         maintenanceCtx,
		cancelMaintenance:      cancelMaintenance,
		dialers: map[string]connectProxyDialFunc{
			config.ConnectProxyH2: h2.dial,
			config.ConnectProxyH3: h3.dial,
		},
	}
	manager.h3RuleBreaker = newHTTP3RuleBreaker(manager.timeNow)
	h3.onDegraded = manager.noteHTTP3Degradation
	h3.onRecovered = manager.noteHTTP3Recovery
	h3.onConnectionDegraded = manager.noteHTTP3RuleDegradation
	h3.onConnectionSample = manager.noteHTTP3RuleSample
	h3.onUDPBlackhole = manager.noteHTTP3UDPBlackhole
	return manager
}

func (manager *connectProxyManager) dial(ctx context.Context, target *config.Target, destination string) (net.Conn, error) {
	return manager.dialForRule(ctx, "", target, destination)
}

// dialForRule is the production entry point. Keeping dial as a rule-less
// wrapper preserves focused transport tests and callers that predate CONNECT
// observability, while runtime traffic always supplies its validated rule name.
func (manager *connectProxyManager) dialForRule(ctx context.Context, rule string, target *config.Target, destination string) (net.Conn, error) {
	if manager == nil || target == nil || target.ConnectProxy == nil {
		return nil, errors.New("CONNECT proxy target is not configured")
	}
	ctx = withConnectProxyRuleName(ctx, rule)
	manager.registerHTTP3RuleTarget(rule, target)
	var failures []error
	var pendingHTTP3Failure error
	var pendingHTTP3ManagedProbe bool
	var pendingHTTP3Token uint64
	var pendingHTTP3FallbackReason string
	var joinedHTTP3PendingToken uint64
	var pendingHTTP3RuleValidationToken uint64
	fallbackReachable := false
	ruleH2Reachable := false
	defer func() {
		if pendingHTTP3Failure != nil {
			manager.observeHTTP3Attempt(
				target,
				pendingHTTP3Token,
				pendingHTTP3ManagedProbe,
				pendingHTTP3Failure,
				ctx.Err(),
				fallbackReachable,
			)
		}
		if joinedHTTP3PendingToken != 0 {
			manager.observeHTTP3PendingFallback(
				target,
				joinedHTTP3PendingToken,
				ctx.Err(),
				fallbackReachable,
			)
		}
		if pendingHTTP3RuleValidationToken != 0 {
			manager.observeHTTP3RuleValidation(
				rule,
				pendingHTTP3RuleValidationToken,
				ctx.Err(),
				ruleH2Reachable,
			)
		}
	}()
	protocols := target.ConnectProxy.Protocols
	order := manager.beginHTTP2First(rule, target)
	if connectResetProbe(ctx) != nil {
		// This exception to target cooldown is valid for one recovered H2
		// connection only. Do not override a newer H3 preference or fall back.
		if order.preferH3 || len(protocols) != 2 || protocols[0] != config.ConnectProxyH2 || protocols[1] != config.ConnectProxyH3 {
			return nil, ErrCircuitOpen
		}
		protocols = protocols[:1]
	} else if order.preferH3 {
		protocols = []string{config.ConnectProxyH3, config.ConnectProxyH2}
	}
	for index, protocol := range protocols {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if protocol == config.ConnectProxyH2 && pendingHTTP3FallbackReason != "" {
			metricConnectProxyFallback(rule, target.Address, pendingHTTP3FallbackReason)
			pendingHTTP3FallbackReason = ""
		}
		// Temporary preference must not turn an H2-first target into a
		// participant in H3-first cooldown or rule recovery.
		useHTTP3Cooldown := !order.preferH3 && protocol == config.ConnectProxyH3 &&
			protocolAppearsAfter(protocols, index, config.ConnectProxyH2)
		var ruleProbeToken uint64
		if useHTTP3Cooldown {
			var ruleAllowed bool
			var ruleProbation bool
			ruleProbeToken, ruleProbation, ruleAllowed = manager.beginHTTP3RuleAttempt(ctx, rule, target)
			if !ruleAllowed {
				if ruleProbeToken != 0 {
					pendingHTTP3RuleValidationToken = ruleProbeToken
				}
				if joinedHTTP3PendingToken == 0 {
					joinedHTTP3PendingToken = manager.joinHTTP3PendingFallback(target)
				}
				metricConnectProxyAttempt(rule, target.Address, protocol, connectProxyAttemptCooldown, 0, false)
				pendingHTTP3FallbackReason = connectProxyFallbackCooldown
				failures = append(failures, fmt.Errorf("%s: %w", protocol, errConnectProxyProtocolCoolingDown))
				continue
			}
			if ruleProbation {
				ctx = withHTTP3RuleProbation(ctx)
			}
		}
		dial := manager.dialers[protocol]
		if dial == nil {
			manager.abortHTTP3RuleProbation(rule, ruleProbeToken, "protocol_unavailable")
			metricConnectProxyAttempt(rule, target.Address, protocol, connectProxyAttemptUnavailable, 0, false)
			if useHTTP3Cooldown {
				pendingHTTP3FallbackReason = connectProxyFallbackUnavailable
			}
			failures = append(failures, fmt.Errorf("%s: %w", protocol, errConnectProxyProtocolUnavailable))
			continue
		}
		var attemptToken uint64
		managedProbe := false
		if useHTTP3Cooldown {
			var allowed bool
			attemptToken, managedProbe, allowed = manager.beginHTTP3Attempt(ctx, target)
			if !allowed {
				manager.abortHTTP3RuleProbation(rule, ruleProbeToken, "target_cooldown")
				// A non-zero token means this request joined an H3 failure
				// window that is still waiting for a useful H2 observation.
				// Its fallback result must participate so an earlier request
				// cannot clear the window while this H2 attempt is in flight.
				joinedHTTP3PendingToken = attemptToken
				metricConnectProxyAttempt(rule, target.Address, protocol, connectProxyAttemptCooldown, 0, false)
				pendingHTTP3FallbackReason = connectProxyFallbackCooldown
				failures = append(failures, fmt.Errorf("%s: %w", protocol, errConnectProxyProtocolCoolingDown))
				continue
			}
		}
		attemptCtx, cancelAttempt := connectProxyAttemptContext(ctx, len(protocols)-index)
		if protocol == config.ConnectProxyH3 && managedProbe {
			attemptCtx = withHTTP3ManagedProbe(attemptCtx)
		}
		setupStarted := time.Now()
		connection, err := dial(attemptCtx, target, destination)
		setupDuration := time.Since(setupStarted)
		cancelAttempt()
		// Only this target's immediate H3 fallback may confirm the H2 reset.
		// Keep the original deadline error for callers and route accounting.
		if timeout, ok := err.(*xhttp2.ConnectTimeout); ok {
			err = timeout.Unwrap()
			if protocol == config.ConnectProxyH2 && index+1 < len(protocols) && protocols[index+1] == config.ConnectProxyH3 {
				ctx = context.WithValue(ctx, connectFallbackKey{}, timeout)
			}
		}
		outcome := connectProxyAttemptOutcome(err)
		metricConnectProxyAttempt(rule, target.Address, protocol, outcome, setupDuration, true)
		order.observe(manager, ctx, protocol, outcome, err)
		if err == nil {
			if protocol == config.ConnectProxyH3 && ruleProbeToken != 0 {
				connection = manager.establishHTTP3RuleProbation(rule, target, ruleProbeToken, connection)
			}
			if protocol == config.ConnectProxyH3 && useHTTP3Cooldown {
				manager.observeHTTP3Attempt(target, attemptToken, managedProbe, nil, ctx.Err(), false)
			}
			if protocol == config.ConnectProxyH2 && (pendingHTTP3Failure != nil || joinedHTTP3PendingToken != 0) {
				fallbackReachable = true
			}
			if protocol == config.ConnectProxyH2 && pendingHTTP3RuleValidationToken != 0 {
				ruleH2Reachable = true
			}
			return observeConnectProxyTunnel(connection, rule, target.Address, protocol), nil
		}
		failures = append(failures, fmt.Errorf("%s CONNECT: %w", protocol, err))
		var statusErr *connectProxyStatusError
		if errors.As(err, &statusErr) {
			h2FallbackReachable := protocol == config.ConnectProxyH2 &&
				connectProxyStatusProvesFallbackReachable(statusErr.statusCode)
			if h2FallbackReachable && pendingHTTP3RuleValidationToken != 0 {
				ruleH2Reachable = true
			}
			if protocol == config.ConnectProxyH3 {
				manager.failHTTP3RuleProbation(rule, ruleProbeToken, connectProxyAttemptOutcome(err))
			}
			if h2FallbackReachable && (pendingHTTP3Failure != nil || joinedHTTP3PendingToken != 0) {
				// Route-neutral H2 responses prove that the fallback path reached a
				// usable forward-proxy handler. Auth, rate-limit, protocol-capability,
				// and unknown responses must not suppress H3 in favor of a fallback
				// that is already known to reject the tunnel contract.
				fallbackReachable = true
			}
			if connectProxyStatusAllowsProtocolFallback(statusErr.statusCode) && index+1 < len(protocols) {
				if protocol == config.ConnectProxyH3 {
					pendingHTTP3FallbackReason = connectProxyStatusFallbackReason(statusErr.statusCode)
					if useHTTP3Cooldown {
						pendingHTTP3Failure = err
						pendingHTTP3Token = attemptToken
						pendingHTTP3ManagedProbe = managedProbe
						manager.markHTTP3FailurePending(target, attemptToken)
					}
				}
				continue
			}
			if protocol == config.ConnectProxyH3 && useHTTP3Cooldown {
				manager.observeHTTP3Attempt(target, attemptToken, managedProbe, err, ctx.Err(), false)
			}
			// Other concrete HTTP responses prove that this transport reached the
			// proxy. Retrying them over another protocol could duplicate or bypass
			// auth, ACL, and rate-limit decisions.
			return nil, errors.Join(failures...)
		}
		if order.preferH3 && protocol == config.ConnectProxyH3 {
			pendingHTTP3FallbackReason = connectProxyFallbackReason(err)
			continue
		}
		if protocol == config.ConnectProxyH3 && useHTTP3Cooldown &&
			errors.Is(err, errConnectProxyProtocolCapacity) {
			manager.abortHTTP3RuleProbation(rule, ruleProbeToken, "capacity")
			// Local pool saturation says nothing about UDP or proxy health.
			// Release this admitted H3 state participant and use H2 without
			// activating endpoint-wide failure cooldown.
			pendingHTTP3FallbackReason = connectProxyFallbackCapacity
			manager.abandonHTTP3Attempt(target, attemptToken)
			continue
		}
		if protocol == config.ConnectProxyH3 {
			if errors.Is(err, context.Canceled) {
				manager.abortHTTP3RuleProbation(rule, ruleProbeToken, "canceled")
				if useHTTP3Cooldown && ctx.Err() == context.Canceled {
					// A racing loser is not a failed half-open probe. A sibling
					// may already have confirmed H2 while this dial was in flight.
					manager.abandonHTTP3Attempt(target, attemptToken)
					return nil, ctx.Err()
				}
			} else {
				manager.failHTTP3RuleProbation(rule, ruleProbeToken, connectProxyAttemptOutcome(err))
			}
		}
		if protocol == config.ConnectProxyH3 && useHTTP3Cooldown {
			pendingHTTP3FallbackReason = connectProxyFallbackReason(err)
			pendingHTTP3Failure = err
			pendingHTTP3Token = attemptToken
			pendingHTTP3ManagedProbe = managedProbe
			manager.markHTTP3FailurePending(target, attemptToken)
		}
	}
	if len(failures) == 0 {
		return nil, errors.New("CONNECT proxy has no protocols")
	}
	joined := errors.Join(failures...)
	if timeout := connectFallbackFromContext(ctx); timeout != nil && len(failures) == 2 && connectProxyOnlyCause(joined, context.DeadlineExceeded) {
		if progress := timeout.ResetProgress(); progress != nil {
			return nil, &connectResetTimeout{error: joined, progress: progress}
		}
	}
	return nil, joined
}

func connectProxyAttemptOutcome(err error) string {
	if err == nil {
		return connectProxyAttemptSuccess
	}
	var statusErr *connectProxyStatusError
	if errors.As(err, &statusErr) {
		switch class := connectProxyStatusFailureClass(statusErr); class {
		case connectProxyFailureStatusUnknown:
			return connectProxyAttemptStatusError
		default:
			return string(class)
		}
	}
	if errors.Is(err, errConnectProxyProtocolCapacity) {
		return connectProxyAttemptCapacity
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return connectProxyAttemptTimeout
	}
	if errors.Is(err, context.Canceled) {
		return connectProxyAttemptCanceled
	}
	return connectProxyAttemptTransportError
}

func connectProxyFallbackReason(err error) string {
	if errors.Is(err, errConnectProxyProtocolCapacity) {
		return connectProxyFallbackCapacity
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return connectProxyFallbackTimeout
	}
	if errors.Is(err, context.Canceled) {
		return connectProxyFallbackCanceled
	}
	return connectProxyFallbackTransportError
}

func connectProxyStatusFallbackReason(statusCode int) string {
	switch statusCode {
	case http.StatusMethodNotAllowed:
		return connectProxyFallbackStatus405
	case http.StatusNotImplemented:
		return connectProxyFallbackStatus501
	case http.StatusHTTPVersionNotSupported:
		return connectProxyFallbackStatus505
	default:
		return connectProxyFallbackTransportError
	}
}

func protocolAppearsAfter(protocols []string, index int, want string) bool {
	for next := index + 1; next < len(protocols); next++ {
		if protocols[next] == want {
			return true
		}
	}
	return false
}

func (manager *connectProxyManager) beginHTTP3Attempt(ctx context.Context, target *config.Target) (token uint64, managedProbe, allowed bool) {
	if manager == nil || target == nil || target.ConnectProxy == nil {
		return 0, false, false
	}
	key := http3ConnectKey(target)
	now := manager.timeNow()
	manager.h3FallbackMu.Lock()
	if manager.h3Fallback == nil {
		manager.h3Fallback = make(map[http3ConnectTransportKey]*http3FallbackState)
	}
	state := manager.h3Fallback[key]
	if state == nil {
		token = manager.nextHTTP3EpochLocked()
		manager.h3Fallback[key] = &http3FallbackState{epoch: token, h3InFlight: 1}
		manager.h3FallbackMu.Unlock()
		return token, false, true
	}
	if state.pending {
		if state.admitPendingRetryLocked(ctx, now, manager.http3Cooldown(1)) {
			// Keep the epoch so a late H2 success still counts if H3 fails.
			state.h3InFlight++
			token, managedProbe = state.epoch, state.failures > 0
			manager.h3FallbackMu.Unlock()
			return token, managedProbe, true
		}
		// This request will skip H3 and try H2. Keep the pending epoch
		// alive until that fallback finishes; a successful sibling can
		// then commit cooldown even if the original fallback fails first.
		manager.addHTTP3FallbackLocked(state)
		token = state.epoch
		manager.h3FallbackMu.Unlock()
		return token, false, false
	}
	if state.failures == 0 && state.degradationActive && state.degradationStrikes >= 2 &&
		!state.degradationNeedsH3 && !state.degradationRetryAt.IsZero() && !now.Before(state.degradationRetryAt) {
		manager.startHTTP3DegradationFallbackLocked(state)
		manager.addHTTP3FallbackLocked(state)
		token = state.epoch
		manager.h3FallbackMu.Unlock()
		return token, false, false
	}
	if state.failures == 0 {
		token = state.epoch
		state.h3InFlight++
		manager.h3FallbackMu.Unlock()
		return token, false, true
	}
	if state.probing {
		// A half-open H3 probe is already deciding this epoch. Let this
		// request use H2 immediately, but retain its result so a successful
		// fallback can be committed if the probe later fails.
		manager.addHTTP3FallbackLocked(state)
		token = state.epoch
		manager.h3FallbackMu.Unlock()
		return token, false, false
	}
	if now.Before(state.retryAt) {
		manager.h3FallbackMu.Unlock()
		return 0, false, false
	}
	// Admit one half-open probe. Concurrent requests use the configured H2
	// fallback immediately instead of repeating a slow QUIC handshake.
	state.clearAttemptsLocked()
	state.probing = true
	state.epoch = manager.nextHTTP3EpochLocked()
	state.h3InFlight = 1
	token = state.epoch
	manager.h3FallbackMu.Unlock()
	return token, true, true
}

// Overlapping H2 attempts can keep fallbackPending positive indefinitely.
// Admit one periodic retry on a real request. A hard cached-route failure
// after a canceled fallback gets one additional chance per pending window,
// even if a previous retry is still dialing. Never overlap a cold start or
// a half-open probe, or override confirmed H2 reachability.
func (state *http3FallbackState) admitPendingRetryLocked(ctx context.Context, now time.Time, interval time.Duration) bool {
	retry := &state.pendingRetry
	if retry.next.IsZero() || state.fallbackReady {
		return false
	}
	due := state.h3InFlight == 0 && !now.Before(retry.next)
	failover := retry.canceled && !retry.failoverUsed && state.failures == 0 &&
		state.pendingCause == http3FallbackCauseTransport &&
		(state.h3InFlight == 0 || state.h3InFlight == 1 && retry.retried) &&
		ctx != nil && ctx.Value(cachedBoostFailoverKey{}) == true
	if !due && !failover {
		return false
	}
	retry.next = now.Add(interval)
	retry.retried = true
	if failover {
		retry.failoverUsed = true
	}
	return true
}

// Start the retry interval on the first H2 fallback. Degradation can be
// reported long before the next real request.
func (manager *connectProxyManager) addHTTP3FallbackLocked(state *http3FallbackState) {
	if state.pendingRetry.next.IsZero() {
		state.pendingRetry.next = manager.timeNow().Add(manager.http3Cooldown(1))
	}
	state.fallbackPending++
}

// joinHTTP3PendingFallback lets a rule-level H2 bypass participate in an
// endpoint-level fallback window without admitting or fabricating an H3
// attempt. This prevents the broader rule breaker from starving the existing
// target policy of the H2 reachability evidence it needs to settle its state.
func (manager *connectProxyManager) joinHTTP3PendingFallback(target *config.Target) uint64 {
	if manager == nil || target == nil || target.ConnectProxy == nil {
		return 0
	}
	key := http3ConnectKey(target)
	manager.h3FallbackMu.Lock()
	defer manager.h3FallbackMu.Unlock()
	state := manager.h3Fallback[key]
	if state == nil || !state.pending && !state.probing {
		return 0
	}
	manager.addHTTP3FallbackLocked(state)
	return state.epoch
}

func (manager *connectProxyManager) observeHTTP3PendingFallback(
	target *config.Target,
	token uint64,
	parentErr error,
	fallbackReachable bool,
) {
	// A cooldown-skipped request did not make its own H3 attempt, but it joined
	// an existing pending failure window in beginHTTP3Attempt. Use a transport
	// sentinel so observeHTTP3Attempt resolves only that fallback participation
	// and never treats the skip as proof that H3 itself recovered.
	manager.observeHTTP3Attempt(
		target,
		token,
		false,
		errConnectProxyProtocolCoolingDown,
		parentErr,
		fallbackReachable,
	)
}

func (manager *connectProxyManager) nextHTTP3EpochLocked() uint64 {
	manager.h3Epoch++
	if manager.h3Epoch == 0 {
		manager.h3Epoch++
	}
	return manager.h3Epoch
}

func (manager *connectProxyManager) markHTTP3FailurePending(target *config.Target, token uint64) {
	if manager == nil || target == nil || target.ConnectProxy == nil {
		return
	}
	key := http3ConnectKey(target)
	manager.h3FallbackMu.Lock()
	defer manager.h3FallbackMu.Unlock()
	state := manager.h3Fallback[key]
	if state == nil || state.epoch != token {
		return
	}
	if state.h3InFlight <= 0 {
		return
	}
	state.h3InFlight--
	state.pending = true
	manager.addHTTP3FallbackLocked(state)
	if state.probing && state.cooldownCause != http3FallbackCauseNone {
		state.pendingCause = state.cooldownCause
	} else if state.pendingCause == http3FallbackCauseNone {
		state.pendingCause = http3FallbackCauseTransport
	}
	state.probing = false
	manager.resolveHTTP3FailureWindowLocked(state)
}

func (state *http3FallbackState) clearAttemptsLocked() {
	state.pending = false
	state.probing = false
	state.h3InFlight = 0
	state.fallbackPending = 0
	state.fallbackReady = false
	state.pendingRetry = http3PendingRetry{}
	state.pendingCause = http3FallbackCauseNone
}

func (manager *connectProxyManager) abandonHTTP3Attempt(target *config.Target, token uint64) {
	if manager == nil || target == nil || target.ConnectProxy == nil {
		return
	}
	key := http3ConnectKey(target)
	manager.h3FallbackMu.Lock()
	defer manager.h3FallbackMu.Unlock()
	state := manager.h3Fallback[key]
	if state == nil || state.epoch != token || state.h3InFlight <= 0 {
		return
	}
	state.h3InFlight--
	if state.probing {
		// Capacity rejection or parent cancellation supplied no evidence of
		// a failed probe. Invalidate this epoch and its H2-only observers
		// without changing the existing network-failure backoff.
		state.clearAttemptsLocked()
		state.epoch = manager.nextHTTP3EpochLocked()
		return
	}
	manager.resolveHTTP3FailureWindowLocked(state)
}

func (manager *connectProxyManager) observeHTTP3Attempt(
	target *config.Target,
	token uint64,
	managedProbe bool,
	attemptErr error,
	parentErr error,
	fallbackReachable bool,
) {
	if manager == nil || target == nil || target.ConnectProxy == nil {
		return
	}
	key := http3ConnectKey(target)
	manager.h3FallbackMu.Lock()
	defer manager.h3FallbackMu.Unlock()
	if manager.h3Fallback == nil {
		manager.h3Fallback = make(map[http3ConnectTransportKey]*http3FallbackState)
	}

	state := manager.h3Fallback[key]
	if state == nil || state.epoch != token {
		return
	}
	// Any HTTP response proves that the H3 path is usable, even when the status
	// itself rejects authentication or the destination. A successful stream does
	// the same and resets exponential backoff.
	var statusErr *connectProxyStatusError
	if attemptErr == nil || (errors.As(attemptErr, &statusErr) &&
		!connectProxyStatusAllowsProtocolFallback(statusErr.statusCode)) {
		manager.resetHTTP3FallbackStateLocked(state, managedProbe)
		return
	}
	if state.fallbackPending <= 0 {
		return
	}
	state.fallbackPending--
	if parentErr == nil && fallbackReachable {
		// Record H2 reachability, but wait for every H3 attempt in this epoch.
		// A concrete H2 error status is sufficient: it proves the fallback path
		// works even though the requested destination did not get a tunnel.
		// Any later H3 success wins and resets the path instead of making the
		// outcome depend on goroutine completion order.
		state.fallbackReady = true
	} else if state.pending && parentErr == context.Canceled {
		state.pendingRetry.canceled = true
	}
	manager.resolveHTTP3FailureWindowLocked(state)
}

func (manager *connectProxyManager) resolveHTTP3FailureWindowLocked(state *http3FallbackState) {
	if state == nil || state.h3InFlight > 0 {
		return
	}
	if state.fallbackReady {
		manager.commitHTTP3CooldownLocked(state)
		return
	}
	if state.fallbackPending > 0 {
		return
	}
	// Failed/canceled H2 attempts say nothing useful enough to suppress H3.
	// Preserve the existing failure count after a failed half-open probe, but
	// expire this epoch so the next request may probe again immediately.
	if state.pendingCause == http3FallbackCauseDegradation {
		delay := manager.cooldownBase
		if delay <= 0 {
			delay = http3FallbackCooldownBase
		}
		// With sparse traffic every arrival can be past this deadline.
		// Give H3 a chance to respond before forcing another H2 check.
		state.degradationNeedsH3 = true
		state.degradationRetryAt = manager.timeNow().Add(delay)
	}
	state.clearAttemptsLocked()
	state.epoch = manager.nextHTTP3EpochLocked()
}

func (manager *connectProxyManager) commitHTTP3CooldownLocked(state *http3FallbackState) {
	if state == nil {
		return
	}
	cause := state.pendingCause
	if cause == http3FallbackCauseNone {
		cause = state.cooldownCause
	}
	if cause == http3FallbackCauseNone {
		cause = http3FallbackCauseTransport
	}
	state.clearAttemptsLocked()
	state.cooldownCause = cause
	state.degradationRetryAt = time.Time{}
	state.degradationNeedsH3 = false
	state.failures++
	state.retryAt = manager.timeNow().Add(manager.http3CooldownForCause(cause, state.failures))
	state.epoch = manager.nextHTTP3EpochLocked()
}

func (manager *connectProxyManager) resetHTTP3FallbackStateLocked(state *http3FallbackState, resetDegradation bool) {
	if state == nil {
		return
	}
	state.failures = 0
	state.degradationNeedsH3 = false
	state.clearAttemptsLocked()
	state.cooldownCause = http3FallbackCauseNone
	state.retryAt = time.Time{}
	if resetDegradation {
		state.degradationStrikes = 0
		state.lastDegradation = time.Time{}
		state.degradationActive = false
		state.degradationReason = http3DegradationReasonNone
		state.degradationRetryAt = time.Time{}
		state.lastBoostCanary = time.Time{}
		state.boostCanaryInFlight = false
		state.boostCanaryToken = 0
	}
	state.epoch = manager.nextHTTP3EpochLocked()
}

func (manager *connectProxyManager) startHTTP3DegradationFallbackLocked(state *http3FallbackState) {
	if state == nil {
		return
	}
	state.epoch = manager.nextHTTP3EpochLocked()
	state.clearAttemptsLocked()
	state.pending = true
	state.pendingCause = http3FallbackCauseDegradation
	state.degradationRetryAt = time.Time{}
}

func (manager *connectProxyManager) noteHTTP3Degradation(key http3ConnectTransportKey, reason http3DegradationReason) {
	if manager == nil {
		return
	}
	now := manager.timeNow()
	activatedFallback := false
	strikes := 0
	manager.h3FallbackMu.Lock()
	defer func() {
		manager.h3FallbackMu.Unlock()
		if activatedFallback {
			utils.Logger.Warn("HTTP/3 短时间内连续退化，进入恢复评估窗口",
				zap.String("targetAddr", key.address),
				zap.Int("degradationStrikes", strikes),
				zap.String("reason", string(reason)))
		}
	}()
	if manager.h3Fallback == nil {
		manager.h3Fallback = make(map[http3ConnectTransportKey]*http3FallbackState)
	}
	state := manager.h3Fallback[key]
	if state == nil {
		state = &http3FallbackState{epoch: manager.nextHTTP3EpochLocked()}
		manager.h3Fallback[key] = state
	}
	window := manager.degradationWindow
	if window <= 0 {
		window = http3DegradationStrikeWindow
	}
	if !state.lastDegradation.IsZero() && now.Sub(state.lastDegradation) > window {
		state.degradationStrikes = 0
	}
	if state.degradationActive {
		return
	}
	state.degradationActive = true
	state.degradationReason = reason
	state.lastDegradation = now
	if state.degradationStrikes < 8 {
		state.degradationStrikes++
	}
	if state.degradationStrikes < 2 || state.pending || state.probing ||
		state.failures > 0 && now.Before(state.retryAt) {
		return
	}
	manager.startHTTP3DegradationFallbackLocked(state)
	activatedFallback = true
	strikes = state.degradationStrikes
}

// noteHTTP3Recovery clears the active routing penalty after a replacement QUIC
// connection is promoted or a degraded serving connection physically redials.
// The recent strike is intentionally retained: a second independent QUIC
// session degrading inside the window is what activates H2 cooldown.
func (manager *connectProxyManager) noteHTTP3Recovery(key http3ConnectTransportKey) {
	if manager == nil {
		return
	}
	manager.h3FallbackMu.Lock()
	state := manager.h3Fallback[key]
	if state != nil {
		state.degradationActive = false
		state.degradationNeedsH3 = false
		state.degradationReason = http3DegradationReasonNone
		state.lastBoostCanary = time.Time{}
		state.boostCanaryInFlight = false
		state.boostCanaryToken = 0
	}
	manager.h3FallbackMu.Unlock()
}

func targetUsesHTTP3First(target *config.Target) bool {
	return target != nil && target.ConnectProxy != nil && len(target.ConnectProxy.Protocols) > 0 &&
		target.ConnectProxy.Protocols[0] == config.ConnectProxyH3
}

// http3RoutePenalty is a protocol-only Boost signal. It never mutates the
// target-wide circuit breaker, so a slow H3 path cannot suppress healthy H2.
func (manager *connectProxyManager) http3RoutePenalty(rule *config.Rule, target *config.Target, now time.Time) time.Duration {
	if manager == nil || !targetUsesHTTP3First(target) {
		return 0
	}
	if rule != nil && manager.h3RuleBreaker != nil {
		// Keep H2 available when no mixed target can claim probation. The
		// cache check separately forces a fresh selection for a due probe.
		if manager.h3RuleBreaker.recoveryProbeDue(rule.Name, now) {
			return http3DegradationPenaltyBase
		}
		if manager.h3RuleBreaker.restrictsOrdinaryH3(rule.Name, now) {
			if targetUsesMixedHTTP3First(target) {
				// dialForRule will use H2 for ordinary siblings while evaluation,
				// cooldown, or probation owns the rule.
				return 0
			}
			// Prefer H2 when available, but keep H3-only as a last resort.
			return http3DegradationPenaltyBase
		}
	}
	key := http3ConnectKey(target)
	mixedFallback := protocolAppearsAfter(target.ConnectProxy.Protocols, 0, config.ConnectProxyH2)
	manager.h3FallbackMu.Lock()
	defer manager.h3FallbackMu.Unlock()
	state := manager.h3Fallback[key]
	if state == nil {
		return 0
	}
	window := manager.degradationWindow
	if window <= 0 {
		window = http3DegradationStrikeWindow
	}
	if !state.degradationActive && !state.lastDegradation.IsZero() && now.Sub(state.lastDegradation) > window {
		state.degradationStrikes = 0
		state.lastDegradation = time.Time{}
	}
	if !state.degradationActive {
		return 0
	}
	// A mixed target already using H2 remains a healthy Boost candidate. Once a
	// validation retry is due, also admit the target so beginHTTP3Attempt can run
	// the H2 check rather than leaving the endpoint permanently unprobed.
	if mixedFallback && (state.pending || state.probing || state.failures > 0 ||
		!state.degradationRetryAt.IsZero() && !now.Before(state.degradationRetryAt)) {
		return 0
	}
	return manager.http3DegradationPenaltyLocked(state)
}

func (state *http3FallbackState) boostCanaryLimited(now time.Time) bool {
	return state != nil && (state.boostCanaryInFlight ||
		!state.lastBoostCanary.IsZero() && now.Sub(state.lastBoostCanary) < http3BoostCanaryInterval)
}

// A rate-limited H3 canary must not take the rule's only recovery
// slot from another target that can probe now.
func (manager *connectProxyManager) http3BoostCanaryLimited(target *config.Target, now time.Time) bool {
	if manager == nil {
		return false
	}
	manager.h3FallbackMu.Lock()
	defer manager.h3FallbackMu.Unlock()
	return manager.h3Fallback[http3ConnectKey(target)].boostCanaryLimited(now)
}

// claimHTTP3BoostProbe reserves one real Boost request for a lazy H3 rotation
// candidate. The reservation is target-wide and rate-limited, so concurrent
// selectors keep preferring healthy alternatives while a single canary gets a
// chance to promote the replacement connection. The H3 transport itself also
// enforces one warming canary in flight.
func (manager *connectProxyManager) claimHTTP3BoostProbe(rule *config.Rule, target *config.Target, now time.Time) (uint64, bool) {
	if manager == nil || !targetUsesHTTP3First(target) {
		return 0, false
	}
	// A warming H3-only canary would monopolize the decision while a
	// mixed route can serve H2 or owns the rule's recovery probe. Without
	// a canary lease the ordinary selector can still use H3 as a last resort.
	if rule != nil && manager.h3RuleBreaker != nil && targetUsesOnlyHTTP3(target) &&
		manager.h3RuleBreaker.restrictsOrdinaryH3(rule.Name, now) {
		return 0, false
	}
	if rule != nil && manager.h3RuleBreaker != nil && targetUsesMixedHTTP3First(target) {
		key := http3ConnectKey(target)
		if token, claimed := manager.h3RuleBreaker.claimRecoveryRouteProbe(rule.Name, key, now); claimed {
			return token, true
		}
		if manager.h3RuleBreaker.bypassing(rule.Name) {
			return 0, false
		}
	}
	key := http3ConnectKey(target)
	manager.h3FallbackMu.Lock()
	defer manager.h3FallbackMu.Unlock()
	state := manager.h3Fallback[key]
	if state == nil || !state.degradationActive {
		return 0, false
	}
	// Mixed-protocol cooldown and half-open recovery already have their own
	// singleflight policy. This canary is only for the pre-cooldown smooth H3
	// replacement that would otherwise be starved by its Boost penalty.
	if protocolAppearsAfter(target.ConnectProxy.Protocols, 0, config.ConnectProxyH2) &&
		(state.pending || state.probing || state.failures > 0) {
		return 0, false
	}
	if state.boostCanaryLimited(now) {
		return 0, false
	}
	manager.h3BoostCanaryEpoch++
	if manager.h3BoostCanaryEpoch == 0 {
		manager.h3BoostCanaryEpoch++
	}
	token := manager.h3BoostCanaryEpoch
	state.lastBoostCanary = now
	state.boostCanaryInFlight = true
	state.boostCanaryToken = token
	return token, true
}

func (manager *connectProxyManager) releaseHTTP3BoostProbe(rule *config.Rule, target *config.Target, token uint64) {
	if manager == nil || target == nil || target.ConnectProxy == nil || token == 0 {
		return
	}
	if token&http3RuleRouteProbeTokenMask != 0 {
		if rule != nil && manager.h3RuleBreaker != nil {
			manager.h3RuleBreaker.releaseRecoveryRouteProbe(rule.Name, token)
		}
		return
	}
	key := http3ConnectKey(target)
	manager.h3FallbackMu.Lock()
	defer manager.h3FallbackMu.Unlock()
	state := manager.h3Fallback[key]
	if state == nil || !state.boostCanaryInFlight || state.boostCanaryToken != token {
		return
	}
	state.boostCanaryInFlight = false
	state.boostCanaryToken = 0
}

func (manager *connectProxyManager) http3DegradationPenaltyLocked(state *http3FallbackState) time.Duration {
	if manager == nil || state == nil || !state.degradationActive {
		return 0
	}
	base := manager.degradationPenaltyBase
	if base <= 0 {
		base = http3DegradationPenaltyBase
	}
	maximum := manager.degradationPenaltyMax
	if maximum <= 0 {
		maximum = http3DegradationPenaltyMax
	}
	penalty := base
	for strike := 1; strike < state.degradationStrikes && penalty < maximum; strike++ {
		if penalty > maximum/2 {
			return maximum
		}
		penalty *= 2
	}
	if penalty > maximum {
		return maximum
	}
	return penalty
}

func (manager *connectProxyManager) timeNow() time.Time {
	if manager != nil && manager.now != nil {
		return manager.now()
	}
	return time.Now()
}

func (manager *connectProxyManager) http3Cooldown(failures int) time.Duration {
	base := manager.cooldownBase
	if base <= 0 {
		base = http3FallbackCooldownBase
	}
	maximum := manager.cooldownMax
	if maximum <= 0 {
		maximum = http3FallbackCooldownMax
	}
	delay := base
	for count := 1; count < failures && delay < maximum; count++ {
		if delay > maximum/2 {
			return maximum
		}
		delay *= 2
	}
	if delay > maximum {
		return maximum
	}
	return delay
}

func (manager *connectProxyManager) http3CooldownForCause(cause http3FallbackCause, failures int) time.Duration {
	if cause != http3FallbackCauseDegradation {
		return manager.http3Cooldown(failures)
	}
	base := manager.degradedCooldownBase
	if base <= 0 {
		base = http3DegradedCooldownBase
	}
	maximum := manager.degradedCooldownMax
	if maximum <= 0 {
		maximum = http3DegradedCooldownMax
	}
	delay := base
	for count := 1; count < failures && delay < maximum; count++ {
		if delay > maximum/2 {
			return maximum
		}
		delay *= 2
	}
	if delay > maximum {
		return maximum
	}
	return delay
}

// connectProxyAttemptContext reserves part of an overall decision deadline for
// every remaining protocol. Without this split, an unavailable UDP path could
// consume the entire rule timeout and prevent the configured H2 fallback.
func connectProxyAttemptContext(parent context.Context, remainingProtocols int) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	if remainingProtocols <= 1 {
		return context.WithCancel(parent)
	}
	if deadline, ok := parent.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining > 0 {
			return context.WithTimeout(parent, remaining/time.Duration(remainingProtocols))
		}
		return context.WithCancel(parent)
	}
	return context.WithTimeout(parent, dialTimeout/time.Duration(remainingProtocols))
}

func (manager *connectProxyManager) close() {
	manager.stopMaintenance()
	if manager != nil && manager.h2 != nil {
		manager.h2.closeIdle()
	}
	if manager != nil && manager.h3 != nil {
		// The last generation lease can be released just after a clean
		// CONNECT close. Join its bounded upload and FIN drains before
		// shutting down the pool, which cancels them immediately.
		manager.h3.drains.Wait()
		manager.h3.close()
	}
}

func (manager *connectProxyManager) retire() {
	manager.stopMaintenance()
	if manager != nil && manager.h2 != nil {
		manager.h2.retire()
	}
	if manager != nil && manager.h3 != nil {
		manager.h3.retire()
	}
}

// connectProxyErrorIsRouteNeutral reports failures that came from an HTTP
// response or local protocol availability rather than from reaching the proxy
// endpoint. A requested destination can be denied, unresolved, or down without
// proving that the shared proxy route is unhealthy for subsequent clients.
func connectProxyErrorIsRouteNeutral(err error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		// Fallback errors are ordered. If the final protocol reached the proxy
		// and got an HTTP response, that response is the strongest observation
		// for composite route health and supersedes an earlier H3 transport
		// failure. Explicit 403/502/503/504 responses therefore prove
		// reachability and stay neutral, while auth and rate-limit responses keep
		// their separate failure policy.
		var finalStatus *connectProxyStatusError
		if errors.As(children[len(children)-1], &finalStatus) {
			return connectProxyStatusIsRouteNeutral(finalStatus.statusCode)
		}
		// Only the deadline paired with a local capacity observation
		// belongs to that observation. A separate protocol's dial error
		// still describes the route, even if the first pool was full.
		if len(children) == 2 && children[0] == errConnectProxyProtocolCapacity && children[1] == context.DeadlineExceeded {
			return true
		}
		for _, child := range children {
			if !connectProxyErrorIsRouteNeutral(child) {
				return false
			}
		}
		return true
	}
	if wrapped := errors.Unwrap(err); wrapped != nil {
		return connectProxyErrorIsRouteNeutral(wrapped)
	}
	var statusErr *connectProxyStatusError
	if errors.As(err, &statusErr) {
		return connectProxyStatusIsRouteNeutral(statusErr.statusCode)
	}
	return err == errConnectProxyProtocolUnavailable || err == errConnectProxyProtocolCoolingDown ||
		err == errConnectProxyProtocolCapacity
}

// A concrete 403/502/503/504 CONNECT response proves that the configured proxy
// route is reachable, even though the requested tunnel failed. Moto does not
// inspect vendor-specific headers or response bodies, so every 503 receives the
// same reachability treatment regardless of its upstream-specific cause.
func connectProxyStatusIsRouteNeutral(statusCode int) bool {
	switch statusCode {
	case http.StatusForbidden, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		// Unknown HTTP responses default to a proxy-route failure. The SOCKS
		// destination is already strictly validated, so statuses such as 400,
		// 404, 408, 426, 431, and unexpected 5xx responses more strongly imply
		// a wrong endpoint, missing forward-proxy handler, or broken proxy.
		return false
	}
}

// connectProxyStatusProvesFallbackReachable is deliberately narrower than
// "received an HTTP response". A fallback is safe to commit only when the
// response follows the project's route-neutral CONNECT semantics. In
// particular, 401/407 and 405/501/505 prove that this H2 path cannot currently
// carry the configured tunnel and therefore must leave H3 fail-open.
func connectProxyStatusProvesFallbackReachable(statusCode int) bool {
	return connectProxyStatusIsRouteNeutral(statusCode)
}

// These statuses explicitly say that this HTTP version or handler cannot
// provide CONNECT. They are safe protocol-capability fallbacks, unlike auth,
// ACL, rate-limit, or ambiguous probe-resistance responses.
func connectProxyStatusAllowsProtocolFallback(statusCode int) bool {
	switch statusCode {
	case http.StatusMethodNotAllowed, http.StatusNotImplemented, http.StatusHTTPVersionNotSupported:
		return true
	default:
		return false
	}
}

func connectProxyRouteObservationError(err error) error {
	if connectProxyErrorIsRouteNeutral(err) {
		// Neither local pool saturation nor waiting for a previous setup
		// to finish proves reachability. Release the half-open permit
		// without clearing failures unless a fallback actually responded.
		if errors.Is(err, errConnectProxyProtocolCapacity) {
			status := connectProxyFinalStatusError(err)
			if status == nil || !connectProxyStatusIsRouteNeutral(status.statusCode) {
				return context.Canceled
			}
		}
		return errRouteReachable
	}
	h2, h3 := connectProxySetupFailureGroups(err)
	if h2 != nil {
		return &routeFailureObservation{cause: err, group: h2, partner: h3}
	}
	if h3 != nil {
		return &routeFailureObservation{cause: err, group: h3}
	}
	return err
}

// Return at most one physical setup identity per protocol. Any independent
// CONNECT failure, or two distinct setups of the same protocol, makes the
// result ineligible for deduplication.
func connectProxySetupFailureGroups(err error) (h2, h3 *routeFailureGroup) {
	if err == nil || connectProxyErrorIsRouteNeutral(err) {
		return nil, nil
	}
	switch e := err.(type) {
	case *http2SetupError:
		if e != nil {
			h2 = e.group
		}
	case *http3SetupError:
		if e != nil {
			h3 = e.group
		}
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			if child == nil || connectProxyErrorIsRouteNeutral(child) {
				continue
			}
			childH2, childH3 := connectProxySetupFailureGroups(child)
			if childH2 == nil && childH3 == nil {
				return nil, nil
			}
			if childH2 != nil {
				if h2 != nil && h2 != childH2 {
					return nil, nil
				}
				h2 = childH2
			}
			if childH3 != nil {
				if h3 != nil && h3 != childH3 {
					return nil, nil
				}
				h3 = childH3
			}
		}
	default:
		return connectProxySetupFailureGroups(errors.Unwrap(err))
	}
	return h2, h3
}

func (runtime *routingRuntime) dialRouteTarget(ctx context.Context, rule *config.Rule, address string) (net.Conn, error) {
	if rule == nil || !config.IsConnectProtocol(rule.Protocol) {
		return DialFastContext(ctx, address)
	}
	destination, ok := connectDestinationFromContext(ctx)
	if !ok {
		return nil, errors.New("CONNECT destination is missing")
	}
	for _, target := range rule.Targets {
		if target != nil && target.Address == address {
			return runtime.connectProxy.dialForRule(ctx, rule.Name, target, destination)
		}
	}
	return nil, fmt.Errorf("CONNECT proxy target %q is not part of rule", address)
}
