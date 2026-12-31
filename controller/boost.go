package controller

import (
	"context"
	"errors"
	"fmt"
	"moto/config"
	"moto/utils"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

const (
	boostWinnerTTL       = 30 * time.Second // 胜出线路缓存时长
	boostRevalidateAfter = boostWinnerTTL / 2
	boostRevalidateLimit = 2 * time.Second
	boostWinnerCacheMax  = 256
	boostRaceWidth       = 2
)

var errBoostMaintenanceSaturated = errors.New("boost maintenance dial capacity saturated")

type boostWinnerEntry struct {
	addr       string
	expires    time.Time
	generation uint64
}

type boostWinnerToken struct {
	key        string
	addr       string
	generation uint64
}

// Decision state exists only while an unpublished fresh/lazy race is in
// flight. A cache mutation removes its identity from the registry, invalidating
// every older decision without retaining per-key tombstones after completion.
type boostWinnerDecisionState struct {
	references int
}

type boostWinnerDecision struct {
	cache    *boostWinnerCacheRegistry
	key      string
	state    *boostWinnerDecisionState
	expires  time.Time
	released bool // protected by cache.Lock
}

type boostRevalidation struct {
	done chan struct{}
}

type dialResult struct {
	conn    net.Conn
	addr    string
	attempt routeAttempt
	err     error
	delayed bool
}

// deliverBoostResult transfers connection ownership only to a live receiver.
// The channel must be unbuffered. Once a race returns its deferred cancel
// releases all senders, including a dialer that succeeds after cancellation.
// No separate drainer needs to wait for a slow dial or Close.
func deliverBoostResult(ctx context.Context, results chan<- dialResult, result dialResult) {
	if result.err != nil && result.conn != nil {
		// Notify the receiver before closing. A socket can take time to
		// close and must not delay admission of the next fallback.
		defer result.conn.Close()
		result.conn = nil
	}
	if ctx.Err() == nil {
		select {
		case results <- result:
			return
		case <-ctx.Done():
		}
	}
	if result.conn != nil {
		_ = result.conn.Close()
	}
}

type boostDialFunc func(context.Context, string) (net.Conn, error)
type boostPrepareFunc func(context.Context, net.Conn, string) error
type boostDialRelease func()
type boostDialAcquireFunc func(context.Context, *config.Rule, string, bool) (boostDialRelease, error)

type boostRouteDialOptions struct {
	tryOnly         bool
	onStart         func()
	cachedHTTP3Only bool
}

type boostRouteDialFunc func(context.Context, *config.Rule, string, boostRouteDialOptions) (net.Conn, routeAttempt, error)

type cachedBoostOutcome struct {
	winner               dialResult
	cachedFailed         bool
	cachedFailureNeutral bool
	fallbackStarted      bool
	hedged               bool
}

func targetByAddress(rule *config.Rule, address string) *config.Target {
	if rule == nil || address == "" {
		return nil
	}
	for _, target := range rule.Targets {
		if target != nil && target.Address == address {
			return target
		}
	}
	return nil
}

// boostRuleKey includes the listener and the ordered target set. Rules with the
// same display name must not share a winner after a reload or across listeners.
func boostRuleKey(rule *config.Rule) string {
	if rule == nil {
		return "<nil>"
	}
	size := len(rule.Name) + len(rule.Listen) + len(rule.Mode) + 2
	for _, target := range rule.Targets {
		size += 1 + len(target.Address)
	}
	var key strings.Builder
	key.Grow(size)
	key.WriteString(rule.Name)
	key.WriteByte(0)
	key.WriteString(rule.Listen)
	key.WriteByte(0)
	key.WriteString(rule.Mode)
	for _, target := range rule.Targets {
		key.WriteByte(0)
		key.WriteString(target.Address)
	}
	return key.String()
}

func loadBoostWinner(key string) (string, bool, time.Time) {
	return defaultRoutingRuntime.loadBoostWinner(key)
}

func (runtime *routingRuntime) loadBoostWinner(key string) (string, bool, time.Time) {
	now := time.Now()
	runtime.boost.cache.Lock()
	defer runtime.boost.cache.Unlock()
	entry, ok := runtime.boost.cache.entries[key]
	if !ok {
		return "", false, time.Time{}
	}
	if !now.Before(entry.expires) {
		runtime.deleteBoostWinnerLocked(key)
		return "", false, time.Time{}
	}
	return entry.addr, true, entry.expires
}

func (runtime *routingRuntime) loadBoostWinnerToken(key string) (boostWinnerEntry, bool) {
	now := time.Now()
	runtime.boost.cache.Lock()
	defer runtime.boost.cache.Unlock()
	entry, ok := runtime.boost.cache.entries[key]
	if !ok {
		return boostWinnerEntry{}, false
	}
	if !now.Before(entry.expires) {
		runtime.deleteBoostWinnerLocked(key)
		return boostWinnerEntry{}, false
	}
	return entry, true
}

// loadUsableBoostWinnerToken rejects a cached winner whose target circuit is
// open or whose currently selected protocol is degraded. Eviction uses the
// generation token loaded with the entry, so a concurrent refresh cannot be
// deleted by this stale observation.
func (runtime *routingRuntime) loadUsableBoostWinnerToken(key string, rule *config.Rule, now time.Time) (boostWinnerEntry, bool) {
	if runtime == nil {
		return boostWinnerEntry{}, false
	}
	entry, ok := runtime.loadBoostWinnerToken(key)
	if !ok || runtime.routes == nil {
		return entry, ok
	}
	var target *config.Target
	if rule != nil {
		for _, candidate := range rule.Targets {
			if candidate != nil && candidate.Address == entry.addr {
				target = candidate
				break
			}
		}
	}
	if target == nil {
		return entry, true
	}
	snapshot := runtime.routes.snapshot(rule, target.Address, now)
	// A due mixed probe must bypass even an H2-first cache hit. H3-first
	// targets already account for this in their protocol penalty.
	bypassH2 := target.ConnectProxy != nil && !targetUsesHTTP3First(target) && runtime.boostRuleProbeDue(rule, now)
	if !snapshot.CircuitOpen && !bypassH2 && runtime.routes.protocolPenalty(rule, target, now) == 0 {
		return entry, true
	}
	runtime.deleteBoostWinnerIfCurrent(boostWinnerToken{
		key:        key,
		addr:       entry.addr,
		generation: entry.generation,
	})
	return boostWinnerEntry{}, false
}

func storeBoostWinner(key, addr string) boostWinnerToken {
	return defaultRoutingRuntime.storeBoostWinner(key, addr)
}

func (runtime *routingRuntime) storeBoostWinner(key, addr string) boostWinnerToken {
	runtime.boost.cache.Lock()
	defer runtime.boost.cache.Unlock()
	return runtime.storeBoostWinnerLocked(key, addr)
}

func (runtime *routingRuntime) storeBoostWinnerLocked(key, addr string) boostWinnerToken {
	if runtime.boost.cache.entries == nil {
		runtime.boost.cache.entries = make(map[string]boostWinnerEntry)
	}
	if _, exists := runtime.boost.cache.entries[key]; !exists && len(runtime.boost.cache.entries) >= boostWinnerCacheMax {
		for oldKey := range runtime.boost.cache.entries {
			runtime.deleteBoostWinnerLocked(oldKey)
			break
		}
	}
	runtime.boost.cache.nextGeneration++
	if runtime.boost.cache.nextGeneration == 0 {
		runtime.boost.cache.nextGeneration++
	}
	token := boostWinnerToken{key: key, addr: addr, generation: runtime.boost.cache.nextGeneration}
	delete(runtime.boost.cache.decisions, key)
	runtime.boost.cache.entries[key] = boostWinnerEntry{
		addr:       addr,
		expires:    time.Now().Add(boostWinnerTTL),
		generation: token.generation,
	}
	return token
}

func (runtime *routingRuntime) beginBoostWinnerDecision(key string) *boostWinnerDecision {
	cache := runtime.boost.cache
	cache.Lock()
	defer cache.Unlock()
	if entry, exists := cache.entries[key]; exists && !time.Now().Before(entry.expires) {
		runtime.deleteBoostWinnerLocked(key)
	}
	if cache.decisions == nil {
		cache.decisions = make(map[string]*boostWinnerDecisionState)
	}
	state := cache.decisions[key]
	if state == nil {
		state = &boostWinnerDecisionState{}
		cache.decisions[key] = state
	}
	state.references++
	return &boostWinnerDecision{cache: cache, key: key, state: state, expires: cache.entries[key].expires}
}

func (runtime *routingRuntime) releaseBoostWinnerDecision(decision *boostWinnerDecision) {
	if decision == nil || decision.cache != runtime.boost.cache {
		return
	}
	runtime.boost.cache.Lock()
	runtime.releaseBoostWinnerDecisionLocked(decision)
	runtime.boost.cache.Unlock()
}

func (runtime *routingRuntime) releaseBoostWinnerDecisionLocked(decision *boostWinnerDecision) {
	if decision == nil || decision.cache != runtime.boost.cache || decision.released {
		return
	}
	decision.released = true
	decision.state.references--
	if decision.state.references == 0 && runtime.boost.cache.decisions[decision.key] == decision.state {
		delete(runtime.boost.cache.decisions, decision.key)
	}
}

// Publishing consumes ownership, before a successful tunnel enters its relay
// lifetime. A newer cache write, deletion, expiry, or eviction always wins over
// a result obtained from an older cache view, even if the key became absent
// again in the meantime. Other rule keys do not invalidate this decision.
func (runtime *routingRuntime) publishBoostWinnerDecision(decision *boostWinnerDecision, addr string) boostWinnerToken {
	if decision == nil || decision.cache != runtime.boost.cache {
		return boostWinnerToken{}
	}
	cache := runtime.boost.cache
	cache.Lock()
	defer cache.Unlock()
	if decision.released {
		return boostWinnerToken{}
	}
	current := cache.decisions[decision.key] == decision.state &&
		(decision.expires.IsZero() || time.Now().Before(decision.expires))
	runtime.releaseBoostWinnerDecisionLocked(decision)
	if !current {
		return boostWinnerToken{}
	}
	return runtime.storeBoostWinnerLocked(decision.key, addr)
}

// A late hedge result may serve its own client, but cannot overwrite
// a newer winner or revive an expired one. Keep comparison and replacement
// under the same lock; the returned token owns only the replacement it made.
func (runtime *routingRuntime) replaceBoostWinnerIfCurrent(token boostWinnerToken, addr string) boostWinnerToken {
	if token.key == "" || token.generation == 0 {
		return boostWinnerToken{}
	}
	runtime.boost.cache.Lock()
	defer runtime.boost.cache.Unlock()
	entry, ok := runtime.boost.cache.entries[token.key]
	if !ok || entry.generation != token.generation || entry.addr != token.addr || !time.Now().Before(entry.expires) {
		return boostWinnerToken{}
	}
	return runtime.storeBoostWinnerLocked(token.key, addr)
}

func deleteBoostWinner(key string) {
	defaultRoutingRuntime.deleteBoostWinner(key)
}

func (runtime *routingRuntime) deleteBoostWinner(key string) {
	runtime.boost.cache.Lock()
	runtime.deleteBoostWinnerLocked(key)
	runtime.boost.cache.Unlock()
}

func (runtime *routingRuntime) deleteBoostWinnerLocked(key string) {
	delete(runtime.boost.cache.entries, key)
	delete(runtime.boost.cache.decisions, key)
}

func (runtime *routingRuntime) deleteBoostWinnerIfCurrent(token boostWinnerToken) bool {
	if token.key == "" || token.generation == 0 {
		return false
	}
	runtime.boost.cache.Lock()
	defer runtime.boost.cache.Unlock()
	entry, ok := runtime.boost.cache.entries[token.key]
	if !ok || entry.generation != token.generation || entry.addr != token.addr {
		return false
	}
	runtime.deleteBoostWinnerLocked(token.key)
	return true
}

// reconcileCachedBoostWinner keeps destination-specific CONNECT failures from
// mutating the rule-wide Boost winner. A fallback may serve this one request,
// but a 403/502/504 from the cached proxy is not evidence that another proxy is
// globally faster or healthier for unrelated destinations.
func (runtime *routingRuntime) reconcileCachedBoostWinner(
	key string,
	cachedToken boostWinnerToken,
	outcome cachedBoostOutcome,
	succeeded bool,
) (cacheHit bool, winnerToken boostWinnerToken) {
	if !succeeded {
		if outcome.cachedFailed {
			runtime.deleteBoostWinnerIfCurrent(cachedToken)
		}
		return false, boostWinnerToken{}
	}
	cacheHit = outcome.winner.addr == cachedToken.addr
	if cacheHit {
		return true, cachedToken
	}
	if outcome.cachedFailureNeutral {
		return false, boostWinnerToken{}
	}
	return false, runtime.replaceBoostWinnerIfCurrent(cachedToken, outcome.winner.addr)
}

// finishBoostRelay never feeds an ambiguous io.Copy error into route health.
// It discards the exact cached winner only when the relay termination remains
// actionable after excluding proven client disconnects and expected shutdown
// errors. A generation token prevents an old stream from deleting a newer lazy
// refresh or hedge winner.
func (runtime *routingRuntime) finishBoostRelay(token boostWinnerToken, attempt routeAttempt, result relayResult) {
	if relayInvalidatesBoostWinner(result) {
		runtime.deleteBoostWinnerIfCurrent(token)
	}
	reportRouteRelay(attempt, result)
}

// cachedBoostHedgeDelay turns the cached route's foreground dial EWMA into the
// configured tail-latency threshold. Configuration validation guarantees the
// bounds fit inside the rule decision timeout.
func (runtime *routingRuntime) cachedBoostHedgeDelay(rule *config.Rule, addr string) time.Duration {
	if rule == nil || rule.Hedge == nil {
		return 0
	}
	minimum := time.Duration(rule.Hedge.MinDelay) * time.Millisecond
	maximum := time.Duration(rule.Hedge.MaxDelay) * time.Millisecond
	delay := minimum
	if runtime != nil && runtime.routes != nil {
		snapshot := runtime.routes.snapshot(rule, addr, time.Now())
		if snapshot.HasEWMA {
			delay = 2 * snapshot.EWMA
		}
	}
	if delay < minimum {
		delay = minimum
	}
	if delay > maximum {
		delay = maximum
	}
	return delay
}

func (runtime *routingRuntime) raceCachedBoostTarget(
	ctx context.Context,
	rule *config.Rule,
	cachedAddr string,
	prepare boostPrepareFunc,
) (cachedBoostOutcome, error) {
	delay := runtime.cachedBoostHedgeDelay(rule, cachedAddr)
	return runtime.raceCachedBoostTargetWithDial(
		ctx,
		rule,
		cachedAddr,
		runtime.outboundDialRouteWithAdmission,
		prepare,
		delay,
		nil,
	)
}

// raceCachedBoostTargetWithDial starts only the cached route initially. A hard
// failure immediately fills the normal Top-2 decision window from other
// routes, while a merely slow dial starts one hedge only after hedgeReady.
// Production uses outboundDialRouteWithAdmission for health, route attempts,
// prewarm, metrics, foreground dial-bulkhead admission, and precise start
// notifications. Delayed alternatives use immediate-only admission.
func (runtime *routingRuntime) raceCachedBoostTargetWithDial(
	ctx context.Context,
	rule *config.Rule,
	cachedAddr string,
	dial boostRouteDialFunc,
	prepare boostPrepareFunc,
	hedgeDelay time.Duration,
	hedgeReady <-chan time.Time,
) (outcome cachedBoostOutcome, returnErr error) {
	var delayedStarted atomic.Bool
	defer func() { outcome.hedged = delayedStarted.Load() }()
	if ctx == nil {
		ctx = context.Background()
	}
	if rule == nil || len(rule.Targets) == 0 {
		return outcome, errors.New("cached boost rule has no targets")
	}
	if cachedAddr == "" {
		return outcome, errors.New("cached boost target is empty")
	}
	if dial == nil {
		dial = runtime.outboundDialRouteWithAdmission
	}
	if err := ctx.Err(); err != nil {
		return outcome, err
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan dialResult)
	attempted := map[string]struct{}{cachedAddr: {}}
	cachedTarget := targetByAddress(rule, cachedAddr)
	var cachedProtocolProbe routeProtocolProbeLease
	protocolProbeNow := time.Now()
	if cachedTarget != nil && runtime.routes.protocolPenalty(rule, cachedTarget, protocolProbeNow) > 0 {
		cachedProtocolProbe, _ = runtime.routes.claimProtocolProbe(rule, cachedTarget, protocolProbeNow)
	}
	// A due protocol-recovery probe owns this request's complete setup window.
	// In particular, don't let the normal cached-route hedge cancel a slow H3
	// canary before it can collect the data-plane evidence needed for recovery.
	exclusiveCachedProtocolProbe := cachedProtocolProbe.token != 0
	targetAttemptLimit := connectProxyTargetAttemptLimit(rule)
	actualAttempts := 1
	active := 0
	hedgingEnabled := false
	delayedHedge := false
	primaryFailed := false
	healthExcluded := false
	globalCapacityLimited := false
	capacityFallbackTryOnly := false
	var capacityErr error
	var dialErrors []error

	controlledHedgeSignal := hedgeReady != nil
	var internalHedgeSignal chan time.Time
	if rule.Hedge != nil && !controlledHedgeSignal {
		internalHedgeSignal = make(chan time.Time, 1)
		hedgeReady = internalHedgeSignal
	}

	var hedgeScheduled atomic.Bool
	var primaryStartOnce sync.Once
	onPrimaryStart := func() {
		primaryStartOnce.Do(func() {
			if rule.Hedge == nil || exclusiveCachedProtocolProbe {
				return
			}
			if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= hedgeDelay {
				metricBoostHedgeEvent(rule.Name, boostHedgeSkippedDeadline)
				return
			}
			hedgeScheduled.Store(true)
			metricBoostHedgeEvent(rule.Name, boostHedgeScheduled)
			metricBoostHedgeDelay(rule.Name, hedgeDelay)
			if controlledHedgeSignal {
				return
			}
			// A fast winner can finish before this goroutine is scheduled.
			// Share the race lifetime and anchor the delay at dial admission.
			fireAt := time.Now().Add(hedgeDelay)
			go func() {
				if raceCtx.Err() != nil {
					return
				}
				timer := time.NewTimer(time.Until(fireAt))
				defer timer.Stop()
				select {
				case fired := <-timer.C:
					internalHedgeSignal <- fired // single sender, one buffered slot
				case <-raceCtx.Done():
				}
			}()
		})
	}

	var delayedStartOnce sync.Once
	onDelayedStart := func() {
		delayedStartOnce.Do(func() {
			delayedStarted.Store(true)
			metricBoostHedgeEvent(rule.Name, boostHedgeLaunched)
		})
	}

	launch := func(
		addr string,
		primary, delayed, tryOnly bool,
		probe routeProtocolProbeLease,
		exploration routeExplorationLease,
	) {
		active++
		// Capture the cached route's failure before starting the goroutine.
		// Delayed hedges must leave the endpoint's failover retry available.
		required := primaryFailed && !outcome.cachedFailureNeutral && !delayed && config.IsConnectProtocol(rule.Protocol)
		runtime.boost.candidates.Add(1)
		go func() {
			defer runtime.boost.candidates.Done()
			dialCtx := withRouteProtocolProbeLease(raceCtx, probe)
			if required {
				dialCtx = context.WithValue(dialCtx, cachedBoostFailoverKey{}, true)
			}
			options := boostRouteDialOptions{tryOnly: tryOnly}
			if primary {
				options.onStart = onPrimaryStart
				options.cachedHTTP3Only = targetUsesOnlyHTTP3(cachedTarget)
			} else if delayed {
				options.onStart = onDelayedStart
			}
			connection, attempt, err := dial(dialCtx, rule, addr, options)
			if err == nil && connection == nil {
				err = errors.New("cached boost dial returned a nil connection")
			}
			if err == nil && prepare != nil {
				if prepareErr := prepare(raceCtx, connection, addr); prepareErr != nil {
					routeReportFailure(attempt, prepareErr, time.Now())
					err = prepareErr
				}
			}
			if probe.token != 0 {
				runtime.routes.releaseProtocolProbe(rule, targetByAddress(rule, addr), probe)
			}
			runtime.routes.releaseExploration(exploration)
			// A rejected hedge is still observable when the primary has won.
			if delayed && addr != cachedAddr && errors.Is(err, errDialBulkheadSaturated) {
				metricBoostHedgeEvent(rule.Name, boostHedgeSkippedCapacity)
			}
			deliverBoostResult(raceCtx, results, dialResult{conn: connection, addr: addr, attempt: attempt, err: err, delayed: delayed})
		}()
	}

	launchAlternatives := func(limit int, delayed, tryOnly bool) int {
		if limit <= 0 || globalCapacityLimited || actualAttempts >= targetAttemptLimit {
			return 0
		}
		launched := 0
		for launched == 0 && actualAttempts < targetAttemptLimit && len(attempted) < len(rule.Targets) {
			// A protocol recovery canary must get one complete setup attempt;
			// otherwise a still-healthy cached primary can repeatedly win and
			// cancel the lazy warming H3 candidate forever.
			reserveProtocolProbe := active == 0 && actualAttempts == 0
			candidates := runtime.routes.selectTargetSelections(
				rule,
				len(rule.Targets),
				time.Now(),
				attempted,
				reserveProtocolProbe,
			)
			if len(candidates) == 0 {
				break
			}
			before := len(attempted)
			for _, candidate := range candidates {
				if launched == limit || actualAttempts >= targetAttemptLimit {
					break
				}
				target := candidate.target
				addr := target.Address
				attempted[addr] = struct{}{}
				if runtime.health.unhealthy(rule, addr) {
					healthExcluded = true
					runtime.routes.releaseProtocolProbe(rule, target, candidate.protocolProbe)
					continue
				}
				if candidate.periodicExplorer {
					lease, claimed := runtime.routes.claimExploration(rule, target, time.Now())
					if !claimed {
						// Exploration is optional. A sibling already owns it, so keep
						// this request moving through the ordinary candidate list.
						runtime.routes.releaseProtocolProbe(rule, target, candidate.protocolProbe)
						continue
					}
					candidate.explorationLease = lease
				}
				actualAttempts++
				launch(addr, false, delayed, tryOnly, candidate.protocolProbe, candidate.explorationLease)
				launched++
				if candidate.protocolProbe.token != 0 {
					break
				}
			}
			if len(attempted) == before {
				break
			}
		}
		if launched > 0 {
			outcome.fallbackStarted = true
		}
		return launched
	}

	launch(cachedAddr, true, false, false, cachedProtocolProbe, routeExplorationLease{})
	for active > 0 {
		select {
		case result := <-results:
			active--
			if result.err == nil && result.conn != nil {
				if err := ctx.Err(); err != nil {
					runtime.boost.candidates.Go(func() { _ = result.conn.Close() })
					return outcome, err
				}
				if hedgeScheduled.Load() && result.addr == cachedAddr && !hedgingEnabled {
					metricBoostHedgeEvent(rule.Name, boostHedgeAvoided)
				}
				if result.delayed && result.addr != cachedAddr {
					metricBoostHedgeEvent(rule.Name, boostHedgeWon)
				}
				outcome.winner = result
				return outcome, nil
			}

			isCached := result.addr == cachedAddr
			if errors.Is(result.err, ErrActiveHealthUnhealthy) || errors.Is(result.err, ErrCircuitOpen) {
				// The target became unhealthy after selection/admission and no
				// network dial was made, or another request won its half-open route
				// claim. Keep the address excluded from this request, but return its
				// SOCKS target-attempt budget to a later candidate.
				if errors.Is(result.err, ErrActiveHealthUnhealthy) {
					healthExcluded = true
				}
				if actualAttempts > 0 {
					actualAttempts--
				}
				if isCached {
					outcome.cachedFailed = true
					primaryFailed = true
					delayedHedge = false
					hedgingEnabled = true
					hedgeReady = nil
				}
				if hedgingEnabled && !globalCapacityLimited {
					launchAlternatives(boostRaceWidth-active, delayedHedge, delayedHedge || capacityFallbackTryOnly)
				}
				continue
			}
			if isDialBulkheadError(result.err) {
				if result.delayed && !isCached {
					// A delayed hedge is optional and uses immediate-only admission.
					// If it cannot start, keep the primary alive without turning the
					// transient miss into a terminal capacity error. Should the primary
					// later fail, this address becomes eligible again as a required
					// fallback using the normal bounded admission wait.
					delete(attempted, result.addr)
					if actualAttempts > 0 {
						actualAttempts--
					}
					if primaryFailed {
						delayedHedge = false
						launchAlternatives(boostRaceWidth-active, false, capacityFallbackTryOnly)
					}
					continue
				}
				capacityErr = result.err
				if isDialTargetBulkheadSaturation(result.err) {
					// Per-target capacity rejected this address before any socket was
					// created. Keep it excluded, but return its target-attempt budget
					// so unrelated upstream capacity remains usable.
					if actualAttempts > 0 {
						actualAttempts--
					}
					// A per-target limit leaves unrelated foreground capacity usable.
					// Fill the open Top-2 slot only with immediate admission so this
					// degraded request cannot create another waiter.
					capacityFallbackTryOnly = true
					delayedHedge = false
					hedgingEnabled = true
					hedgeReady = nil
					launchAlternatives(boostRaceWidth-active, false, true)
					continue
				}
				// Global (or unknown) saturation means another target cannot make
				// progress without amplifying local pressure. Keep any independent
				// candidate already in flight, but stop further fan-out.
				globalCapacityLimited = true
				hedgeReady = nil
				continue
			}
			if result.err != nil && !errors.Is(result.err, context.Canceled) {
				if connectProxyOnlyCause(result.err, errConnectProxyProtocolCapacity) {
					// A full H3 pool rejected the target before network I/O.
					actualAttempts--
				}
				dialErrors = append(dialErrors, fmt.Errorf("%s: %w", result.addr, result.err))
				if isCached {
					if config.IsConnectProtocol(rule.Protocol) && connectProxyErrorIsRouteNeutral(result.err) {
						outcome.cachedFailureNeutral = true
					} else {
						outcome.cachedFailed = true
					}
					primaryFailed = true
				}
			}
			if isCached && !globalCapacityLimited {
				// Do not wait for the hedge timer after a confirmed cached-route
				// failure. Match the cache-miss path's Top-2 concurrency immediately.
				delayedHedge = false
				hedgingEnabled = true
				hedgeReady = nil
			}
			if hedgingEnabled && !globalCapacityLimited {
				launchAlternatives(boostRaceWidth-active, delayedHedge, delayedHedge || capacityFallbackTryOnly)
			}
		case <-hedgeReady:
			hedgeReady = nil
			if !hedgeScheduled.Load() {
				continue
			}
			hedgingEnabled = true
			delayedHedge = true
			if launchAlternatives(boostRaceWidth-active, true, true) == 0 {
				metricBoostHedgeEvent(rule.Name, boostHedgeNoCandidate)
			}
		case <-raceCtx.Done():
			// The parent's Done can close before the deadline reaches the
			// race. Don't let deferred cancel turn it into a lost hedge.
			return outcome, raceCtx.Err()
		}
	}

	if err := ctx.Err(); err != nil {
		return outcome, err
	}
	if capacityErr != nil {
		if len(dialErrors) > 0 {
			return outcome, errors.Join(append(dialErrors, capacityErr)...)
		}
		return outcome, capacityErr
	}
	if len(dialErrors) > 0 {
		return outcome, fmt.Errorf("cached boost targets failed: %w", errors.Join(dialErrors...))
	}
	if healthExcluded {
		return outcome, fmt.Errorf("all cached boost alternatives unavailable: %w", ErrActiveHealthUnhealthy)
	}
	return outcome, fmt.Errorf("all cached boost alternatives unavailable: %w", ErrCircuitOpen)
}

// raceBoostTargets uses fresh connections and keeps at most two candidates in
// flight. A failed or concurrently claimed slot is immediately filled from a
// target not yet attempted by this inbound connection. This preserves the
// Top-2 concurrency bound without turning a healthy third target into an
// avoidable request failure.
func raceBoostTargets(ctx context.Context, rule *config.Rule, dial boostDialFunc) (dialResult, error) {
	return defaultRoutingRuntime.raceBoostTargets(ctx, rule, dial)
}

func (runtime *routingRuntime) raceBoostTargets(ctx context.Context, rule *config.Rule, dial boostDialFunc) (dialResult, error) {
	return runtime.raceBoostTargetsPrepared(ctx, rule, dial, nil)
}

func (runtime *routingRuntime) raceBoostTargetsPrepared(
	ctx context.Context,
	rule *config.Rule,
	dial boostDialFunc,
	prepare boostPrepareFunc,
) (dialResult, error) {
	return runtime.raceBoostTargetsPreparedWithAdmissionAndRecovery(
		ctx, rule, dial, prepare, runtime.acquireBoostTrafficDial, routeRecoveryLease{},
	)
}

func (runtime *routingRuntime) raceBoostTargetsPreparedWithAdmission(
	ctx context.Context,
	rule *config.Rule,
	dial boostDialFunc,
	prepare boostPrepareFunc,
	acquire boostDialAcquireFunc,
) (dialResult, error) {
	return runtime.raceBoostTargetsPreparedWithAdmissionAndRecovery(
		ctx, rule, dial, prepare, acquire, routeRecoveryLease{},
	)
}

func (runtime *routingRuntime) raceBoostTargetsPreparedWithRecovery(
	ctx context.Context,
	rule *config.Rule,
	dial boostDialFunc,
	prepare boostPrepareFunc,
	recovery routeRecoveryLease,
) (dialResult, error) {
	return runtime.raceBoostTargetsPreparedWithAdmissionAndRecovery(
		ctx, rule, dial, prepare, runtime.acquireBoostTrafficDial, recovery,
	)
}

func (runtime *routingRuntime) raceBoostTargetsPreparedWithAdmissionAndRecovery(
	ctx context.Context,
	rule *config.Rule,
	dial boostDialFunc,
	prepare boostPrepareFunc,
	acquire boostDialAcquireFunc,
	recovery routeRecoveryLease,
) (dialResult, error) {
	return runtime.raceBoostTargetsTracked(ctx, rule, dial, prepare, acquire, recovery, &runtime.boost.candidates)
}

func (runtime *routingRuntime) raceBoostTargetsTracked(
	ctx context.Context,
	rule *config.Rule,
	dial boostDialFunc,
	prepare boostPrepareFunc,
	acquire boostDialAcquireFunc,
	recovery routeRecoveryLease,
	workers *sync.WaitGroup,
) (dialResult, error) {
	// The owner can return before a canceled dial finishes. Transfer the
	// claim to that worker when it starts, including during admission.
	releaseRecovery := recovery.token != 0
	if releaseRecovery {
		defer func() {
			if releaseRecovery {
				runtime.releaseBoostRecoveryProbe(rule, recovery)
			}
		}()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if rule == nil || len(rule.Targets) == 0 {
		return dialResult{}, errors.New("boost rule has no targets")
	}
	if dial == nil {
		dial = DialFastContext
	}
	if acquire == nil {
		acquire = runtime.acquireBoostTrafficDial
	}
	if err := ctx.Err(); err != nil {
		return dialResult{}, err
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan dialResult)
	attempted := make(map[string]struct{}, len(rule.Targets))
	targetAttemptLimit := connectProxyTargetAttemptLimit(rule)
	actualAttempts := 0
	active := 0
	healthExcluded := false
	maintenanceCapacityLimited := false
	foregroundGlobalCapacityLimited := false
	foregroundFallbackTryOnly := false
	afterExclusiveProbe := false
	waitedForRecovery := false
	var foregroundCapacityErr error
	launchAvailable := func(tryOnly bool) bool {
		if maintenanceCapacityLimited || foregroundGlobalCapacityLimited || actualAttempts >= targetAttemptLimit {
			return false
		}
		capacity := boostRaceWidth - active
		if capacity <= 0 {
			return false
		}
		launched := 0
		for launched == 0 && actualAttempts < targetAttemptLimit && len(attempted) < len(rule.Targets) {
			var candidates []routeTargetSelection
			if recovery.token != 0 {
				if _, alreadyAttempted := attempted[recovery.address]; !alreadyAttempted {
					if target := targetByAddress(rule, recovery.address); target != nil {
						candidates = []routeTargetSelection{{
							target:        target,
							protocolProbe: recovery.protocolProbe,
							recoveryProbe: true,
						}}
					}
				}
			}
			if len(candidates) == 0 {
				candidates = runtime.routes.selectTargetSelections(
					rule,
					len(rule.Targets),
					time.Now(),
					attempted,
					recovery.token == 0 && active == 0 && actualAttempts == 0,
				)
			}
			if len(candidates) == 0 {
				if !waitedForRecovery && recovery.token == 0 && len(attempted) == 0 &&
					runtime.routes.waitForEarlyRecovery(raceCtx, rule) {
					waitedForRecovery = true
					continue
				}
				break
			}
			// With one CONNECT attempt left after a serial probe, prefer
			// a ready fallback to a queue at a higher-ranked, full target.
			// Admission still checks both global and per-target capacity.
			if afterExclusiveProbe && config.IsConnectProtocol(rule.Protocol) && len(candidates) > 1 &&
				actualAttempts+1 == targetAttemptLimit &&
				!runtime.trafficDials.targetHasCapacity(candidates[0].target.Address) {
				for i, next := range candidates[1:] {
					addr := next.target.Address
					if !runtime.health.unhealthy(rule, addr) && runtime.trafficDials.targetHasCapacity(addr) {
						candidates[0], candidates[i+1] = next, candidates[0]
						break
					}
				}
			}
			before := len(attempted)
			for _, candidate := range candidates {
				if launched == capacity || actualAttempts >= targetAttemptLimit {
					break
				}
				target := candidate.target
				addr := target.Address
				attempted[addr] = struct{}{}
				if runtime.health.unhealthy(rule, addr) {
					healthExcluded = true
					runtime.routes.releaseProtocolProbe(rule, target, candidate.protocolProbe)
					continue
				}
				if candidate.periodicExplorer {
					lease, claimed := runtime.routes.claimExploration(rule, target, time.Now())
					if !claimed {
						// Do not wait for another request's optional explorer and do not
						// consume one of this request's actual target attempts.
						runtime.routes.releaseProtocolProbe(rule, target, candidate.protocolProbe)
						continue
					}
					candidate.explorationLease = lease
				}
				exclusiveProbe := candidate.recoveryProbe || candidate.protocolProbe.token != 0
				actualAttempts++
				active++
				launched++
				if candidate.recoveryProbe {
					releaseRecovery = false
				}
				workers.Add(1)
				go func() {
					defer workers.Done()
					finish := func(result dialResult) {
						if candidate.recoveryProbe {
							runtime.routes.releaseRecoveryProbe(recovery)
						}
						runtime.routes.releaseProtocolProbe(rule, target, candidate.protocolProbe)
						runtime.routes.releaseExploration(candidate.explorationLease)
						deliverBoostResult(raceCtx, results, result)
					}
					dialCtx := withRouteProtocolProbeLease(raceCtx, candidate.protocolProbe)
					early := candidate.recoveryProbe && recovery.resetProgress != nil
					if early {
						// Keep the normal H2 share of the H2/H3 decision budget.
						bounded, cancelProbe := context.WithTimeout(dialCtx, boostDecisionTimeout(rule)/2)
						defer cancelProbe()
						dialCtx = context.WithValue(bounded, connectResetProbeKey{}, recovery.resetProgress)
					}
					// An exclusive recovery probe can otherwise exhaust the decision
					// while queued behind another rule's dials to the same target.
					admissionCtx := dialCtx
					var probeDeadline time.Time
					if exclusiveProbe {
						if deadline, ok := boostRecoveryDeadline(dialCtx, rule, time.Now()); ok {
							probeDeadline = deadline
							admissionCtx = context.WithValue(dialCtx, dialWaitDeadlineKey{}, dialWaitReserve{
								at: deadline,
								fallback: func() string {
									return runtime.boostRecoveryFallback(rule, addr, time.Now())
								},
							})
						}
					}
					releaseDial, acquireErr := acquire(admissionCtx, rule, addr, tryOnly)
					if acquireErr != nil {
						finish(dialResult{addr: addr, err: acquireErr})
						return
					}
					if runtime.health.unhealthy(rule, addr) {
						releaseDial()
						finish(dialResult{addr: addr, err: ErrActiveHealthUnhealthy})
						return
					}
					if candidate.protocolProbe.token != 0 &&
						runtime.http3OnlyRecoveryRestricted(rule, target, time.Now()) {
						// A rule-level H2 cooldown/probation may have started while
						// this target waited for local capacity. Its old canary lease
						// is not permission to bypass that newer protocol decision.
						// Reject before routeBegin so no network attempt is counted.
						releaseDial()
						finish(dialResult{addr: addr, err: ErrCircuitOpen})
						return
					}
					started := time.Now()
					var attempt routeAttempt
					var err error
					if early {
						attempt, err = runtime.routes.beginEarlyRecovery(rule, recovery, started)
					} else {
						attempt, err = runtime.routes.begin(rule, addr, started)
					}
					if err != nil {
						releaseDial()
						finish(dialResult{addr: addr, err: err})
						return
					}
					// The selected admission budget protects the socket-creating operation.
					// Any protocol setup runs after release under the decision context.
					conn, err := func() (net.Conn, error) {
						defer releaseDial()
						if exclusiveProbe {
							if deadline, ok := boostRecoveryDeadline(dialCtx, rule, started); ok && runtime.boostRecoveryFallback(rule, addr, started) != "" {
								// Normally admission and setup share one deadline. If a
								// grant raced expiry or no fallback was available then,
								// share only the remaining time with the fallback.
								if probeDeadline.After(started) && probeDeadline.Before(deadline) {
									deadline = probeDeadline
								}
								probeCtx, cancelProbe := context.WithDeadline(dialCtx, deadline)
								defer cancelProbe()
								return dial(probeCtx, addr)
							}
						}
						return dial(dialCtx, addr)
					}()
					if err == nil && conn == nil {
						err = errors.New("dial returned a nil connection")
					}
					if err == nil && prepare != nil {
						if prepareErr := prepare(raceCtx, conn, addr); prepareErr != nil {
							err = prepareErr
						}
					}
					latency := time.Since(started)
					routeObserve(attempt, latency, connectProxyRouteObservationError(err), time.Now())
					metricDial(rule.Name, addr, latency, err)
					finish(dialResult{conn: conn, addr: addr, attempt: attempt, err: err})
				}()
				if exclusiveProbe {
					afterExclusiveProbe = true
					// Do not race a recovery canary against a healthy route. It must
					// receive one complete setup result; ordinary alternatives refill
					// the remaining target-attempt slot only after a real failure.
					break
				}
			}
			if len(attempted) == before {
				break
			}
		}
		return launched > 0
	}
	var dialErrors []error
	launchAvailable(false)
	for active > 0 {
		select {
		case result := <-results:
			active--
			if result.err == nil && result.conn != nil {
				if err := ctx.Err(); err != nil {
					workers.Go(func() { _ = result.conn.Close() })
					return dialResult{}, err
				}
				return result, nil
			}
			if errors.Is(result.err, ErrActiveHealthUnhealthy) || errors.Is(result.err, ErrCircuitOpen) {
				// The post-admission health recheck prevented any network attempt.
				// A concurrent circuit half-open claim is likewise route admission,
				// not a network attempt. Preserve the address exclusion but give its
				// bounded attempt slot to another configured target.
				if errors.Is(result.err, ErrActiveHealthUnhealthy) {
					healthExcluded = true
				}
				if actualAttempts > 0 {
					actualAttempts--
				}
				launchAvailable(foregroundFallbackTryOnly)
				continue
			}
			// Local overload is not evidence that another route is healthier. Stop
			// launching new candidates, but let an independent candidate that is
			// already in flight finish instead of canceling a likely success.
			if isDialBulkheadError(result.err) {
				if foregroundGlobalCapacityLimited {
					// A late per-target rejection cannot downgrade the global decision.
					continue
				}
				foregroundCapacityErr = result.err
				if isDialTargetBulkheadSaturation(result.err) {
					// Admission failed before the network dial. Preserve this address
					// in attempted while returning its SOCKS target-attempt slot.
					if actualAttempts > 0 {
						actualAttempts--
					}
					foregroundFallbackTryOnly = true
					launchAvailable(true)
					continue
				}
				foregroundGlobalCapacityLimited = true
				continue
			}
			if errors.Is(result.err, errBoostMaintenanceSaturated) {
				// A lazy refresh uses only idle background capacity. Let any candidate
				// that already acquired a slot finish, but do not fan out further.
				maintenanceCapacityLimited = true
				continue
			}
			if result.err != nil && !errors.Is(result.err, context.Canceled) {
				if connectProxyOnlyCause(result.err, errConnectProxyProtocolCapacity) {
					// A full H3 pool rejected the target before network I/O.
					actualAttempts--
				}
				dialErrors = append(dialErrors, fmt.Errorf("%s: %w", result.addr, result.err))
			}
			launchAvailable(foregroundFallbackTryOnly)
		case <-raceCtx.Done():
			// Preserve the deadline for candidates, as in the cached race.
			return dialResult{}, raceCtx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return dialResult{}, err
	}
	if len(dialErrors) == 0 {
		if foregroundCapacityErr != nil {
			return dialResult{}, foregroundCapacityErr
		}
		if maintenanceCapacityLimited {
			return dialResult{}, errBoostMaintenanceSaturated
		}
		if healthExcluded {
			return dialResult{}, fmt.Errorf("all boost targets unavailable: %w", ErrActiveHealthUnhealthy)
		}
		return dialResult{}, fmt.Errorf("all boost targets unavailable: %w", ErrCircuitOpen)
	}
	if foregroundCapacityErr != nil {
		return dialResult{}, errors.Join(
			fmt.Errorf("all attempted boost targets failed: %w", errors.Join(dialErrors...)),
			foregroundCapacityErr,
		)
	}
	return dialResult{}, fmt.Errorf("all boost targets failed: %w", errors.Join(dialErrors...))
}

// startLazyRevalidate deduplicates background races and publishes a completion
// channel before the goroutine starts. Server shutdown can therefore wait for
// every refresh associated with its rules before clearing routing state.
func (runtime *routingRuntime) startLazyRevalidate(parent context.Context, rule *config.Rule) {
	if rule == nil || len(rule.Targets) < 2 {
		return
	}
	if parent == nil {
		parent = context.Background()
	}
	if err := runtime.ctx.Err(); err != nil {
		return
	}
	key := runtime.routes.ruleID(rule)
	job := &boostRevalidation{done: make(chan struct{})}
	if _, loaded := runtime.boost.revalidating.LoadOrStore(key, job); loaded {
		return
	}
	jobCtx, cancelJob := context.WithCancel(parent)
	stopRuntimeCancel := context.AfterFunc(runtime.ctx, cancelJob)
	go func() {
		defer cancelJob()
		defer stopRuntimeCancel()
		defer close(job.done)
		defer runtime.boost.revalidating.Delete(key)
		runtime.lazyRevalidate(jobCtx, rule, key)
	}()
}

// lazyRevalidate runs one bounded background race without interrupting the
// current stream. Deduplication and lifecycle tracking live in the starter.
func (runtime *routingRuntime) lazyRevalidate(parent context.Context, rule *config.Rule, key string) {
	runtime.lazyRevalidateWithDial(parent, rule, key, DialFastContext)
}

func (runtime *routingRuntime) lazyRevalidateWithDial(parent context.Context, rule *config.Rule, key string, dial boostDialFunc) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, boostRevalidateLimit)
	defer cancel()
	decision := runtime.beginBoostWinnerDecision(key)
	defer runtime.releaseBoostWinnerDecision(decision)
	var prepare boostPrepareFunc
	if rule.ProxyProtocol != nil && rule.ProxyProtocol.Send != "" {
		prepare = func(prepareCtx context.Context, connection net.Conn, _ string) error {
			return writeActiveHealthProxyProtocolContext(prepareCtx, connection, rule.ProxyProtocol.Send)
		}
	}
	// The background refresh must stay registered until its own workers
	// finish. It may not publish early, or wait for unrelated foreground dials.
	var workers sync.WaitGroup
	winner, err := runtime.raceBoostTargetsTracked(
		ctx, rule, dial, prepare, runtime.acquireBoostMaintenanceDial, routeRecoveryLease{}, &workers,
	)
	// A refresh only needs the address. Release the probe connection
	// before waiting for canceled dials that may be slow to return.
	if winner.conn != nil {
		_ = winner.conn.Close()
	}
	workers.Wait()
	if err != nil {
		return
	}
	if ctx.Err() != nil || runtime.publishBoostWinnerDecision(decision, winner.addr).generation == 0 {
		return
	}
	utils.Logger.Debug("懒惰刷新winner",
		zap.String("ruleName", rule.Name),
		zap.String("targetAddr", winner.addr))
}

func (runtime *routingRuntime) waitBoostRevalidations(rules []*config.Rule) {
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		if value, ok := runtime.boost.revalidating.Load(runtime.routes.ruleID(rule)); ok {
			if job, ok := value.(*boostRevalidation); ok {
				<-job.done
			}
		}
	}
}

func boostDecisionTimeout(rule *config.Rule) time.Duration {
	if rule == nil || rule.Timeout == 0 {
		return dialTimeout
	}
	return time.Duration(rule.Timeout) * time.Millisecond
}

// Circuit and protocol recovery probes run alone, without a parallel hedge.
// Check the last-quarter reserve at admission and at the queue cutoff, when
// fallback health and local capacity may differ from those at queue entry.
func boostRecoveryDeadline(ctx context.Context, rule *config.Rule, now time.Time) (time.Time, bool) {
	deadline, ok := ctx.Deadline()
	if !ok || !deadline.After(now) || !config.IsConnectProtocol(rule.Protocol) || len(rule.Targets) < 2 {
		return time.Time{}, false
	}
	return deadline.Add(-deadline.Sub(now) / 4), true
}

func (runtime *routingRuntime) boostRecoveryFallback(rule *config.Rule, recovering string, now time.Time) string {
	for _, target := range rule.Targets {
		if target == nil || target.Address == "" || target.Address == recovering ||
			runtime.health.unhealthy(rule, target.Address) {
			continue
		}
		if !runtime.routes.snapshot(rule, target.Address, now).CircuitOpen &&
			runtime.routes.protocolPenalty(rule, target, now) == 0 &&
			runtime.trafficDials.targetHasCapacity(target.Address) {
			return target.Address
		}
	}
	return ""
}

// boostRecoveryPolicy snapshots the routes that could make progress in this
// decision. A target whose circuit is cooling, whose half-open attempt is
// already owned, or whose active health is down cannot make a penalized H3
// recovery route unsafe: it is not an available H2-capable alternative.
func (runtime *routingRuntime) boostRecoveryPolicy(
	rule *config.Rule,
	now time.Time,
) (map[string]struct{}, map[string]*config.Target, bool) {
	excluded := make(map[string]struct{}, len(rule.Targets))
	// Keep the first eligible target for each positive penalty. An absent
	// address needs no protocol probe, including when every penalty is zero.
	var penalized map[string]*config.Target
	seen := make(map[string]struct{}, len(rule.Targets))
	hasUnpenalized := false
	for _, target := range rule.Targets {
		if target == nil || target.Address == "" {
			continue
		}
		if _, duplicate := seen[target.Address]; duplicate {
			continue
		}
		seen[target.Address] = struct{}{}
		if runtime.health != nil && runtime.health.unhealthy(rule, target.Address) {
			excluded[target.Address] = struct{}{}
			continue
		}
		snapshot := runtime.routes.snapshot(rule, target.Address, now)
		if snapshot.CircuitOpen && !snapshot.ProbeRequired {
			continue
		}
		if runtime.routes.protocolPenalty(rule, target, now) == 0 {
			hasUnpenalized = true
			continue
		}
		if penalized == nil {
			penalized = make(map[string]*config.Target, len(rule.Targets))
		}
		penalized[target.Address] = target
	}
	return excluded, penalized, hasUnpenalized
}

func targetUsesOnlyHTTP3(target *config.Target) bool {
	return target != nil && target.ConnectProxy != nil && len(target.ConnectProxy.Protocols) == 1 &&
		target.ConnectProxy.Protocols[0] == config.ConnectProxyH3
}

// http3OnlyRecoveryRestricted keeps target recovery subordinate to a live
// rule-level H2 decision. If no unpenalized route can actually be used, preserve
// the existing last-resort fail-open behavior instead of declaring the rule dead.
func (runtime *routingRuntime) http3OnlyRecoveryRestricted(rule *config.Rule, target *config.Target, now time.Time) bool {
	if !targetUsesOnlyHTTP3(target) || runtime.connectProxy == nil || runtime.connectProxy.h3RuleBreaker == nil ||
		!runtime.connectProxy.h3RuleBreaker.restrictsOrdinaryH3(rule.Name, now) {
		return false
	}
	if runtime.connectProxy.h3RuleBreaker.recoveryProbeDue(rule.Name, now) {
		return true
	}
	_, _, hasUnpenalized := runtime.boostRecoveryPolicy(rule, now)
	return hasUnpenalized
}

func (runtime *routingRuntime) boostRuleProbeDue(rule *config.Rule, now time.Time) bool {
	return rule != nil && runtime.connectProxy != nil && runtime.connectProxy.h3RuleBreaker != nil &&
		runtime.connectProxy.h3RuleBreaker.recoveryProbeDue(rule.Name, now)
}

// claimBoostRecoveryProbe composes target-circuit recovery with protocol-level
// H3 routing state. A degraded H3-only route may recover beside a healthy peer
// only after claiming both the rule's target-recovery slot and the target's
// rate-limited protocol canary. Rule-level cooldown/probation remains authoritative;
// when every route is penalized, retain the selector's deliberate fail-open behavior.
func (runtime *routingRuntime) claimBoostRecoveryProbe(rule *config.Rule, now time.Time) routeRecoveryLease {
	return runtime.claimBoostRecoveryProbeBeforeSelection(rule, now, nil)
}

// beforeSelection snapshots publication ownership only when recovery is due.
// Normal cache hits retain the original token CAS path without allocating a
// fresh-decision lease. The callback is synchronous and precedes selection.
func (runtime *routingRuntime) claimBoostRecoveryProbeBeforeSelection(rule *config.Rule, now time.Time, beforeSelection func()) routeRecoveryLease {
	if runtime == nil || runtime.routes == nil || rule == nil || len(rule.Targets) == 0 ||
		!runtime.routes.recoveryProbeDue(rule, now) {
		return routeRecoveryLease{}
	}
	if beforeSelection != nil {
		beforeSelection()
	}
	excluded, penalized, hasUnpenalized := runtime.boostRecoveryPolicy(rule, now)
	protocolRecoveryDue := false
	if runtime.boostRuleProbeDue(rule, now) {
		// Only reserve the decision for a mixed target if one is eligible.
		for _, target := range penalized {
			if targetUsesMixedHTTP3First(target) {
				protocolRecoveryDue = true
				break
			}
		}
	}
	if protocolRecoveryDue {
		// Rule-level recovery owns this request's H3 opportunity. A due target
		// circuit that cannot participate in mixed H3/H2 probation must not take
		// the serial recovery slot before the ordinary selector reserves the
		// eligible mixed canary.
		for _, target := range rule.Targets {
			if target != nil && !targetUsesMixedHTTP3First(target) {
				excluded[target.Address] = struct{}{}
			}
		}
	} else if hasUnpenalized {
		for address, target := range penalized {
			if !targetUsesOnlyHTTP3(target) || runtime.http3OnlyRecoveryRestricted(rule, target, now) ||
				runtime.connectProxy.http3BoostCanaryLimited(target, now) {
				excluded[address] = struct{}{}
			}
		}
	}
	recovery, claimed := runtime.routes.claimRecoveryProbe(rule, now, excluded)
	if !claimed {
		return routeRecoveryLease{}
	}
	target := penalized[recovery.address]
	if target == nil {
		return recovery
	}
	if probe, probeClaimed := runtime.routes.claimProtocolProbe(rule, target, now); probeClaimed {
		if runtime.http3OnlyRecoveryRestricted(rule, target, now) {
			// Protocol policy may have changed after the initial snapshot.
			runtime.routes.releaseProtocolProbe(rule, target, probe)
			runtime.routes.releaseRecoveryProbe(recovery)
			return routeRecoveryLease{}
		}
		recovery.protocolProbe = probe
		return recovery
	}

	// Another request may have claimed protocol probation after the first
	// snapshot. Refresh before using the fail-open path: once an ordinary route
	// becomes unpenalized, this recovery must no longer bypass it.
	_, _, hasUnpenalized = runtime.boostRecoveryPolicy(rule, now)
	if hasUnpenalized {
		runtime.routes.releaseRecoveryProbe(recovery)
		return routeRecoveryLease{}
	}
	return recovery
}

func (runtime *routingRuntime) releaseBoostRecoveryProbe(rule *config.Rule, recovery routeRecoveryLease) {
	if runtime == nil || runtime.routes == nil {
		return
	}
	if recovery.protocolProbe.token != 0 {
		runtime.routes.releaseProtocolProbe(rule, targetByAddress(rule, recovery.address), recovery.protocolProbe)
	}
	runtime.routes.releaseRecoveryProbe(recovery)
}

// HandleBoost races fresh dials, picks the first successful route, and relays
// until either side finishes or ctx is cancelled.
func HandleBoost(ctx context.Context, conn net.Conn, rule *config.Rule) {
	defaultRoutingRuntime.handleBoost(ctx, conn, rule)
}

func (runtime *routingRuntime) handleBoost(ctx context.Context, conn net.Conn, rule *config.Rule) {
	if conn == nil {
		return
	}
	defer conn.Close()
	defer failPendingConnectClient(conn)
	if ctx == nil {
		ctx = context.Background()
	}
	if rule == nil || len(rule.Targets) == 0 {
		return
	}

	decisionBegin := time.Now()
	decisionFinished := false
	finishDecision := func() {
		if decisionFinished {
			return
		}
		decisionFinished = true
		metricBoostDecisionDuration(rule.Name, time.Since(decisionBegin))
	}
	defer finishDecision()
	decisionCtx, cancelDecision := context.WithTimeout(ctx, boostDecisionTimeout(rule))
	defer cancelDecision()
	key := runtime.routes.ruleID(rule)
	var prepare boostPrepareFunc
	if rule.ProxyProtocol != nil && rule.ProxyProtocol.Send != "" {
		prepare = func(prepareCtx context.Context, candidate net.Conn, _ string) error {
			return writeOutboundProxyProtocolContext(prepareCtx, candidate, conn, rule)
		}
	}

	// Reserve at most one due target-circuit recovery per rule. Only its owner
	// bypasses the cached winner; concurrent requests keep using the healthy
	// cached path instead of queueing behind the half-open probe. The combined
	// helper also applies protocol health and carries an exclusive H3 recovery
	// lease when target-circuit recovery and protocol probation are both due.
	var cacheDecision *boostWinnerDecision
	defer func() { runtime.releaseBoostWinnerDecision(cacheDecision) }()
	recovery := runtime.claimBoostRecoveryProbeBeforeSelection(rule, time.Now(), func() {
		cacheDecision = runtime.beginBoostWinnerDecision(key)
	})

	if recovery.token == 0 {
		if cached, ok := runtime.loadUsableBoostWinnerToken(key, rule, time.Now()); ok {
			runtime.releaseBoostWinnerDecision(cacheDecision)
			cacheDecision = nil
			cachedToken := boostWinnerToken{key: key, addr: cached.addr, generation: cached.generation}
			triggerLazy := !config.IsConnectProtocol(rule.Protocol) && time.Until(cached.expires) < boostRevalidateAfter
			outcome, err := runtime.raceCachedBoostTarget(decisionCtx, rule, cached.addr, prepare)
			if err == nil {
				cacheHit, winnerToken := runtime.reconcileCachedBoostWinner(key, cachedToken, outcome, true)
				if cacheHit {
					metricBoostCache(rule.Name, true)
				} else {
					metricBoostCache(rule.Name, false)
				}
				defer outcome.winner.conn.Close()
				if err := markConnectClientConnected(conn); err != nil {
					return
				}
				// A true cache hit deliberately does not extend expires. Otherwise
				// steady traffic would postpone lazy revalidation forever. A fallback or
				// hedge win is fresh route evidence and replaces the cached winner, except
				// when a destination-specific CONNECT response preserved the old winner.
				if cacheHit && triggerLazy {
					runtime.startLazyRevalidate(ctx, rule)
				}
				if entry := utils.Logger.Check(zap.DebugLevel, "建立连接"); entry != nil {
					fields := []zap.Field{
						zap.String("ruleName", rule.Name),
						zap.String("remoteAddr", connAddr(conn)),
						zap.String("targetAddr", connAddr(outcome.winner.conn)),
						zap.Int64("decisionTime(ms)", time.Since(decisionBegin).Milliseconds()),
						zap.Bool("boostCacheHit", cacheHit),
						zap.Bool("boostFallbackStarted", outcome.fallbackStarted),
						zap.Bool("boostHedged", outcome.hedged),
						zap.Bool("boostWinnerPreserved", outcome.cachedFailureNeutral),
					}
					if cacheHit && triggerLazy {
						fields = append(fields, zap.Bool("boostLazyRefresh", true))
					}
					entry.Write(fields...)
				}
				cancelDecision()
				finishDecision()
				result := relayBidirectional(ctx, conn, outcome.winner.conn)
				logRelayResult(rule, conn, outcome.winner.conn, result)
				runtime.finishBoostRelay(winnerToken, outcome.winner.attempt, result)
				return
			}
			runtime.reconcileCachedBoostWinner(key, cachedToken, outcome, false)
			setPendingConnectClientFailure(conn, err)
			if isDialBulkheadError(err) && !outcome.cachedFailed {
				// Local dial pressure says nothing about the cached route's health. Keep
				// the winner so a later connection can reuse it after capacity drains.
				utils.Logger.Debug("前台拨号容量暂时不可用，保留 Boost winner 并结束当前连接",
					zap.String("ruleName", rule.Name),
					zap.String("targetAddr", cached.addr),
					zap.Error(err))
				return
			}
			metricBoostCache(rule.Name, false)
			if ctx.Err() != nil {
				return
			}
			if config.IsConnectProtocol(rule.Protocol) {
				logConnectProxyFailure(rule, cached.addr, err, "缓存原生代理线路及备选均不可用")
			} else {
				utils.Logger.Error("缓存线路及备选均不可用",
					zap.String("ruleName", rule.Name),
					zap.String("targetAddr", cached.addr),
					zap.Bool("boostFallbackStarted", outcome.fallbackStarted),
					zap.Bool("boostHedged", outcome.hedged),
					zap.Error(err))
			}
			return
		}
		// Expiry or protocol-health eviction during the cache lookup may have
		// invalidated our first view. Start the fresh race from the post-eviction
		// state, without weakening a recovery probe's original ownership.
		runtime.releaseBoostWinnerDecision(cacheDecision)
		cacheDecision = runtime.beginBoostWinnerDecision(key)
	}
	metricBoostCache(rule.Name, false)

	dial := boostDialFunc(func(dialCtx context.Context, addr string) (net.Conn, error) {
		return runtime.dialRouteTarget(dialCtx, rule, addr)
	})
	winner, err := runtime.raceBoostTargetsPreparedWithRecovery(decisionCtx, rule, dial, prepare, recovery)
	if err != nil {
		setPendingConnectClientFailure(conn, err)
		if isDialBulkheadError(err) {
			utils.Logger.Debug("前台拨号容量暂时不可用，结束当前 Boost 连接",
				zap.String("ruleName", rule.Name), zap.Error(err))
			return
		}
		if config.IsConnectProtocol(rule.Protocol) {
			logConnectProxyFailure(rule, "", err, "原生代理加速决策失败")
		} else {
			utils.Logger.Error("加速决策失败：所有线路均不可用",
				zap.String("ruleName", rule.Name), zap.Error(err))
		}
		return
	}
	defer winner.conn.Close()
	if err := markConnectClientConnected(conn); err != nil {
		return
	}
	winnerToken := runtime.publishBoostWinnerDecision(cacheDecision, winner.addr)
	cacheDecision = nil
	if entry := utils.Logger.Check(zap.DebugLevel, "建立连接"); entry != nil {
		entry.Write(
			zap.String("ruleName", rule.Name),
			zap.String("remoteAddr", connAddr(conn)),
			zap.String("targetAddr", connAddr(winner.conn)),
			zap.Int64("decisionTime(ms)", time.Since(decisionBegin).Milliseconds()),
			zap.Bool("boostCacheHit", false))
	}
	cancelDecision()
	finishDecision()
	result := relayBidirectional(ctx, conn, winner.conn)
	logRelayResult(rule, conn, winner.conn, result)
	runtime.finishBoostRelay(winnerToken, winner.attempt, result)
}
