package controller

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"moto/config"
	"moto/utils"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"go.uber.org/zap"
)

const (
	// This is a defensive cap for one physical DNS+QUIC setup. The configured
	// rule/attempt deadline remains authoritative whenever it is shorter.
	http3ConnectMaxHandshakeTimeout = 30 * time.Second
	// Match the fixed Chrome transport parameters; keepalive remains shorter
	// so quiet established CONNECT tunnels do not expire at this boundary.
	http3ConnectIdleTimeout        = 30 * time.Second
	http3ConnectKeepAlivePeriod    = 10 * time.Second
	http3ConnectMaxResponseHeaders = 16 << 10
	// Stay below common peer-controlled bidirectional stream ceilings and
	// open another pooled QUIC connection before a long CONNECT can consume all
	// stream credit. The pool remains bounded at the default rule connection cap.
	http3ConnectStreamsPerTransport = 64
	http3ConnectMaxTransportsPerKey = 64
)

var (
	errHTTP3TunnelFastFailed                = fmt.Errorf("HTTP/3 tunnel canceled after sustained stalled I/O once a replacement path was validated: %w", net.ErrClosed)
	errHTTP3CandidateRetrySourceUnavailable = errors.New("HTTP/3 rotation source is no longer serving")
)

type http3ConnectTransportKey struct {
	address    string
	serverName string
}

type http3AddressResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

type http3ConnectTransportSlot struct {
	transport      *http3.Transport
	setupFlights   *http3SetupFlightTracker
	cancelSetup    context.CancelFunc
	closeOnce      sync.Once
	closeRequested atomic.Bool
	preserveFIN    atomic.Bool // a successful upload may still have unacknowledged bytes
	physicalMu     sync.Mutex
	physicalConns  map[*quic.Conn]struct{}
	setupWaiters   map[*http3SetupWaiter]struct{} // guarded by manager.mu
	active         int
	limit          int

	lifecycle          http3TransportLifecycle
	health             http3TransportHealth
	connection         http3StatsConnection
	connectionID       uint64
	generationID       uint64
	idleObserved       bool
	idleReceivedBytes  uint64
	remoteIP           string
	closeObservation   *http3ConnectionCloseObservation
	detector           *http3DegradationDetector
	lastDecision       http3DegradationDecision
	replaces           *http3ConnectTransportSlot
	replacesConnID     uint64
	replacement        *http3ConnectTransportSlot
	rotationFailures   int
	rotationReason     http3DegradationReason
	retryAt            time.Time
	forcedDrainArmed   bool
	forcedDrainConnID  uint64
	forcedDrainMonitor *http3ForcedDrainMonitor
	tunnels            map[*http3TunnelStats]struct{}
	lastSampledPayload uint64

	payloadRead         atomic.Uint64
	payloadWritten      atomic.Uint64
	pendingWrites       atomic.Int64
	maxBlockedWrites    atomic.Int64
	lastPayloadProgress atomic.Int64
	demandStarted       atomic.Int64
}

// A slot can redial without changing its address. A maintenance retry belongs
// to the physical generation whose candidate failed, not any later occupant.
type http3CandidateRetrySource struct {
	slot         *http3ConnectTransportSlot
	connectionID uint64
}

func (slot *http3ConnectTransportSlot) close() {
	if slot == nil {
		return
	}
	slot.closeOnce.Do(func() {
		slot.closeRequested.Store(true)
		// quic-go's Transport.Close waits for an in-flight Dial to return. Cancel
		// the slot-owned physical setup first so retire/reload cannot wait for the
		// entire handshake budget after the last logical user has gone away.
		if slot.cancelSetup != nil {
			slot.cancelSetup()
		}
		slot.closePhysicalConnections()
		if slot.transport != nil {
			_ = slot.transport.Close()
		}
	})
}

// http3SetupDeadlineContextKey carries only the setup deadline into the
// detached HTTP/3 request context. The established CONNECT stream must not
// inherit this deadline, because it may remain active long after route
// selection has completed.
type http3SetupDeadlineContextKey struct{}

type http3SetupRetryKey struct{}

// Distinguish individual CONNECT cancellation from the transport canceling
// its shared dial. Older transports can pass the first request context through.
var errHTTP3RequestCanceled = fmt.Errorf("HTTP/3 request canceled: %w", context.Canceled)

func http3DialAbandoned(ctx context.Context) bool {
	return ctx.Err() != nil && context.Cause(ctx) != errHTTP3RequestCanceled
}

type http3SetupWaiter struct {
	ctx context.Context
	*http3SetupTrace
}

// Only an ordinary, still-pending CONNECT can trigger a second physical dial.
// Pick the longest remaining budget so a second short waiter cannot starve
// the others. Never switch slots or re-enter the pool behind a rule drain.
func (manager *http3ConnectManager) replacementSetupContext(base context.Context, key http3ConnectTransportKey, slot *http3ConnectTransportSlot) context.Context {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.retired || slot.lifecycle != http3TransportServing || slot.closeRequested.Load() || !manager.containsSlotLocked(key, slot) {
		return nil
	}
	now := time.Now()
	var best context.Context
	latest := now
	for waiter := range slot.setupWaiters {
		if waiter.ctx.Err() != nil || waiter.gotConnection.Load() || waiter.wroteHeaders.Load() {
			continue
		}
		deadline, ok := waiter.ctx.Deadline()
		if !ok {
			best = waiter.ctx
			break
		}
		if deadline.After(latest) {
			best, latest = waiter.ctx, deadline
		}
	}
	if best == nil {
		return nil
	}
	return withHTTP3SetupDeadline(base, best)
}

type http3SetupFlight struct {
	sequence uint64
	group    *routeFailureGroup
	failed   bool
}

type http3SetupFlightSnapshot struct {
	sequence uint64
	active   *http3SetupFlight
}

// http3SetupFlightTracker mirrors quic-go's per-host shared connection setup.
// It lets logical waiters attribute their route-health observation to the one
// physical DNS+QUIC dial they shared, even when a waiter deadline wins the race
// against the final transport error.
type http3SetupFlightTracker struct {
	mu       sync.Mutex
	sequence uint64
	active   *http3SetupFlight
	last     *http3SetupFlight
}

type http3SetupError struct {
	cause error
	group *routeFailureGroup
}

func (err *http3SetupError) Error() string {
	if err == nil || err.cause == nil {
		return "HTTP/3 setup failed"
	}
	return err.cause.Error()
}

func (err *http3SetupError) Unwrap() error {
	if err == nil {
		return nil
	}
	return err.cause
}

// http3ConnectManager keeps a bounded HTTP/3 transport pool per configured
// proxy endpoint. Each transport reuses one QUIC connection, while every SOCKS
// CONNECT request gets an independent HTTP/3 stream. Pooling avoids waiting on
// the peer's MAX_STREAMS credit when many long tunnels are active.
type http3ConnectManager struct {
	mu                   sync.Mutex
	observerMu           sync.Mutex
	logger               *zap.Logger // Immutable after construction, including asynchronous callbacks.
	transports           map[http3ConnectTransportKey][]*http3ConnectTransportSlot
	learnedStreamLimits  map[http3ConnectTransportKey]int
	newTransport         func(http3ConnectTransportKey, context.Context) *http3.Transport
	dialCtx              context.Context
	cancelDials          context.CancelFunc
	drains               sync.WaitGroup
	streamsPerTransport  int
	maxTransportsPerKey  int
	retired              bool
	now                  func() time.Time
	healthyRTT           map[http3ConnectTransportKey]time.Duration
	rotationEvents       map[http3RotationMetricKey]uint64
	closeEvents          map[http3ConnectionCloseMetricKey]uint64
	samplerCancel        context.CancelFunc
	samplerDone          chan struct{}
	onDegraded           func(http3ConnectTransportKey, http3DegradationReason)
	onRecovered          func(http3ConnectTransportKey)
	onConnectionDegraded func(http3RuleDegradationEvent)
	onConnectionSample   func(http3RuleSampleEvent)
	onUDPBlackhole       func(http3UDPBlackholeEvent)
	nextGenerationID     uint64
}

func newHTTP3ConnectManager(factory func(http3ConnectTransportKey, context.Context) *http3.Transport) *http3ConnectManager {
	return newHTTP3ConnectManagerWithLogger(factory, utils.Logger)
}

func newHTTP3ConnectManagerWithLogger(
	factory func(http3ConnectTransportKey, context.Context) *http3.Transport,
	logger *zap.Logger,
) *http3ConnectManager {
	dialCtx, cancelDials := context.WithCancel(context.Background())
	if factory == nil {
		factory = newHTTP3ConnectTransportWithOwner
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	return &http3ConnectManager{
		logger:              logger,
		transports:          make(map[http3ConnectTransportKey][]*http3ConnectTransportSlot),
		learnedStreamLimits: make(map[http3ConnectTransportKey]int),
		newTransport:        factory,
		dialCtx:             dialCtx,
		cancelDials:         cancelDials,
		streamsPerTransport: http3ConnectStreamsPerTransport,
		maxTransportsPerKey: http3ConnectMaxTransportsPerKey,
		now:                 time.Now,
		healthyRTT:          make(map[http3ConnectTransportKey]time.Duration),
		rotationEvents:      make(map[http3RotationMetricKey]uint64),
		closeEvents:         make(map[http3ConnectionCloseMetricKey]uint64),
	}
}

func newHTTP3ConnectTransportWithOwner(key http3ConnectTransportKey, owner context.Context) *http3.Transport {
	return newHTTP3ConnectTransportWithResolver(key, owner, net.DefaultResolver)
}

func newHTTP3ConnectTransportWithResolver(
	key http3ConnectTransportKey,
	owner context.Context,
	resolver http3AddressResolver,
) *http3.Transport {
	if owner == nil {
		owner = context.Background()
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	transport := &http3.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			ServerName: key.serverName,
		},
		QUICConfig: &quic.Config{
			ChromeParrot: true,
			// Keep Moto on v1 even when the QUIC library also supports v2.
			Versions:             []quic.Version{quic.Version1},
			HandshakeIdleTimeout: http3ConnectMaxHandshakeTimeout,
			MaxIdleTimeout:       http3ConnectIdleTimeout,
			KeepAlivePeriod:      http3ConnectKeepAlivePeriod,
		},
		DisableCompression:     true,
		MaxResponseHeaderBytes: http3ConnectMaxResponseHeaders,
	}
	// Four paused streams can use 4 x 6 MiB. Keep the initial 15 MiB
	// and reserve two additional stream windows for actual exhaustion.
	// Keep the original ceiling with older versions of the fork.
	if cfg, ok := any(transport.QUICConfig).(interface{ ReserveConnectionWindowIncrease() }); ok {
		transport.QUICConfig.MaxConnectionReceiveWindow = 27 << 20
		cfg.ReserveConnectionWindowIncrease()
	}
	// The slot owns setup, but quic-go also cancels the shared dial when
	// its last waiter leaves. Forward that cancellation through both DNS
	// and QUIC so a later request can promptly start a new physical dial.
	transport.Dial = func(requestCtx context.Context, address string, tlsConfig *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
		deadline := http3SetupDeadline(requestCtx, time.Now())
		dialCtx, cancel := context.WithDeadline(owner, deadline)
		defer cancel()
		stop := context.AfterFunc(requestCtx, func() {
			if http3DialAbandoned(requestCtx) {
				cancel()
			}
		})
		defer stop()
		if http3DialAbandoned(requestCtx) {
			return nil, requestCtx.Err()
		}
		resolved, err := resolveHTTP3DialAddress(dialCtx, resolver, address)
		if err != nil {
			return nil, err
		}
		actualDeadline, ok := dialCtx.Deadline()
		if !ok {
			actualDeadline = deadline
		}
		remaining := time.Until(actualDeadline)
		if remaining <= 0 {
			if err := dialCtx.Err(); err != nil {
				return nil, err
			}
			return nil, context.DeadlineExceeded
		}
		dialQUICConfig := cloneHTTP3QUICConfigForSetup(quicConfig, remaining)
		return dialHTTP3Chrome(dialCtx, resolved, tlsConfig, dialQUICConfig)
	}
	return transport
}

func withHTTP3SetupDeadline(base, attempt context.Context) context.Context {
	if base == nil {
		base = context.Background()
	}
	if attempt == nil {
		return base
	}
	if rule, ok := connectProxyRuleNameFromContext(attempt); ok {
		base = withConnectProxyRuleName(base, rule)
	}
	// A replacement can have no caller deadline. Mask the expired
	// first budget while retaining the transport's cancellation signal.
	deadline, _ := attempt.Deadline()
	return context.WithValue(base, http3SetupDeadlineContextKey{}, deadline)
}

func http3SetupDeadlineFromContext(ctx context.Context) (time.Time, bool) {
	if ctx == nil {
		return time.Time{}, false
	}
	deadline, ok := ctx.Value(http3SetupDeadlineContextKey{}).(time.Time)
	return deadline, ok && !deadline.IsZero()
}

func http3SetupDeadline(ctx context.Context, now time.Time) time.Time {
	maximum := now.Add(http3ConnectMaxHandshakeTimeout)
	if deadline, ok := http3SetupDeadlineFromContext(ctx); ok && deadline.Before(maximum) {
		return deadline
	}
	if ctx != nil {
		if deadline, ok := ctx.Deadline(); ok && deadline.Before(maximum) {
			return deadline
		}
	}
	return maximum
}

func cloneHTTP3QUICConfigForSetup(source *quic.Config, timeout time.Duration) *quic.Config {
	var cloned *quic.Config
	if source == nil {
		cloned = &quic.Config{}
	} else {
		cloned = source.Clone()
	}
	cloned.HandshakeIdleTimeout = timeout
	return cloned
}

func (tracker *http3SetupFlightTracker) begin() *http3SetupFlight {
	if tracker == nil {
		return nil
	}
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	tracker.sequence++
	flight := &http3SetupFlight{
		sequence: tracker.sequence,
		group:    newRouteFailureGroup(),
	}
	tracker.active = flight
	return flight
}

func (tracker *http3SetupFlightTracker) finish(flight *http3SetupFlight, err error) {
	if tracker == nil || flight == nil {
		return
	}
	tracker.mu.Lock()
	flight.failed = err != nil
	if tracker.active == flight {
		tracker.active = nil
	}
	tracker.last = flight
	tracker.mu.Unlock()
}

func (tracker *http3SetupFlightTracker) snapshot() http3SetupFlightSnapshot {
	if tracker == nil {
		return http3SetupFlightSnapshot{}
	}
	tracker.mu.Lock()
	snapshot := http3SetupFlightSnapshot{sequence: tracker.sequence, active: tracker.active}
	tracker.mu.Unlock()
	return snapshot
}

func (tracker *http3SetupFlightTracker) failureGroupAfter(snapshot http3SetupFlightSnapshot) *routeFailureGroup {
	if tracker == nil {
		return nil
	}
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if snapshot.active != nil {
		if tracker.active == snapshot.active || (tracker.last == snapshot.active && tracker.last.failed) {
			return snapshot.active.group
		}
		return nil
	}
	if tracker.active != nil && tracker.active.sequence > snapshot.sequence {
		return tracker.active.group
	}
	if tracker.last != nil && tracker.last.sequence > snapshot.sequence && tracker.last.failed {
		return tracker.last.group
	}
	return nil
}

func instrumentHTTP3SetupFlights(
	key http3ConnectTransportKey,
	transport *http3.Transport,
	tracker *http3SetupFlightTracker,
	observeDial func(*quic.Conn, error),
) {
	if transport == nil || tracker == nil || transport.Dial == nil {
		return
	}
	originalDial := transport.Dial
	dialOnce := func(ctx context.Context, address string, tlsConfig *tls.Config, quicConfig *quic.Config) (*quic.Conn, error, bool) {
		start := time.Now()
		flight := tracker.begin()
		connection, err := originalDial(ctx, address, tlsConfig, quicConfig)
		expired := false
		// The QUIC idle timer can fire alongside the setup deadline.
		// Only an elapsed, caller-limited budget can allow a replacement.
		var idle *quic.IdleTimeoutError
		var handshake *quic.HandshakeTimeoutError
		if connection == nil && (errors.Is(err, context.DeadlineExceeded) ||
			errors.As(err, &idle) || errors.As(err, &handshake)) {
			deadline, ok := http3SetupDeadlineFromContext(ctx)
			expired = ok && deadline.Before(start.Add(http3ConnectMaxHandshakeTimeout)) && !time.Now().Before(deadline)
		}
		tracker.finish(flight, err)
		if observeDial != nil {
			observeDial(connection, err)
		}
		if rule, ok := connectProxyRuleNameFromContext(ctx); ok {
			metricConnectProxyHandshake(rule, key.address, connectProxyAttemptOutcome(err))
		}
		if err == nil {
			return connection, nil, false
		}
		return connection, &http3SetupError{cause: err, group: flight.group}, expired
	}
	transport.Dial = func(ctx context.Context, address string, tlsConfig *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
		connection, err, expired := dialOnce(ctx, address, tlsConfig, quicConfig)
		// Stay inside quic-go's single shared Dial. No stream or CONNECT
		// exists yet, even if the replacement fails immediately. An early
		// network timeout or the physical handshake cap is final.
		// Once quic-go cancels an abandoned dial, a new caller may
		// already be waiting for it to leave the cache. That caller is
		// registered on the slot but cannot join the canceled dial.
		if !expired || http3DialAbandoned(ctx) {
			return connection, err
		}
		replacement, _ := ctx.Value(http3SetupRetryKey{}).(func(context.Context) context.Context)
		if replacement == nil {
			return connection, err
		}
		next := replacement(ctx)
		if next == nil || http3DialAbandoned(ctx) {
			return connection, err
		}
		connection, err, _ = dialOnce(next, address, tlsConfig, quicConfig)
		return connection, err
	}
}

func http3SetupFailureGroup(err error) *routeFailureGroup {
	var setupErr *http3SetupError
	if errors.As(err, &setupErr) && setupErr != nil {
		return setupErr.group
	}
	return nil
}

func resolveHTTP3DialAddress(ctx context.Context, resolver http3AddressResolver, address string) (string, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("split HTTP/3 proxy address: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid HTTP/3 proxy port %q", portText)
	}
	if net.ParseIP(host) != nil {
		return address, nil
	}
	addresses, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", fmt.Errorf("resolve HTTP/3 proxy %q: %w", host, err)
	}
	if len(addresses) == 0 {
		return "", fmt.Errorf("resolve HTTP/3 proxy %q: no addresses", host)
	}
	selected := addresses[0]
	for _, candidate := range addresses {
		if candidate.IP.To4() != nil {
			selected = candidate
			break
		}
	}
	resolvedHost := selected.IP.String()
	if selected.Zone != "" {
		resolvedHost += "%" + selected.Zone
	}
	return net.JoinHostPort(resolvedHost, portText), nil
}

func (manager *http3ConnectManager) transportLimitLocked() int {
	if manager.maxTransportsPerKey > 0 {
		return manager.maxTransportsPerKey
	}
	return http3ConnectMaxTransportsPerKey
}

func (manager *http3ConnectManager) acquireTransport(
	key http3ConnectTransportKey,
) (*http3.Transport, *http3ConnectTransportSlot, func(), error) {
	manager.mu.Lock()
	streamsPerTransport := manager.streamsPerTransport
	if streamsPerTransport <= 0 {
		streamsPerTransport = http3ConnectStreamsPerTransport
	}
	if learned := manager.learnedStreamLimits[key]; learned > 0 && learned < streamsPerTransport {
		streamsPerTransport = learned
	}
	maxTransports := manager.transportLimitLocked()
	var selected *http3ConnectTransportSlot
	for _, slot := range manager.transports[key] {
		if slot == nil {
			continue
		}
		if slot.lifecycle == http3TransportWarming && slot.active == 0 {
			selected = slot
			break
		}
	}
	// Only one request is allowed to exercise a warming candidate. While that
	// canary is in flight, later requests continue on a verified serving slot.
	if selected == nil {
		for _, slot := range manager.transports[key] {
			if slot != nil && slot.transport != nil && slot.lifecycle == http3TransportServing && slot.active < slot.limit &&
				(selected == nil || http3TransportHealthRank(slot.health) < http3TransportHealthRank(selected.health) ||
					http3TransportHealthRank(slot.health) == http3TransportHealthRank(selected.health) && slot.active < selected.active) {
				selected = slot
			}
		}
	}
	if selected == nil {
		if len(manager.transports[key]) >= maxTransports {
			manager.mu.Unlock()
			return nil, nil, nil, fmt.Errorf("%w: %d HTTP/3 transports reached their active tunnel limits (initial limit %d)",
				errConnectProxyProtocolCapacity, maxTransports, streamsPerTransport)
		}
		var createErr error
		selected, createErr = manager.newTransportSlotLocked(key, http3TransportServing, streamsPerTransport)
		if createErr != nil {
			manager.mu.Unlock()
			return nil, nil, nil, createErr
		}
	}
	selected.reserveLocked()
	manager.mu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			manager.releaseTransport(key, selected)
		})
	}
	return selected.transport, selected, release, nil
}

// acquireHTTP3CandidateRetrySource reserves exactly the verified serving slot
// that a failed warming candidate was intended to replace. It must never fall
// through to the general pool allocator: the rule breaker may have moved that
// source to draining while the candidate handshake was in flight, and creating
// a fresh H3 slot here would bypass a newly committed H2 cooldown.
func (manager *http3ConnectManager) acquireHTTP3CandidateRetrySource(
	key http3ConnectTransportKey,
	retry *http3CandidateRetrySource,
) (*http3.Transport, *http3ConnectTransportSlot, func(), error) {
	if manager == nil || retry == nil || retry.slot == nil {
		return nil, nil, nil, errHTTP3CandidateRetrySourceUnavailable
	}
	manager.mu.Lock()
	source := retry.slot
	limit := source.limit
	if limit <= 0 {
		limit = manager.streamsPerTransport
		if limit <= 0 {
			limit = http3ConnectStreamsPerTransport
		}
	}
	if manager.retired || !manager.containsSlotLocked(key, source) || source.transport == nil ||
		source.connectionID != retry.connectionID || source.lifecycle != http3TransportServing || source.active >= limit {
		manager.mu.Unlock()
		return nil, nil, nil, errHTTP3CandidateRetrySourceUnavailable
	}
	source.reserveLocked()
	manager.mu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			manager.releaseTransport(key, source)
		})
	}
	return source.transport, source, release, nil
}

func http3TransportHealthRank(health http3TransportHealth) int {
	switch health {
	case http3TransportHealthy:
		return 0
	case http3TransportSuspect:
		return 1
	case http3TransportDegraded:
		return 2
	default:
		return 3
	}
}

func (slot *http3ConnectTransportSlot) reserveLocked() {
	// A request arriving after physical close belongs to the next dial. Keep
	// the idle evidence until the old generation's watcher has run.
	if slot.active == 0 && slot.connection != nil && slot.connection.Context().Err() == nil {
		slot.idleObserved = false
	}
	slot.active++
}

// Called at the beginning of an idle interval, under manager.mu. A later
// remote CLOSE datagram must advance BytesReceived beyond this point. quic-go
// accounts for the datagram before it wakes interrupted streams, which may
// release their leases even before the connection Context is canceled.
func (slot *http3ConnectTransportSlot) observeIdleLocked() {
	if slot.connection != nil && slot.connection.Context().Err() == nil {
		slot.idleReceivedBytes = slot.connection.ConnectionStats().BytesReceived
		slot.idleObserved = true
	}
}

func (manager *http3ConnectManager) releaseTransport(
	key http3ConnectTransportKey,
	slot *http3ConnectTransportSlot,
) {
	if manager == nil || slot == nil {
		return
	}
	var closeSlot *http3ConnectTransportSlot
	manager.mu.Lock()
	if slot.active > 0 {
		slot.active--
		if slot.active == 0 {
			slot.observeIdleLocked()
		}
	}
	if slot.active == 0 {
		remove := manager.retired || slot.lifecycle == http3TransportDraining || slot.lifecycle == http3TransportFailed
		// Concurrent RoundTrips may have redialed before an earlier error was
		// observed, including an error racing with caller cancellation. Once all
		// logical users leave, retire the whole slot instead of retaining hidden
		// idle physical connections behind the Transport's current cache entry.
		remove = remove || slot.hasMultiplePhysicalConnections()
		if slot.lifecycle == http3TransportServing && !remove {
			// A short canary can finish while another serving connection
			// is still degraded. Keep the best reusable connection.
			for _, candidate := range manager.transports[key] {
				if candidate != nil && candidate != slot && candidate.lifecycle == http3TransportServing &&
					http3TransportHealthRank(candidate.health) <= http3TransportHealthRank(slot.health) {
					remove = true
					break
				}
			}
		}
		if remove && manager.removeSlotLocked(key, slot) {
			closeSlot = slot
		}
	}
	manager.mu.Unlock()
	if closeSlot != nil {
		manager.closeIdleTransport(closeSlot)
	}
}

// retire closes idle QUIC transports immediately and arranges for active
// transports to close as soon as their last CONNECT stream releases its slot.
// Existing tunnels remain intact while unrelated old-generation connections
// can no longer pin a warm UDP socket indefinitely.
func (manager *http3ConnectManager) retire() {
	if manager == nil {
		return
	}
	manager.mu.Lock()
	manager.retired = true
	samplerCancel, samplerDone := manager.detachHTTP3SamplerLocked()
	var closeSlots []*http3ConnectTransportSlot
	for key, slots := range manager.transports {
		kept := slots[:0]
		for _, slot := range slots {
			if slot != nil {
				slot.lifecycle = http3TransportDraining
			}
			if slot != nil && slot.active > 0 {
				kept = append(kept, slot)
				continue
			}
			if slot != nil {
				closeSlots = append(closeSlots, slot)
			}
		}
		clear(slots[len(kept):])
		if len(kept) == 0 {
			delete(manager.transports, key)
		} else {
			manager.transports[key] = kept
		}
	}
	manager.mu.Unlock()
	stopHTTP3Sampler(samplerCancel, samplerDone)
	for _, slot := range closeSlots {
		manager.closeIdleTransport(slot)
	}
}

// noteStreamCreditTimeout adapts to peers advertising fewer bidirectional
// streams than Moto's conservative initial limit. A timeout while another long
// tunnel is active may be OpenStreamSync waiting for MAX_STREAMS. Lower this
// slot to the already-proven concurrency; the next request opens a fresh QUIC
// connection. If the real cause was network loss, that fresh connection fails
// without siblings and is classified as a transport failure normally.
func (manager *http3ConnectManager) noteStreamCreditTimeout(
	key http3ConnectTransportKey,
	slot *http3ConnectTransportSlot,
) bool {
	if manager == nil || slot == nil {
		return false
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if slot.active <= 1 {
		return false
	}
	observedLimit := slot.active - 1
	if observedLimit < 1 {
		observedLimit = 1
	}
	if slot.limit == 0 || observedLimit < slot.limit {
		slot.limit = observedLimit
	}
	if learned := manager.learnedStreamLimits[key]; learned == 0 || observedLimit < learned {
		manager.learnedStreamLimits[key] = observedLimit
		for _, candidate := range manager.transports[key] {
			if candidate != nil && (candidate.limit == 0 || observedLimit < candidate.limit) {
				candidate.limit = observedLimit
			}
		}
	}
	return true
}

func (manager *http3ConnectManager) dial(ctx context.Context, target *config.Target, destination string) (net.Conn, error) {
	return manager.dialWithCandidateRetrySource(ctx, target, destination, nil)
}

func (manager *http3ConnectManager) dialWithCandidateRetrySource(
	ctx context.Context,
	target *config.Target,
	destination string,
	retrySource *http3CandidateRetrySource,
) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if target == nil || target.ConnectProxy == nil {
		return nil, errors.New("HTTP/3 CONNECT target is not configured")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := http3ConnectKey(target)
	var transport *http3.Transport
	var transportSlot *http3ConnectTransportSlot
	var releaseTransport func()
	var err error
	if retrySource != nil {
		transport, transportSlot, releaseTransport, err = manager.acquireHTTP3CandidateRetrySource(key, retrySource)
	} else if http3RuleProbationFromContext(ctx) {
		transport, transportSlot, releaseTransport, err = manager.acquireHTTP3RuleProbationTransport(key)
	} else {
		transport, transportSlot, releaseTransport, err = manager.acquireTransport(key)
	}
	if err != nil {
		return nil, err
	}
	managedProbe := http3ManagedProbeFromContext(ctx)
	trace := new(http3SetupTrace)
	waiter := &http3SetupWaiter{ctx: ctx, http3SetupTrace: trace}
	manager.mu.Lock()
	candidateAttempt := transportSlot.lifecycle == http3TransportWarming
	selectedLifecycle := transportSlot.lifecycle
	selectedHealth := transportSlot.health
	// A managed probe and an ordinary H3-only request may share a
	// serving slot. Only ordinary waiters are eligible to fund a new
	// dial, regardless of which caller actually started the first one.
	sharedSetup := !manager.retired && selectedLifecycle == http3TransportServing && retrySource == nil && !http3RuleProbationFromContext(ctx)
	ordinarySetup := sharedSetup && !managedProbe
	if ordinarySetup {
		trace.startLocked(ctx, transportSlot)
		if transportSlot.setupWaiters == nil {
			transportSlot.setupWaiters = make(map[*http3SetupWaiter]struct{})
		}
		transportSlot.setupWaiters[waiter] = struct{}{}
	}
	manager.mu.Unlock()
	if managedProbe && selectedLifecycle == http3TransportServing && selectedHealth == http3TransportDegraded {
		releaseTransport()
		return nil, fmt.Errorf("%w: no healthy HTTP/3 recovery candidate is ready", errConnectProxyProtocolCoolingDown)
	}

	requestReader, requestWriter := io.Pipe()
	uploadDone := make(chan struct{})
	streamBase := withHTTP3SetupDeadline(context.Background(), ctx)
	if sharedSetup {
		streamBase = context.WithValue(streamBase, http3SetupRetryKey{}, func(base context.Context) context.Context {
			return manager.replacementSetupContext(base, key, transportSlot)
		})
	}
	streamCtx, cancelRequest := context.WithCancelCause(streamBase)
	cancelStream := func() { cancelRequest(errHTTP3RequestCanceled) }
	streamCtx = httptrace.WithClientTrace(streamCtx, &httptrace.ClientTrace{
		GetConn: trace.getConn,
		GotConn: func(httptrace.GotConnInfo) {
			trace.gotConnection.Store(true)
		},
		WroteHeaders: trace.onWroteHeaders,
		WroteRequest: func(httptrace.WroteRequestInfo) {
			// The pipe is not replayable. A retry before opening a stream
			// never starts an upload or calls WroteRequest.
			close(uploadDone)
		},
	})
	// Stop forwarding cancellation as soon as the tunnel is established.
	// There is no need to keep a watcher goroutine per pending CONNECT.
	stopSetup := context.AfterFunc(ctx, cancelStream)
	if ctx.Err() != nil {
		cancelStream()
	}
	request := &http.Request{
		Method:        http.MethodConnect,
		URL:           &url.URL{Scheme: "https", Host: target.Address},
		Host:          destination,
		Header:        make(http.Header),
		Body:          requestReader,
		ContentLength: -1,
	}
	request = request.WithContext(streamCtx)
	if auth := target.ConnectProxy.BasicAuth; auth != nil {
		token := base64.StdEncoding.EncodeToString([]byte(auth.Username + ":" + auth.Password))
		request.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	request.Header.Set("User-Agent", connectProxyChromeUserAgent)

	setupFlightSnapshot := transportSlot.setupFlights.snapshot()
	response, err := transport.RoundTrip(request)
	if !stopSetup() {
		// The callback may still be scheduled. Complete cancellation here
		// before inspecting the stream's state. CancelFunc is idempotent.
		cancelStream()
	}
	if ordinarySetup {
		manager.mu.Lock()
		delete(transportSlot.setupWaiters, waiter)
		drained := err != nil && manager.drainSilentHTTP3Locked(key, transportSlot, waiter)
		manager.mu.Unlock()
		if drained {
			if fallback := connectFallbackFromContext(ctx); fallback != nil {
				fallback.ConfirmFallbackSilence()
			}
		}
	}
	if err != nil {
		setupErr := err
		callerErr := ctx.Err()
		if callerErr == nil && sharedSetup && !trace.gotConnection.Load() {
			// The physical dial and this caller have independent timers.
			// A replacement dial can fail after our deadline but before
			// our timer runs. Only live waiters own that failure.
			if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
				callerErr = context.DeadlineExceeded
			}
		}
		if callerErr != nil {
			// streamCtx is detached after setup so a successful tunnel survives
			// its decision context. During setup the callback cancels streamCtx;
			// restore the parent's cause so deadlines are not mislabeled as a
			// harmless Boost-loser cancellation.
			setupErr = callerErr
		}
		if !trace.gotConnection.Load() && http3SetupFailureGroup(setupErr) == nil {
			if group := transportSlot.setupFlights.failureGroupAfter(setupFlightSnapshot); group != nil {
				setupErr = &http3SetupError{cause: setupErr, group: group}
			}
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && trace.gotConnection.Load() &&
			!trace.wroteHeaders.Load() && manager.noteStreamCreditTimeout(key, transportSlot) {
			setupErr = errors.Join(errConnectProxyProtocolCapacity, setupErr)
		}
		candidateFailed := false
		var candidateRetrySource *http3CandidateRetrySource
		// A stalled replacement handshake must back off or every serial
		// request selects it again. A canceled hedge or a CONNECT already
		// waiting for a destination response is inconclusive.
		if candidateAttempt && (callerErr == nil || callerErr == context.DeadlineExceeded && !trace.gotConnection.Load()) {
			candidateRetrySource, candidateFailed = manager.markHTTP3CandidateFailed(key, transportSlot, setupErr)
		}
		if callerErr == nil && ctx.Err() == nil && streamCtx.Err() == nil {
			manager.drainHTTP3ErroredTransport(key, transportSlot)
		}
		releaseTransport()
		cancelStream()
		_ = requestWriter.CloseWithError(setupErr)
		_ = requestReader.CloseWithError(setupErr)
		if candidateFailed && candidateRetrySource != nil && ctx.Err() == nil && !managedProbe && !http3RuleProbationFromContext(ctx) {
			// The canary is an internal maintenance choice. If it fails while the
			// exact verified old transport is still available, retry this untouched
			// CONNECT request there instead of leaking the maintenance failure into
			// H2 fallback, route health, or the browser. The exact-slot reservation
			// prevents a concurrent blackhole drain from creating a fresh H3 transport
			// behind an already committed rule cooldown. Rule-level probation is
			// already the exclusive recovery attempt, so its failure must return to
			// dialForRule instead of recursively creating replacement candidates.
			connection, retryErr := manager.dialWithCandidateRetrySource(ctx, target, destination, candidateRetrySource)
			if errors.Is(retryErr, errHTTP3CandidateRetrySourceUnavailable) {
				return nil, setupErr
			}
			return connection, retryErr
		}
		return nil, setupErr
	}
	// Any syntactically valid HTTP response proves the warming QUIC path before
	// application policy (including 403/503) is interpreted.
	if candidateAttempt {
		manager.promoteHTTP3Candidate(key, transportSlot)
	}
	manager.noteHTTP3ServingTakeoverValidated(key, transportSlot)
	if ctx.Err() != nil {
		releaseTransport()
		cancelStream()
		_ = response.Body.Close()
		_ = requestWriter.CloseWithError(ctx.Err())
		return nil, ctx.Err()
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		statusErr := newConnectProxyStatusError(config.ConnectProxyH3, target.Address, response)
		releaseTransport()
		cancelStream()
		_ = response.Body.Close()
		_ = requestWriter.CloseWithError(errors.New("CONNECT proxy rejected stream"))
		return nil, statusErr
	}
	ruleName, _ := connectProxyRuleNameFromContext(ctx)
	tunnelStats := &http3TunnelStats{
		slot:        transportSlot,
		ruleName:    ruleName,
		target:      target,
		destination: destination,
	}
	conn := &http3TunnelConn{
		reader:     response.Body,
		writer:     requestWriter,
		cancel:     cancelStream,
		remoteAddr: tunnelAddr{network: config.ConnectProxyH3, value: target.Address},
		stats:      tunnelStats,
	}
	conn.release = func() {
		manager.unregisterHTTP3Tunnel(transportSlot, tunnelStats)
		releaseTransport()
	}
	conn.finishUpload = func() {
		transportSlot.preserveFIN.Store(true)
		manager.finishHTTP3Upload(uploadDone, cancelStream, conn.release)
	}
	tunnelStats.fastFail = func() bool {
		_, closed := conn.closeWithCause(errHTTP3TunnelFastFailed)
		return closed
	}
	manager.registerHTTP3Tunnel(tunnelStats)
	return conn, nil
}

// close is called only after a routing generation has no leased client
// streams. Closing (rather than merely idling) also releases the UDP socket.
func (manager *http3ConnectManager) close() {
	if manager == nil {
		return
	}
	if manager.cancelDials != nil {
		manager.cancelDials()
	}
	manager.mu.Lock()
	manager.retired = true
	samplerCancel, samplerDone := manager.detachHTTP3SamplerLocked()
	var closeSlots []*http3ConnectTransportSlot
	for _, slots := range manager.transports {
		for _, slot := range slots {
			if slot != nil {
				closeSlots = append(closeSlots, slot)
			}
		}
	}
	manager.transports = make(map[http3ConnectTransportKey][]*http3ConnectTransportSlot)
	manager.learnedStreamLimits = make(map[http3ConnectTransportKey]int)
	manager.healthyRTT = make(map[http3ConnectTransportKey]time.Duration)
	manager.mu.Unlock()
	stopHTTP3Sampler(samplerCancel, samplerDone)
	for _, slot := range closeSlots {
		slot.close()
	}
	manager.drains.Wait()
}

type http3TunnelConn struct {
	reader               io.ReadCloser
	writer               *io.PipeWriter
	cancel               context.CancelFunc
	release              func()
	finishUpload         func()
	readEOF, writeClosed atomic.Bool
	remoteAddr           net.Addr
	closeOnce            sync.Once
	fastFailed           atomic.Bool
	stats                *http3TunnelStats
}

func (conn *http3TunnelConn) http3RuleProbationBinding() (http3RuleProbationBinding, bool) {
	if conn == nil || conn.stats == nil || conn.stats.slot == nil {
		return http3RuleProbationBinding{}, false
	}
	binding := conn.stats.probation
	if binding.generationID == 0 {
		return http3RuleProbationBinding{}, false
	}
	return binding, true
}

func (conn *http3TunnelConn) Read(buffer []byte) (int, error) {
	conn.stats.beginRead()
	read, err := conn.reader.Read(buffer)
	conn.stats.finishRead(read)
	if err == io.EOF {
		conn.readEOF.Store(true)
	}
	if err != nil && conn.fastFailed.Load() {
		return read, errHTTP3TunnelFastFailed
	}
	return read, err
}

func (conn *http3TunnelConn) Write(buffer []byte) (int, error) {
	conn.stats.beginWrite()
	written, err := conn.writer.Write(buffer)
	conn.stats.finishWrite(written)
	if err != nil && conn.fastFailed.Load() {
		return written, errHTTP3TunnelFastFailed
	}
	return written, err
}

func (conn *http3TunnelConn) CloseWrite() error {
	if conn.writer == nil {
		return nil
	}
	if err := conn.writer.Close(); err != nil {
		return err
	}
	conn.writeClosed.Store(true)
	return nil
}

func (conn *http3TunnelConn) Close() error {
	closeErr, _ := conn.closeWithCause(nil)
	return closeErr
}

func (conn *http3TunnelConn) closeWithCause(cause error) (error, bool) {
	var closeErr error
	closed := false
	conn.closeOnce.Do(func() {
		closed = true
		if cause != nil {
			conn.fastFailed.Store(true)
		}
		graceful := cause == nil && conn.finishUpload != nil && conn.readEOF.Load() && conn.writeClosed.Load()
		if !graceful && conn.cancel != nil {
			conn.cancel()
		}
		if conn.writer != nil {
			if cause != nil {
				closeErr = conn.writer.CloseWithError(cause)
			} else {
				closeErr = conn.writer.Close()
			}
		}
		if conn.reader != nil {
			if err := conn.reader.Close(); closeErr == nil {
				closeErr = err
			}
		}
		if graceful {
			conn.finishUpload()
		} else if conn.release != nil {
			conn.release()
		}
	})
	return closeErr, closed
}

func (conn *http3TunnelConn) LocalAddr() net.Addr {
	return tunnelAddr{network: config.ConnectProxyH3, value: "local"}
}

func (conn *http3TunnelConn) RemoteAddr() net.Addr { return conn.remoteAddr }

func (conn *http3TunnelConn) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (conn *http3TunnelConn) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (conn *http3TunnelConn) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }
