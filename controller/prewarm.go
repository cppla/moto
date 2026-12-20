package controller

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"moto/config"
	"moto/utils"

	"go.uber.org/zap"
)

const (
	prewarmInitialSize       = 4
	prewarmPerTargetMax      = 32
	prewarmMaxConcurrentDial = 4
	prewarmGlobalDialLimit   = 32
	prewarmIdleTTL           = 30 * time.Second
	prewarmRetryMin          = 100 * time.Millisecond
	prewarmRetryMax          = 5 * time.Second
	prewarmMaintenancePeriod = 250 * time.Millisecond
)

type idlePrewarmConn struct {
	conn      net.Conn
	idleSince time.Time
}

// prewarmPool maintains a bounded number of short-lived idle connections for
// one target. A single reconciler owns replenishment decisions, while warming
// tracks the small, bounded number of concurrent dials.
type prewarmPool struct {
	manager *prewarmManager
	addr    string
	desired int

	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
	dial   func(context.Context, string) (net.Conn, error)
	wg     sync.WaitGroup

	mu        sync.Mutex
	idle      []idlePrewarmConn
	rules     map[string]*config.Rule
	warming   int
	failures  int
	nextRetry time.Time
	stopped   bool
}

// initPrewarm 会为规则中的每个目标开启后台保温。
func initPrewarm(rule *config.Rule) {
	defaultRoutingRuntime.prewarm.init(rule)
}

func (manager *prewarmManager) init(rule *config.Rule) {
	if rule == nil || !rule.Prewarm {
		return
	}
	if !prewarmReuseSupported {
		utils.Logger.Warn("当前平台不支持安全的预热连接复用，改用新连接",
			zap.String("ruleName", rule.Name))
		return
	}
	for _, target := range rule.Targets {
		manager.ensureForRule(rule, target.Address, prewarmInitialSize)
	}
}

func clampPrewarmDesired(desired int) int {
	if desired < 1 {
		return 1
	}
	if desired > prewarmPerTargetMax {
		return prewarmPerTargetMax
	}
	return desired
}

func newPrewarmPool(addr string, desired int) *prewarmPool {
	return defaultRoutingRuntime.prewarm.newPool(addr, desired)
}

func (manager *prewarmManager) newPool(addr string, desired int) *prewarmPool {
	ctx, cancel := context.WithCancel(context.Background())
	return &prewarmPool{
		manager: manager,
		addr:    addr,
		desired: clampPrewarmDesired(desired),
		ctx:     ctx,
		cancel:  cancel,
		wake:    make(chan struct{}, 1),
		dial:    DialFastContext,
		rules:   make(map[string]*config.Rule),
	}
}

func (p *prewarmPool) start() {
	p.wg.Add(1)
	go p.maintain()
	p.signal()
}

func (manager *prewarmManager) ensureForRule(rule *config.Rule, addr string, desired int) *prewarmPool {
	desired = clampPrewarmDesired(desired)
	manager.mu.Lock()
	pool := manager.pools[addr]
	if pool == nil {
		pool = manager.newPool(addr, desired)
		if rule != nil {
			pool.rules[manager.runtime.routes.ruleID(rule)] = rule
		}
		manager.pools[addr] = pool
		pool.start()
		manager.mu.Unlock()
		return pool
	}
	manager.mu.Unlock()

	pool.mu.Lock()
	if rule != nil {
		pool.rules[manager.runtime.routes.ruleID(rule)] = rule
	}
	if desired > pool.desired {
		pool.desired = desired
	}
	pool.mu.Unlock()
	pool.signal()
	return pool
}

func (p *prewarmPool) signal() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *prewarmPool) maintain() {
	defer p.wg.Done()
	ticker := time.NewTicker(prewarmMaintenancePeriod)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.wake:
		case <-ticker.C:
		}
		p.reconcile(time.Now())
	}
}

func (p *prewarmPool) reconcile(now time.Time) {
	var expired []net.Conn
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	kept := p.idle[:0]
	for _, idle := range p.idle {
		if now.Sub(idle.idleSince) >= prewarmIdleTTL {
			expired = append(expired, idle.conn)
			continue
		}
		kept = append(kept, idle)
	}
	p.idle = kept
	// An idle TCP connection predating an outage is not evidence that the path
	// recovered. Drain the shared target pool as soon as any associated rule has
	// an open circuit, and pause replenishment until foreground traffic completes
	// a fresh half-open probe.
	routeUnavailable := false
	for _, rule := range p.rules {
		if p.manager.runtime.health.unhealthy(rule, p.addr) ||
			p.manager.runtime.routes.snapshot(rule, p.addr, now).CircuitOpen {
			routeUnavailable = true
			break
		}
	}
	if routeUnavailable {
		for _, idle := range p.idle {
			expired = append(expired, idle.conn)
		}
		p.idle = nil
	}

	need := p.desired - len(p.idle) - p.warming
	capacity := prewarmMaxConcurrentDial - p.warming
	if need > capacity {
		need = capacity
	}
	if routeUnavailable || now.Before(p.nextRetry) || need < 0 {
		need = 0
	}
	reserved := 0
	for reserved < need {
		select {
		case p.manager.dialSem <- struct{}{}:
			reserved++
		default:
			need = reserved
			goto slotsReserved
		}
	}
slotsReserved:
	need = reserved
	if need > 0 {
		p.warming += need
		p.wg.Add(need)
	}
	p.mu.Unlock()

	for _, conn := range expired {
		_ = conn.Close()
	}
	for i := 0; i < need; i++ {
		go p.dialOne()
	}
}

func prewarmBackoff(failures int) time.Duration {
	if failures <= 1 {
		return prewarmRetryMin
	}
	backoff := prewarmRetryMin
	for i := 1; i < failures && backoff < prewarmRetryMax; i++ {
		backoff *= 2
		if backoff >= prewarmRetryMax {
			return prewarmRetryMax
		}
	}
	return backoff
}

// dialOne adds at most one connection to the idle pool. Failures only update
// the next retry deadline; no retry goroutine sleeps or recursively respawns.
func (p *prewarmPool) dialOne() {
	defer p.wg.Done()
	defer func() { <-p.manager.dialSem }()

	p.mu.Lock()
	rules := make([]*config.Rule, 0, len(p.rules))
	for _, rule := range p.rules {
		rules = append(rules, rule)
	}
	p.mu.Unlock()
	type trackedAttempt struct {
		rule    *config.Rule
		attempt routeAttempt
	}
	attempts := make([]trackedAttempt, 0, len(rules))
	started := time.Now()
	for _, rule := range rules {
		if p.manager.runtime.health.unhealthy(rule, p.addr) {
			continue
		}
		attempt, err := p.manager.runtime.routes.beginWithProbePolicy(rule, p.addr, started, false)
		if err == nil {
			attempts = append(attempts, trackedAttempt{rule: rule, attempt: attempt})
		}
	}
	if len(rules) > 0 && len(attempts) == 0 {
		p.mu.Lock()
		p.warming--
		p.mu.Unlock()
		p.signal()
		return
	}

	var conn net.Conn
	err := p.ctx.Err()
	if err == nil {
		conn, err = p.dial(p.ctx, p.addr)
	}
	if err == nil && conn == nil {
		err = errors.New("prewarm dial returned a nil connection")
	}
	now := time.Now()
	latency := now.Sub(started)
	for _, tracked := range attempts {
		routeObserve(tracked.attempt, latency, err, now)
		metricDial(tracked.rule.Name, p.addr, latency, err)
	}

	p.mu.Lock()
	p.warming--
	if p.stopped {
		p.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	if err != nil {
		p.failures++
		p.nextRetry = now.Add(prewarmBackoff(p.failures))
		p.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		if p.ctx.Err() == nil {
			utils.Logger.Warn("预热连接失败", zap.String("target", p.addr), zap.Error(err))
		}
		return
	}
	p.failures = 0
	p.nextRetry = time.Time{}
	if len(p.idle) >= p.desired {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	p.idle = append(p.idle, idlePrewarmConn{conn: conn, idleSince: now})
	p.mu.Unlock()
	p.signal()
}

// acquirePrewarmed removes expired idle connections before returning the most
// recently established one.
func acquirePrewarmed(addr string) (net.Conn, bool) {
	return defaultRoutingRuntime.prewarm.acquire(addr)
}

func (manager *prewarmManager) acquire(addr string) (net.Conn, bool) {
	manager.mu.Lock()
	pool := manager.pools[addr]
	manager.mu.Unlock()
	if pool == nil {
		return nil, false
	}

	now := time.Now()
	var expired []net.Conn
	pool.mu.Lock()
	if pool.stopped {
		pool.mu.Unlock()
		return nil, false
	}
	kept := pool.idle[:0]
	for _, idle := range pool.idle {
		if now.Sub(idle.idleSince) >= prewarmIdleTTL {
			expired = append(expired, idle.conn)
			continue
		}
		kept = append(kept, idle)
	}
	pool.idle = kept
	var conn net.Conn
	for n := len(pool.idle); n > 0; n = len(pool.idle) {
		candidate := pool.idle[n-1].conn
		pool.idle = pool.idle[:n-1]
		if prewarmConnReusable(candidate) {
			conn = candidate
			break
		}
		expired = append(expired, candidate)
	}
	pool.mu.Unlock()
	for _, stale := range expired {
		_ = stale.Close()
	}
	pool.signal()
	return conn, conn != nil
}

func (p *prewarmPool) stop() {
	p.beginStop()
	p.wg.Wait()
}

func (p *prewarmPool) beginStop() {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	p.stopped = true
	idle := p.idle
	p.idle = nil
	p.cancel()
	p.mu.Unlock()
	for _, entry := range idle {
		_ = entry.conn.Close()
	}
}

// shutdownPrewarm can be called repeatedly. It atomically detaches all pools,
// cancels replenishment, closes every idle connection, and waits for in-flight
// dials to observe cancellation.
func shutdownPrewarm() {
	defaultRoutingRuntime.prewarm.shutdown()
}

func (manager *prewarmManager) shutdown() {
	manager.mu.Lock()
	pools := make([]*prewarmPool, 0, len(manager.pools))
	for addr, pool := range manager.pools {
		delete(manager.pools, addr)
		pools = append(pools, pool)
	}
	manager.mu.Unlock()
	for _, pool := range pools {
		pool.beginStop()
	}
	for _, pool := range pools {
		pool.wg.Wait()
	}
}

// outboundDial only consumes a pooled connection for rules that explicitly
// enabled prewarming. Other rules always establish a fresh connection, even if
// another rule happens to share the same target address.
func outboundDial(ctx context.Context, rule *config.Rule, addr string) (net.Conn, error) {
	return defaultRoutingRuntime.outboundDial(ctx, rule, addr)
}

func (runtime *routingRuntime) outboundDial(ctx context.Context, rule *config.Rule, addr string) (net.Conn, error) {
	conn, _, err := runtime.outboundDialRoute(ctx, rule, addr)
	return conn, err
}

func (runtime *routingRuntime) outboundDialRoute(ctx context.Context, rule *config.Rule, addr string) (net.Conn, routeAttempt, error) {
	return runtime.outboundDialRouteWithStart(ctx, rule, addr, nil)
}

// outboundDialRouteWithStart reports the point at which local admission and
// route checks have completed and the selected connection can make progress.
// Fresh connections invoke onStart immediately before the network dial; a
// reusable prewarmed connection invokes it immediately before returning. This
// lets optional hedging exclude bulkhead wait time from its delay budget.
func (runtime *routingRuntime) outboundDialRouteWithStart(
	ctx context.Context,
	rule *config.Rule,
	addr string,
	onStart func(),
) (net.Conn, routeAttempt, error) {
	return runtime.outboundDialRouteWithOptions(ctx, rule, addr, false, onStart)
}

// outboundDialRouteWithOptions lets opportunistic work use immediate-only
// admission while preserving the normal bounded wait for required foreground
// dials. tryOnly is used by delayed Hedge backups so they never add a second
// queue of waiters while the server is already under local dial pressure.
func (runtime *routingRuntime) outboundDialRouteWithOptions(
	ctx context.Context,
	rule *config.Rule,
	addr string,
	tryOnly bool,
	onStart func(),
) (net.Conn, routeAttempt, error) {
	return runtime.outboundDialRouteWithAdmission(ctx, rule, addr, boostRouteDialOptions{tryOnly: tryOnly, onStart: onStart})
}

func (runtime *routingRuntime) outboundDialRouteWithAdmission(
	ctx context.Context,
	rule *config.Rule,
	addr string,
	options boostRouteDialOptions,
) (net.Conn, routeAttempt, error) {
	onStart := options.onStart
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, routeAttempt{}, err
	}
	if runtime.health.unhealthy(rule, addr) {
		return nil, routeAttempt{}, ErrActiveHealthUnhealthy
	}
	now := time.Now()
	snapshot := runtime.routes.snapshot(rule, addr, now)
	// A cooling route or someone else's half-open probe cannot use a dial
	// slot. Don't spend the fallback's deadline waiting for one. A due probe
	// still needs capacity before begin atomically claims it below.
	if snapshot.CircuitOpen && !snapshot.ProbeRequired {
		return nil, routeAttempt{}, ErrCircuitOpen
	}
	// A half-open route must prove itself with a fresh TCP handshake. Reusing a
	// pooled socket would make an expired circuit look healthy without testing
	// the current network path.
	if rule != nil && rule.Prewarm && prewarmReuseSupported && !snapshot.ProbeRequired {
		conn, ok := runtime.prewarm.acquire(addr)
		// Even a miss can spend time closing expired connections. Recheck
		// before handing out a socket or waiting for fresh dial capacity.
		err := ctx.Err()
		if err == nil && rule.HealthCheck != nil && runtime.health.unhealthy(rule, addr) {
			err = ErrActiveHealthUnhealthy
		}
		if err != nil {
			if ok {
				_ = conn.Close()
			}
			return nil, routeAttempt{}, err
		}
		if !ok {
			// Closing an expired socket may have raced a circuit opening.
			// Leave the remaining dial budget for the next target.
			current := runtime.routes.snapshot(rule, addr, time.Now())
			if current.CircuitOpen && !current.ProbeRequired {
				return nil, routeAttempt{}, ErrCircuitOpen
			}
		} else {
			attempt, err := runtime.routes.beginWithProbePolicy(rule, addr, time.Now(), false)
			if err == nil {
				if onStart != nil {
					onStart()
				}
				return conn, attempt, nil
			}
			_ = conn.Close()
			// Recovery may have become due during pool checkout. Only a fresh
			// dial with a permit can claim it and report the probe outcome.
			if err != ErrCircuitOpen || !runtime.routes.snapshot(rule, addr, time.Now()).ProbeRequired {
				return nil, routeAttempt{}, err
			}
		}
	}

	var permit *dialPermit
	var err error
	if options.tryOnly {
		permit, err = runtime.tryAcquireTrafficDial(ctx, rule, addr)
	} else {
		permit, err = runtime.acquireTrafficDial(ctx, rule, addr)
	}
	if err != nil {
		return nil, routeAttempt{}, err
	}
	// Health can change while a request waits briefly for local dial capacity.
	// Recheck it before claiming a route attempt or touching the network.
	if runtime.health.unhealthy(rule, addr) {
		permit.release()
		return nil, routeAttempt{}, ErrActiveHealthUnhealthy
	}

	// A cached H3-only winner may have queued before its rule switched
	// to H2. Yield to a usable fallback, but keep the last route available.
	now = time.Now()
	if options.cachedHTTP3Only && runtime.connectProxy != nil && runtime.connectProxy.h3RuleBreaker != nil &&
		runtime.connectProxy.h3RuleBreaker.restrictsOrdinaryH3(rule.Name, now) &&
		runtime.boostRecoveryFallback(rule, addr, now) != "" {
		permit.release()
		return nil, routeAttempt{}, ErrCircuitOpen
	}
	attempt, err := runtime.routes.begin(rule, addr, now)
	if err != nil {
		permit.release()
		return nil, routeAttempt{}, err
	}

	started := time.Now()
	if onStart != nil {
		onStart()
	}
	conn, err := runtime.dialRouteTarget(ctx, rule, addr)
	permit.release()
	if err == nil && conn == nil {
		err = errors.New("dial returned a nil connection")
	}
	if err != nil && conn != nil {
		_ = conn.Close()
		conn = nil
	}
	latency := time.Since(started)
	// routeObserve treats context cancellation as a neutral completion and
	// releases any half-open probe without recording a route failure.
	routeObserve(attempt, latency, connectProxyRouteObservationError(err), time.Now())
	if rule != nil {
		metricDial(rule.Name, addr, latency, err)
	}
	return conn, attempt, err
}
