package controller

import (
	"context"
	"errors"
	"moto/config"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// B is usable on entry but ceases to be an immediate fallback while A is
// queued. Keeping the original waiter also keeps its place ahead of later
// callers. A new queue entry at 75ms would lose that position.
func TestBoostRecoveryKeepsQueueWhenFallbackDisappears(t *testing.T) {
	for _, scenario := range []string{"cooling", "global_full", "target_full"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const a, b = "a.example:443", "b.example:443"
				global := 2
				if scenario == "target_full" {
					global = 3
				}
				bulkhead := newDialBulkhead(global, 1, trafficDialWaitLimit)
				r := newRoutingRuntimeWithDialResources(nil, bulkhead)
				defer r.stopBackground()
				rule := boostTestRule(t.Name(), "127.0.0.1:9006", a, b)
				rule.Protocol, rule.Timeout = config.ProtocolHTTP, 100
				started := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), boostDecisionTimeout(rule))
				defer cancel()
				tripRouteInRegistry(t, r.routes, rule, a, started.Add(-routeInitialCooldown-time.Second))
				lease := r.claimBoostRecoveryProbe(rule, started)
				defer r.releaseBoostRecoveryProbe(rule, lease)
				if lease.address != a {
					t.Fatalf("missing A probe: %+v", lease)
				}
				hold := func(target string) *dialPermit {
					t.Helper()
					p, _, err := bulkhead.tryAcquire(ctx, target)
					if err != nil {
						t.Fatal(err)
					}
					return p
				}
				first := hold(a)
				defer first.release()
				before := processMetrics.snapshot()
				var dials []string
				var winner dialResult
				var err error
				done := make(chan struct{})
				go func() {
					defer close(done)
					winner, err = r.raceBoostTargetsPreparedWithRecovery(ctx, rule, func(_ context.Context, addr string) (net.Conn, error) {
						dials = append(dials, addr)
						return &relayEOFConn{}, nil
					}, nil, lease)
				}()
				synctest.Wait()
				if got := bulkhead.snapshot(); got.Waiting != 1 {
					t.Fatalf("missing queued probe: %+v", got)
				}
				time.Sleep(20 * time.Millisecond)
				var other *dialPermit
				switch scenario {
				case "cooling":
					tripRouteInRegistry(t, r.routes, rule, b, time.Now())
				case "global_full":
					other = hold("other.example:443")
				case "target_full":
					other = hold(b)
				}
				defer other.release()
				// This later caller holds its permit until A has finished.
				next := make(chan *dialPermit, 1)
				go func() {
					p, _, _ := bulkhead.acquire(ctx, a)
					next <- p
				}()
				time.Sleep(65 * time.Millisecond)
				synctest.Wait()
				if got := bulkhead.snapshot(); got.Waiting != 2 {
					t.Errorf("at 85ms expected both waiters in place: %+v", got)
				}
				first.release()
				<-done
				if winner.conn != nil {
					defer winner.conn.Close()
				}
				if elapsed := time.Since(started); err != nil || winner.addr != a || !slices.Equal(dials, []string{a}) || elapsed != 85*time.Millisecond {
					t.Fatalf("winner=%q err=%v dials=%v elapsed=%v", winner.addr, err, dials, elapsed)
				}
				if p := <-next; p == nil {
					t.Fatal("later waiter was never granted")
				} else {
					p.release()
				}
				other.release()
				if got := bulkhead.snapshot(); got.Active != 0 || got.Waiting != 0 {
					t.Fatalf("leaked capacity: %+v", got)
				}
				after := processMetrics.snapshot()
				key := dialMetricKey{rule: rule.Name, target: a}
				if after.dialBulkheadWaitCount[key] != before.dialBulkheadWaitCount[key]+1 ||
					after.dialBulkheadRejected[key] != before.dialBulkheadRejected[key] ||
					after.dialAttempts[key] != before.dialAttempts[key]+1 {
					t.Fatal("expected a single wait, no local rejection and one network attempt")
				}
				if got := r.routes.snapshot(rule, a, time.Now()); got.CircuitOpen || got.HalfOpen || got.ConsecutiveFailures != 0 {
					t.Fatalf("unexpected probe outcome: %+v", got)
				}
			})
		})
	}
}

func TestBoostRecoveryTargetSaturatedFallbackKeepsFullDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const a, b = "a.example:443", "b.example:443"
		bulkhead := newDialBulkhead(2, 1, trafficDialWaitLimit)
		r := newRoutingRuntimeWithDialResources(nil, bulkhead)
		defer r.stopBackground()
		holder, _, err := bulkhead.acquire(t.Context(), b)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.release()
		rule := boostTestRule(t.Name(), "127.0.0.1:9006", a, b)
		rule.Protocol, rule.Timeout = config.ProtocolHTTP, 100
		started := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), boostDecisionTimeout(rule))
		defer cancel()
		tripRouteInRegistry(t, r.routes, rule, a, started.Add(-routeInitialCooldown-time.Second))
		lease := r.claimBoostRecoveryProbe(rule, started)
		defer r.releaseBoostRecoveryProbe(rule, lease)
		dial := func(ctx context.Context, addr string) (net.Conn, error) {
			if addr != a {
				return nil, errors.New("unexpected fallback")
			}
			select {
			case <-time.After(85 * time.Millisecond):
				return &relayEOFConn{}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		winner, err := r.raceBoostTargetsPreparedWithRecovery(ctx, rule, dial, nil, lease)
		if winner.conn != nil {
			defer winner.conn.Close()
		}
		if elapsed := time.Since(started); err != nil || winner.addr != a || elapsed != 85*time.Millisecond {
			t.Fatalf("winner=%q err=%v elapsed=%v", winner.addr, err, elapsed)
		}
	})
}

func TestFreshBoostGlobalRejectionStopsLaterTargetRefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const a, b, c = "a.example:443", "b.example:443", "c.example:443"
		r := newRoutingRuntime()
		defer r.stopBackground()
		rule := boostTestRule(t.Name(), "127.0.0.1:9006", a, b, c)
		rule.Protocol = config.ProtocolHTTP
		var admissions, dials atomic.Int32
		acquire := func(_ context.Context, _ *config.Rule, target string, _ bool) (boostDialRelease, error) {
			admissions.Add(1)
			switch target {
			case a:
				return nil, &dialBulkheadError{target: a, saturated: true, scope: dialSaturationGlobal}
			case b:
				// Ensure the global rejection has already been consumed.
				time.Sleep(time.Millisecond)
				return nil, &dialBulkheadError{target: b, saturated: true, scope: dialSaturationTarget}
			default:
				return func() {}, nil
			}
		}
		dial := func(context.Context, string) (net.Conn, error) {
			dials.Add(1)
			return &relayEOFConn{}, nil
		}
		winner, err := r.raceBoostTargetsPreparedWithAdmission(t.Context(), rule, dial, nil, acquire)
		if winner.conn != nil {
			defer winner.conn.Close()
		}
		var rejection *dialBulkheadError
		if !errors.As(err, &rejection) || !rejection.saturated || rejection.scope != dialSaturationGlobal ||
			admissions.Load() != 2 || dials.Load() != 0 {
			t.Fatalf("err=%v admissions=%d dials=%d", err, admissions.Load(), dials.Load())
		}
	})
}

func TestBoostRecoveryUsesFallbackFreedWhileQueued(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const a, b = "a.example:443", "b.example:443"
		bulkhead := newDialBulkhead(3, 1, trafficDialWaitLimit)
		r := newRoutingRuntimeWithDialResources(nil, bulkhead)
		defer r.stopBackground()
		for _, addr := range []string{a, b} {
			holder, _, err := bulkhead.acquire(t.Context(), addr)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.release()
			if addr == b {
				time.AfterFunc(30*time.Millisecond, holder.release)
			}
		}
		rule := boostTestRule(t.Name(), "127.0.0.1:9006", a, b)
		rule.Protocol, rule.Timeout = config.ProtocolHTTP, 100
		started := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), boostDecisionTimeout(rule))
		defer cancel()
		tripRouteInRegistry(t, r.routes, rule, a, started.Add(-routeInitialCooldown-time.Second))
		before := r.routes.snapshot(rule, a, started)
		lease := r.claimBoostRecoveryProbe(rule, started)
		defer r.releaseBoostRecoveryProbe(rule, lease)
		dial := func(_ context.Context, addr string) (net.Conn, error) {
			return &relayEOFConn{}, nil
		}
		winner, err := r.raceBoostTargetsPreparedWithRecovery(ctx, rule, dial, nil, lease)
		if winner.conn != nil {
			defer winner.conn.Close()
		}
		if elapsed := time.Since(started); err != nil || winner.addr != b || elapsed != 75*time.Millisecond {
			t.Fatalf("winner=%q err=%v elapsed=%v", winner.addr, err, elapsed)
		}
		if after := r.routes.snapshot(rule, a, time.Now()); after != before {
			t.Fatalf("queue wait changed A health: before=%+v after=%+v", before, after)
		}
	})
}
