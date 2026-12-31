package controller

import (
	"context"
	"errors"
	"moto/config"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func resetRecoveryRule() *config.Rule {
	rule := routeHealthTestRule("a.example:443", "b.example:443")
	rule.Timeout, rule.Protocol = 2000, config.ProtocolHTTP
	for _, target := range rule.Targets {
		target.ConnectProxy = h2FirstTestTarget().ConnectProxy
	}
	return rule
}

func tripResetRoute(t *testing.T, r *routeHealthRegistry, rule *config.Rule, now time.Time, progress chan struct{}, variant string) {
	t.Helper()
	for i := range routeFailureThreshold {
		a, err := r.begin(rule, rule.Targets[0].Address, now)
		if err != nil {
			t.Fatal(err)
		}
		err = &connectResetTimeout{error: context.DeadlineExceeded, progress: progress}
		if i == 1 {
			switch variant {
			case "different connection":
				err = &connectResetTimeout{error: context.DeadlineExceeded, progress: make(chan struct{})}
			case "unrelated failure":
				err = errors.New("other failure")
			case "reply before circuit opened":
				close(progress)
			}
		}
		routeObserve(a, time.Second, connectProxyRouteObservationError(err), now)
	}
}

func TestBoostRecoveryRequiresNewProgressOnOneReset(t *testing.T) {
	for _, variant := range []string{"no progress", "different connection", "unrelated failure", "reply before circuit opened",
		"healthy alternative", "too late", "active exclusion", "normal mode", "second cooldown"} {
		t.Run(variant, func(t *testing.T) {
			r, rule, start := newRouteHealthRegistry(), resetRecoveryRule(), time.Now()
			if variant == "normal mode" {
				rule.Mode = config.ModeNormal
			}
			progress := make(chan struct{})
			tripResetRoute(t, r, rule, start, progress, variant)
			if variant != "healthy alternative" {
				at := start
				if variant == "second cooldown" {
					at = at.Add(-routeInitialCooldown)
				}
				tripRouteInRegistry(t, r, rule, rule.Targets[1].Address, at)
				if variant == "second cooldown" {
					probe, err := r.begin(rule, rule.Targets[1].Address, start)
					if err != nil {
						t.Fatal(err)
					}
					routeObserve(probe, 0, context.DeadlineExceeded, start)
				}
			}
			if variant != "no progress" && variant != "reply before circuit opened" {
				close(progress)
			}
			now := start.Add(time.Second)
			if variant == "too late" {
				now = start.Add(routeInitialCooldown - boostDecisionTimeout(rule) + time.Nanosecond)
			}
			var exclude map[string]struct{}
			if variant == "active exclusion" {
				exclude = map[string]struct{}{rule.Targets[0].Address: {}}
			} else if r.recoveryProbeDue(rule, now) {
				t.Fatal("premature probe on read-only check")
			}
			if lease, ok := r.claimRecoveryProbe(rule, now, exclude); ok {
				t.Fatalf("unexpected lease %+v", lease)
			}
		})
	}
}

func TestBoostRecoveryResetDoesNotCrossReload(t *testing.T) {
	for _, reply := range []string{"before reload", "after reload"} {
		t.Run(reply, func(t *testing.T) {
			old, next := newRoutingRuntime(), newRoutingRuntime()
			defer old.connectProxy.close()
			defer old.stopBackground()
			defer next.connectProxy.close()
			defer next.stopBackground()
			rule, start := resetRecoveryRule(), time.Now()
			progress := make(chan struct{})
			tripResetRoute(t, old.routes, rule, start, progress, "")
			tripRouteInRegistry(t, old.routes, rule, rule.Targets[1].Address, start)
			if reply == "before reload" {
				close(progress)
			}
			reloaded := *rule
			next.inheritUnchangedState(old, []*config.Rule{rule}, []*config.Rule{&reloaded})
			if reply == "after reload" {
				close(progress)
			}
			now := start.Add(time.Second)
			if !old.routes.recoveryProbeDue(rule, now) || next.routes.recoveryProbeDue(&reloaded, now) {
				t.Fatal("only the pool with the original H2 connection may probe early")
			}
			addr := rule.Targets[0].Address
			want := old.routes.snapshot(rule, addr, now)
			if got := next.routes.snapshot(&reloaded, addr, now); got != want {
				t.Fatalf("route health changed across reload: got %+v, want %+v", got, want)
			}
			if lease, ok := next.routes.claimRecoveryProbe(&reloaded, want.OpenUntil, nil); !ok || lease.resetProgress != nil {
				t.Fatal("regular recovery was displaced")
			}
		})
	}
}

func TestBoostRecoveryResetOwnerAndOriginalSchedule(t *testing.T) {
	for _, result := range []error{nil, errRouteReachable, context.Canceled, context.DeadlineExceeded, ErrCircuitOpen} {
		name := "success"
		if result != nil {
			name = result.Error()
		}
		t.Run(name, func(t *testing.T) {
			r, rule, start := newRouteHealthRegistry(), resetRecoveryRule(), time.Now()
			progress := make(chan struct{})
			tripResetRoute(t, r, rule, start, progress, "")
			tripRouteInRegistry(t, r, rule, rule.Targets[1].Address, start.Add(-time.Second))
			close(progress)
			now := start.Add(200 * time.Millisecond)
			won := make(chan routeRecoveryLease, 128)
			var wg sync.WaitGroup
			for range cap(won) {
				wg.Go(func() {
					if lease, ok := r.claimRecoveryProbe(rule, now, nil); ok {
						won <- lease
					}
				})
			}
			wg.Wait()
			if len(won) != 1 {
				t.Fatalf("got %d owners", len(won))
			}
			lease := <-won
			if lease.resetProgress != progress || lease.address != rule.Targets[0].Address {
				t.Fatal("wrong recovery target")
			}
			if _, err := r.begin(rule, lease.address, now); !errors.Is(err, ErrCircuitOpen) {
				t.Fatalf("ordinary caller bypassed cooldown: %v", err)
			}
			wrong := lease
			wrong.token++
			if _, err := r.beginEarlyRecovery(rule, wrong, now); !errors.Is(err, ErrCircuitOpen) {
				t.Fatal("foreign token admitted")
			}
			a, err := r.beginEarlyRecovery(rule, lease, now)
			if err != nil {
				t.Fatal(err)
			}
			routeObserve(a, time.Millisecond, result, now)
			if _, err := r.beginEarlyRecovery(rule, lease, now); !errors.Is(err, ErrCircuitOpen) {
				t.Fatal("spent evidence reused")
			}
			r.releaseRecoveryProbe(lease)
			st := r.snapshot(rule, lease.address, now)
			if result == nil || result == errRouteReachable {
				if st.CircuitOpen || st.ConsecutiveFailures != 0 || !st.LastRecovery.Equal(now) {
					t.Fatalf("recovery not recorded: %+v", st)
				}
			} else if !st.CircuitOpen || st.HalfOpen || !st.OpenUntil.Equal(start.Add(routeInitialCooldown)) ||
				st.Cooldown != routeInitialCooldown || st.ConsecutiveFailures != routeFailureThreshold {
				t.Fatalf("early probe changed scheduled recovery: %+v", st)
			}
			firstDue := start.Add(routeInitialCooldown - time.Second)
			if r.recoveryProbeDue(rule, firstDue.Add(-time.Nanosecond)) {
				t.Fatal("duplicate early probe")
			}
			if normal, ok := r.claimRecoveryProbe(rule, firstDue, nil); !ok || normal.address != rule.Targets[1].Address || normal.resetProgress != nil {
				t.Fatal("normal recovery displaced")
			}
		})
	}
}

func TestBoostRecoveryResetWaiters(t *testing.T) {
	for _, variant := range []string{"success", "cancel", "timeout", "clear", "owner timeout"} {
		t.Run(variant, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rt := newRoutingRuntime()
				defer rt.connectProxy.close()
				defer rt.stopBackground()
				r, rule, start := rt.routes, resetRecoveryRule(), time.Now()
				progress := make(chan struct{})
				tripResetRoute(t, r, rule, start, progress, "")
				tripRouteInRegistry(t, r, rule, rule.Targets[1].Address, start)
				close(progress)
				lease := rt.claimBoostRecoveryProbe(rule, start)
				if lease.resetProgress == nil {
					t.Fatal("missing early lease")
				}
				if variant == "clear" {
					done := make(chan bool, 1)
					go func() { done <- r.waitForEarlyRecovery(t.Context(), rule) }()
					synctest.Wait()
					r.clear([]*config.Rule{rule})
					if !<-done || !time.Now().Equal(start) {
						t.Fatal("clear failed to wake waiter")
					}
					if _, err := r.beginEarlyRecovery(rule, lease, start); !errors.Is(err, ErrCircuitOpen) {
						t.Fatal("stale owner admitted")
					}
					r.releaseRecoveryProbe(lease)
					return
				}
				gate := make(chan struct{})
				owner := make(chan error, 1)
				var calls atomic.Int32
				dial := func(ctx context.Context, addr string) (net.Conn, error) {
					if calls.Add(1) == 1 {
						deadline, ok := ctx.Deadline()
						if !ok || deadline.Sub(start) != time.Second || connectResetProbe(ctx) != progress || addr != lease.address {
							t.Error("wrong owner deadline or evidence")
						}
						select {
						case <-ctx.Done():
							return nil, ctx.Err()
						case <-gate:
						}
					} else if connectResetProbe(ctx) != nil {
						t.Error("owner evidence leaked to sibling")
					}
					return &relayEOFConn{}, nil
				}
				go func() {
					res, err := rt.raceBoostTargetsPreparedWithRecovery(t.Context(), rule, dial, nil, lease)
					if res.conn != nil {
						_ = res.conn.Close()
					}
					owner <- err
				}()
				synctest.Wait()
				sibling := make(chan error, 1)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go func() {
					res, err := rt.raceBoostTargets(ctx, rule, dial)
					if res.conn != nil {
						_ = res.conn.Close()
					}
					sibling <- err
				}()
				synctest.Wait()
				if calls.Load() != 1 || len(sibling) != 0 {
					t.Fatal("sibling raced owner or failed immediately")
				}
				switch variant {
				case "success":
					close(gate)
					if err := <-sibling; err != nil || calls.Load() != 2 {
						t.Fatalf("sibling did not establish its own tunnel: %v", err)
					}
				case "cancel":
					cancel()
					if !errors.Is(<-sibling, context.Canceled) || !time.Now().Equal(start) {
						t.Fatal("canceled sibling kept waiting")
					}
					close(gate)
				default:
					if !errors.Is(<-sibling, ErrCircuitOpen) || time.Since(start) != 500*time.Millisecond {
						t.Fatal("sibling wait not bounded")
					}
					if variant == "timeout" {
						close(gate)
					}
				}
				err := <-owner
				if variant == "owner timeout" {
					if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
						t.Fatalf("owner deadline: %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				rt.boost.candidates.Wait()
			})
		})
	}
}

func TestBoostRecoveryResetNoNewHandshakeOrProtocolFallback(t *testing.T) {
	m := newConnectProxyManager()
	defer m.close()
	target := h2FirstTestTarget()
	progress := make(chan struct{})
	close(progress)
	ctx := context.WithValue(t.Context(), connectResetProbeKey{}, (<-chan struct{})(progress))
	var calls []string
	m.dialers["h2"] = func(context.Context, *config.Target, string) (net.Conn, error) {
		calls = append(calls, "h2")
		return nil, context.DeadlineExceeded
	}
	m.dialers["h3"] = func(context.Context, *config.Target, string) (net.Conn, error) {
		t.Fatal("early probe tried H3")
		return nil, nil
	}
	if _, err := m.dialForRule(ctx, "mixed", target, "example.com:443"); !errors.Is(err, context.DeadlineExceeded) || len(calls) != 1 {
		t.Fatalf("probe result: %v, %v", err, calls)
	}
	recordRescuedHTTP2(t, m, target)
	recordRescuedHTTP2(t, m, target)
	if _, err := m.dialForRule(ctx, "mixed", target, "example.com:443"); !errors.Is(err, ErrCircuitOpen) || len(calls) != 1 {
		t.Fatal("new H3 preference ignored")
	}
	pool := newHTTP2ConnectConnPool(nil)
	req := (&http.Request{}).WithContext(withHTTP2SetupWaiter(t.Context(), &http2SetupWaiter{resetProgress: progress}))
	if _, err := pool.GetClientConn(req, target.Address); !errors.Is(err, ErrCircuitOpen) || len(pool.dialing) != 0 {
		t.Fatalf("pool miss started a dial: %v", err)
	}
}
