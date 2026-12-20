package controller

import (
	"context"
	"errors"
	"moto/config"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A protocol-only probe runs serially just like a half-open target. In
// all three cases only the last H2 target can finish the CONNECT.
func TestBoostSerialProbeKeepsUsableFallback(t *testing.T) {
	for _, stage := range []string{"setup", "queue", "busy_middle"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newBoostPublicationFixture(t)
				f.reversed.Store(true)
				f.rule.Timeout = 100
				a, b := f.rule.Targets[0], f.rule.Targets[1]
				f.runtime.trafficDials = newDialBulkhead(3, 1, trafficDialWaitLimit)
				var probe atomic.Bool
				busy := ""
				if stage == "busy_middle" {
					middle := &config.Target{Address: "busy.example:443", ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH2}}}
					f.rule.Targets = []*config.Target{a, middle, b}
					busy = middle.Address
					tripRouteInRegistry(t, f.runtime.routes, f.rule, a.Address, time.Now().Add(-routeInitialCooldown-time.Second))
				} else {
					a.ConnectProxy.Protocols = []string{config.ConnectProxyH3}
					f.runtime.connectProxy.noteHTTP3Degradation(http3ConnectKey(a), http3DegradationReasonSustainedSignals)
					if stage == "queue" {
						busy = a.Address
					}
					f.runtime.connectProxy.dialers[config.ConnectProxyH3] = func(ctx context.Context, target *config.Target, _ string) (net.Conn, error) {
						if target != a || routeProtocolProbeTokenFromContext(ctx) == 0 {
							t.Error("missing exclusive H3 probe")
						}
						probe.Store(true)
						<-ctx.Done()
						return nil, ctx.Err()
					}
				}
				if busy != "" {
					held, _, err := f.runtime.trafficDials.tryAcquire(t.Context(), busy)
					if err != nil {
						t.Fatal(err)
					}
					defer held.release()
				}
				start := time.Now()
				client, _, _ := f.start(false)
				status := readBoostPublicationReply(t, client)
				if elapsed := time.Since(start); status != http.StatusOK || elapsed != 75*time.Millisecond || probe.Load() != (stage == "setup") {
					t.Fatalf("CONNECT status=%d elapsed=%s H3 attempted=%v", status, elapsed, probe.Load())
				}
				proveBoostPublicationRelay(t, client, f.peer(t))
			})
		})
	}
}

func TestBoostBlockedProbeLeavesH2RecoveryAvailable(t *testing.T) {
	for _, reason := range []string{"mixed_cooling", "canary_limited", "mixed_cooling_with_h3_only"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newBoostPublicationFixture(t)
				f.reversed.Store(true)
				r, rule := f.runtime, f.rule
				a, b := rule.Targets[0], rule.Targets[1]
				if reason == "canary_limited" {
					a.ConnectProxy.Protocols = []string{config.ConnectProxyH3}
					r.connectProxy.noteHTTP3Degradation(http3ConnectKey(a), http3DegradationReasonSustainedSignals)
					probe, ok := r.routes.claimProtocolProbe(rule, a, time.Now())
					if !ok {
						t.Fatal("warming probe not claimed")
					}
					r.routes.releaseProtocolProbe(rule, a, probe)
					tripRouteInRegistry(t, r.routes, rule, a.Address, time.Now())
					time.Sleep(time.Second)
					tripRouteInRegistry(t, r.routes, rule, b.Address, time.Now())
					time.Sleep(routeInitialCooldown)
				} else {
					a.ConnectProxy.Protocols = []string{config.ConnectProxyH3, config.ConnectProxyH2}
					if reason == "mixed_cooling_with_h3_only" {
						// Two H3-only targets could consume both attempt slots before H2.
						rule.Targets = []*config.Target{
							a,
							{Address: "first.example:443", ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3}}},
							{Address: "second.example:443", ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3}}},
							b,
						}
					}
					due := openHTTP3RuleCooldownForTest(t, r.connectProxy, rule.Name, a)
					if reason == "mixed_cooling" {
						time.Sleep(time.Until(due) - routeInitialCooldown)
						tripRouteInRegistry(t, r.routes, rule, b.Address, time.Now())
					}
					time.Sleep(time.Until(due) - time.Second)
					tripRouteInRegistry(t, r.routes, rule, a.Address, time.Now())
					time.Sleep(time.Second)
				}
				r.connectProxy.dialers[config.ConnectProxyH3] = func(context.Context, *config.Target, string) (net.Conn, error) {
					t.Error("an ineligible H3 probe displaced H2")
					return nil, errors.New("H3 unavailable")
				}
				client, _, _ := f.start(false)
				if status := readBoostPublicationReply(t, client); status != http.StatusOK {
					t.Fatalf("H2 fallback status=%d", status)
				}
				proveBoostPublicationRelay(t, client, f.peer(t))
				if r.routes.snapshot(rule, b.Address, time.Now()).CircuitOpen {
					t.Fatal("H2 did not recover")
				}
				if reason != "canary_limited" && !r.connectProxy.h3RuleBreaker.recoveryProbeDue(rule.Name, time.Now()) {
					t.Fatal("H2 used the mixed route's probation")
				}
			})
		})
	}
}

func TestCachedBoostRechecksHTTP3OnlyAfterQueue(t *testing.T) {
	for _, lastResort := range []bool{false, true} {
		name := "available_h2"
		if lastResort {
			name = "only_h3_left"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newBoostPublicationFixture(t)
				f.reversed.Store(true)
				r, rule := f.runtime, f.rule
				only, mixed := rule.Targets[0], rule.Targets[1]
				only.ConnectProxy.Protocols = []string{config.ConnectProxyH3}
				mixed.ConnectProxy.Protocols = []string{config.ConnectProxyH3, config.ConnectProxyH2}
				r.storeBoostWinner(r.routes.ruleID(rule), only.Address)
				var h3 atomic.Int32
				r.connectProxy.dialers[config.ConnectProxyH3] = func(_ context.Context, target *config.Target, _ string) (net.Conn, error) {
					h3.Add(1)
					if !lastResort || target != only {
						return nil, errors.New("unexpected H3")
					}
					conn, peer := net.Pipe()
					f.track(conn, peer)
					f.peers <- peer
					return conn, nil
				}
				r.trafficDials = newDialBulkhead(2, 1, trafficDialWaitLimit)
				held, _, err := r.trafficDials.tryAcquire(t.Context(), only.Address)
				if err != nil {
					t.Fatal(err)
				}
				defer held.release()
				client, _, _ := f.start(false)
				synctest.Wait()
				if r.trafficDials.snapshot().Waiting != 1 {
					t.Fatal("cached dial did not queue")
				}
				openHTTP3RuleCooldownForTest(t, r.connectProxy, rule.Name, mixed)
				if lastResort {
					tripRouteInRegistry(t, r.routes, rule, mixed.Address, time.Now())
				}
				held.release()
				status := readBoostPublicationReply(t, client)
				if status != http.StatusOK || h3.Load() > 1 || (h3.Load() == 1) != lastResort {
					t.Fatalf("status=%d H3 calls=%d", status, h3.Load())
				}
				proveBoostPublicationRelay(t, client, f.peer(t))
			})
		})
	}
}
