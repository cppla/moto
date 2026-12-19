package controller

import (
	"context"
	"errors"
	"moto/config"
	"net"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestFreshBoostRecoveryAdmissionReservesFallback(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		wait, releaseAt, wantElapsed time.Duration
	}{
		{"target_full", trafficDialWaitLimit, 0, 75 * time.Millisecond},
		{"shorter_bulkhead_limit", 10 * time.Millisecond, 0, 10 * time.Millisecond},
		{"admission_and_setup_share_budget", trafficDialWaitLimit, 40 * time.Millisecond, 75 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newBoostPublicationFixture(t)
				f.rule.Timeout = 100
				f.reversed.Store(true) // Only B can establish the tunnel.
				a, b := f.rule.Targets[0].Address, f.rule.Targets[1].Address
				bulkhead := newDialBulkhead(2, 1, tc.wait)
				f.runtime.trafficDials = bulkhead
				holder, _, err := bulkhead.acquire(t.Context(), a)
				if err != nil {
					t.Fatal(err)
				}
				defer holder.release()
				if tc.releaseAt != 0 {
					time.AfterFunc(tc.releaseAt, holder.release)
				}
				started := time.Now()
				tripRouteInRegistry(t, f.runtime.routes, f.rule, a, started.Add(-routeInitialCooldown-time.Second))
				before := f.runtime.routes.snapshot(f.rule, a, started)
				f.runtime.storeBoostWinner(boostRuleKey(f.rule), b)
				var dials []string
				dial := f.runtime.connectProxy.dialers[config.ConnectProxyH2]
				f.runtime.connectProxy.dialers[config.ConnectProxyH2] = func(ctx context.Context, target *config.Target, dest string) (net.Conn, error) {
					dials = append(dials, target.Address)
					return dial(ctx, target, dest)
				}
				client, _, _ := f.start(false)
				status := readBoostPublicationReply(t, client)
				if elapsed := time.Since(started); status != http.StatusOK || elapsed != tc.wantElapsed {
					t.Fatalf("status=%d dials=%v after %v, want a tunnel after %v", status, dials, elapsed, tc.wantElapsed)
				}
				after := f.runtime.routes.snapshot(f.rule, a, time.Now())
				if tc.releaseAt == 0 {
					if !slices.Equal(dials, []string{b}) || after != before {
						t.Fatalf("local wait changed route health or dialed A: calls=%v before=%+v after=%+v", dials, before, after)
					}
				} else if !slices.Equal(dials, []string{a, b}) || after.HalfOpen || after.ConsecutiveFailures != before.ConsecutiveFailures+1 {
					t.Fatalf("missing admitted probe failure: calls=%v state=%+v", dials, after)
				}
				proveBoostPublicationRelay(t, client, f.peer(t))
				holder.release()
				if got := bulkhead.snapshot(); got.Waiting != 0 || got.Active != 0 {
					t.Fatalf("leaked admission: %+v", got)
				}
			})
		})
	}
}

func TestFreshBoostRecoveryAdmissionLimits(t *testing.T) {
	for _, scenario := range []string{"global_full", "parent_canceled", "no_healthy_fallback"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const a, b = "a.example:443", "b.example:443"
				global, wait := 2, trafficDialWaitLimit
				if scenario == "global_full" {
					// No other target can use a global slot at the 75ms reserve.
					global, wait = 1, 90*time.Millisecond
				}
				bulkhead := newDialBulkhead(global, 1, wait)
				r := newRoutingRuntimeWithDialResources(nil, bulkhead)
				defer r.stopBackground()
				holder, _, err := bulkhead.acquire(t.Context(), a)
				if err != nil {
					t.Fatal(err)
				}
				defer holder.release()
				rule := boostTestRule(t.Name(), "127.0.0.1:9006", a, b)
				rule.Protocol = config.ProtocolHTTP
				rule.Timeout = 100
				ctx, cancel := context.WithTimeout(t.Context(), boostDecisionTimeout(rule))
				defer cancel()
				started := time.Now()
				tripRouteInRegistry(t, r.routes, rule, a, started.Add(-routeInitialCooldown-time.Second))
				before := r.routes.snapshot(rule, a, started)
				switch scenario {
				case "parent_canceled":
					time.AfterFunc(20*time.Millisecond, cancel)
				case "no_healthy_fallback":
					tripRouteInRegistry(t, r.routes, rule, b, started)
					time.AfterFunc(85*time.Millisecond, holder.release)
				}
				recovery := r.claimBoostRecoveryProbe(rule, started)
				defer r.releaseBoostRecoveryProbe(rule, recovery)
				if recovery.address != a {
					t.Fatalf("expected A to own recovery, got %+v", recovery)
				}
				var admissions, dials []string
				acquire := func(ctx context.Context, rule *config.Rule, addr string, tryOnly bool) (boostDialRelease, error) {
					admissions = append(admissions, addr)
					return r.acquireBoostTrafficDial(ctx, rule, addr, tryOnly)
				}
				dial := func(_ context.Context, addr string) (net.Conn, error) {
					dials = append(dials, addr)
					return &relayEOFConn{}, nil
				}
				winner, err := r.raceBoostTargetsPreparedWithAdmissionAndRecovery(ctx, rule, dial, nil, acquire, recovery)
				if winner.conn != nil {
					defer winner.conn.Close()
				}
				elapsed := time.Since(started)
				synctest.Wait()
				after := r.routes.snapshot(rule, a, time.Now())
				if !slices.Equal(admissions, []string{a}) {
					t.Fatalf("unexpected fallback admission: %v", admissions)
				}
				switch scenario {
				case "global_full":
					var capacity *dialBulkheadError
					if !errors.As(err, &capacity) || !capacity.saturated || capacity.scope != dialSaturationGlobal || elapsed != wait {
						t.Fatalf("global capacity err=%v after %v", err, elapsed)
					}
				case "parent_canceled":
					if !errors.Is(err, context.Canceled) || elapsed != 20*time.Millisecond {
						t.Fatalf("parent cancellation err=%v after %v", err, elapsed)
					}
				case "no_healthy_fallback":
					if err != nil || winner.addr != a || !slices.Equal(dials, []string{a}) || elapsed != 85*time.Millisecond || after.CircuitOpen {
						t.Fatalf("sole viable route failed: winner=%q err=%v dials=%v after %v state=%+v", winner.addr, err, dials, elapsed, after)
					}
				}
				if scenario != "no_healthy_fallback" && (len(dials) != 0 || after != before) {
					t.Fatalf("local rejection touched the network or changed route health: calls=%v before=%+v after=%+v", dials, before, after)
				}
				holder.release()
				if got := bulkhead.snapshot(); got.Waiting != 0 || got.Active != 0 {
					t.Fatalf("leaked admission: %+v", got)
				}
			})
		})
	}
}
