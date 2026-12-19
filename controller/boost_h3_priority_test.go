package controller

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"moto/config"
)

// A degraded H3-only route can request a warming probe without an open
// route circuit. It must not take the exclusive setup budget of a rule
// that currently requires H2 or is ready for its mixed H3 probation.
func TestHTTP3RuleWarmingProbePriority(t *testing.T) {
	for _, stage := range []string{"cooldown", "due", "queued", "last_resort"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRoutingRuntime()
				defer r.stopBackground()
				only := &config.Target{
					Address:      "only.example:443",
					ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3}},
				}
				mixed := &config.Target{
					Address:      "mixed.example:443",
					ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3, config.ConnectProxyH2}},
				}
				rule := &config.Rule{
					Name: "mixed-recovery", Listen: "127.0.0.1:8855",
					Mode: config.ModeBoost, Protocol: config.ProtocolSOCKS5,
					Timeout: 2000, Targets: []*config.Target{only, mixed},
				}
				if stage == "last_resort" {
					tripRouteInRegistry(t, r.routes, rule, mixed.Address, time.Now())
				}
				if stage != "queued" {
					due := openHTTP3RuleCooldownForTest(t, r.connectProxy, rule.Name, mixed)
					if stage == "due" {
						time.Sleep(time.Until(due))
					}
				}
				r.connectProxy.noteHTTP3Degradation(http3ConnectKey(only), http3DegradationReasonSustainedSignals)
				var onlyCalls, mixedH2, mixedH3 atomic.Int32
				r.connectProxy.dialers[config.ConnectProxyH3] = func(ctx context.Context, target *config.Target, _ string) (net.Conn, error) {
					if target == only {
						onlyCalls.Add(1)
						if stage != "last_resort" {
							<-ctx.Done()
							return nil, ctx.Err()
						}
					} else {
						mixedH3.Add(1)
						if !http3RuleProbationFromContext(ctx) {
							t.Error("mixed H3 started without rule probation")
						}
					}
					return &http3RuleBreakerTestConn{binding: http3RuleProbationBinding{generationID: 74}}, nil
				}
				r.connectProxy.dialers[config.ConnectProxyH2] = func(_ context.Context, _ *config.Target, _ string) (net.Conn, error) {
					mixedH2.Add(1)
					return &relayEOFConn{}, nil
				}
				ctx, cancel := context.WithTimeout(t.Context(), boostDecisionTimeout(rule))
				defer cancel()
				acquire := func(ctx context.Context, rule *config.Rule, address string, tryOnly bool) (boostDialRelease, error) {
					if stage == "queued" && address == only.Address {
						openHTTP3RuleCooldownForTest(t, r.connectProxy, rule.Name, mixed)
					}
					return r.acquireBoostTrafficDial(ctx, rule, address, tryOnly)
				}
				winner, err := r.raceBoostTargetsPreparedWithAdmission(ctx, rule, func(ctx context.Context, address string) (net.Conn, error) {
					return r.connectProxy.dialForRule(ctx, rule.Name, targetByAddress(rule, address), "dst.example:443")
				}, nil, acquire)
				if winner.conn != nil {
					_ = winner.conn.Close()
				}
				r.boost.candidates.Wait()
				got := [3]int32{onlyCalls.Load(), mixedH2.Load(), mixedH3.Load()}
				want := [3]int32{0, 1, 0}
				if stage == "due" {
					want = [3]int32{0, 0, 1}
				}
				if stage == "last_resort" {
					want = [3]int32{1, 0, 0}
				}
				if err != nil || got != want {
					t.Fatalf("winner=%q err=%v dials [only H2 H3]=%v want=%v", winner.addr, err, got, want)
				}
			})
		})
	}
}
