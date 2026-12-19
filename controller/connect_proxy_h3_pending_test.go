package controller

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"moto/config"
)

// Each primary wins after 1.5s, canceling a hedge that overlaps the
// next request's H2 fallback. The final primary fails instead.
func TestHTTP3PendingOverlappingHedges(t *testing.T) {
	for _, tc := range []struct {
		name              string
		wins              int
		recoverOnFailover bool
	}{
		{"recovers_during_hedges", 9, false},
		{"primary_fails_before_retry", 2, true},
		{"primary_fails_during_retry", 7, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRoutingRuntime()
				defer r.stopBackground()
				const primary, mixed = "primary.example:443", "mixed.example:443"
				rule := hedgedBoostTestRule(t.Name(), "127.0.0.1:9006", primary, mixed)
				rule.Protocol, rule.Timeout = config.ProtocolHTTP, 2000
				rule.Hedge.MinDelay, rule.Hedge.MaxDelay = 100, 100
				rule.Targets[0].ConnectProxy = &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH2}}
				rule.Targets[1].ConnectProxy = &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3, config.ConnectProxyH2}}
				var primaries, h3, activeH2, activeH3 atomic.Int32
				var timedOut, down atomic.Bool
				r.connectProxy.dialers[config.ConnectProxyH3] = func(ctx context.Context, _ *config.Target, _ string) (net.Conn, error) {
					activeH3.Add(1)
					defer activeH3.Add(-1)
					if h3.Add(1) == 1 || tc.recoverOnFailover && !down.Load() {
						<-ctx.Done()
						if errors.Is(ctx.Err(), context.DeadlineExceeded) {
							timedOut.Store(true)
						}
						return nil, ctx.Err()
					}
					return &relayEOFConn{}, nil
				}
				r.connectProxy.dialers[config.ConnectProxyH2] = func(ctx context.Context, target *config.Target, _ string) (net.Conn, error) {
					if target.Address == mixed {
						activeH2.Add(1)
						defer activeH2.Add(-1)
						<-ctx.Done()
						return nil, ctx.Err()
					}
					if int(primaries.Add(1)) > tc.wins {
						down.Store(true)
						return nil, errors.New("cached primary down")
					}
					select {
					case <-time.After(1500 * time.Millisecond):
						return &relayEOFConn{}, nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				base := withConnectDestination(t.Context(), "service.example:443")
				race := func() (string, error) {
					ctx, cancel := context.WithTimeout(base, boostDecisionTimeout(rule))
					defer cancel()
					outcome, err := r.raceCachedBoostTarget(ctx, rule, primary, nil)
					if outcome.winner.conn != nil {
						_ = outcome.winner.conn.Close()
					}
					return outcome.winner.addr, err
				}
				done := make(chan error, tc.wins)
				for i := range tc.wins {
					go func() {
						_, err := race()
						done <- err
					}()
					if i == 1 {
						// At 1.25s the initial H3 has timed out, the second
						// hedge joined H2 and neither primary has won yet.
						time.Sleep(250 * time.Millisecond)
						synctest.Wait()
						if !timedOut.Load() || h3.Load() != 1 || activeH2.Load() != 2 {
							t.Errorf("expected H3 timeout and two H2 attempts: timeout=%t H3=%d H2=%d", timedOut.Load(), h3.Load(), activeH2.Load())
						}
						time.Sleep(750 * time.Millisecond)
					} else {
						time.Sleep(time.Second)
					}
				}
				before := h3.Load()
				if tc.wins == 7 && activeH3.Load() != 1 {
					t.Error("expected the previous H3 retry to still be dialing")
				}
				winner, err := race()
				for range tc.wins {
					if e := <-done; e != nil {
						t.Error(e)
					}
				}
				r.boost.candidates.Wait()
				if tc.wins >= 7 && before < 2 {
					t.Error("continuous H2 overlap suppressed the periodic H3 retry")
				}
				if err != nil || winner != mixed || h3.Load() != before+1 {
					t.Fatalf("failover winner=%q err=%v H3=%d -> %d", winner, err, before, h3.Load())
				}
			})
		})
	}
}

func TestHTTP3PendingRetryPreservesLateH2(t *testing.T) {
	for _, result := range []string{"success", "failure", "canceled"} {
		t.Run(result, func(t *testing.T) {
			now := time.Unix(1800000000, 0)
			m := &connectProxyManager{now: func() time.Time { return now }}
			target := &config.Target{
				Address:      "mixed.example:443",
				ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3, config.ConnectProxyH2}},
			}
			first, _, _ := m.beginHTTP3Attempt(t.Context(), target)
			m.markHTTP3FailurePending(target, first)
			now = now.Add(http3FallbackCooldownBase - time.Nanosecond)
			sibling, _, allowed := m.beginHTTP3Attempt(t.Context(), target)
			if allowed || sibling != first {
				t.Fatal("H3 retried too early")
			}
			now = now.Add(time.Nanosecond)
			retry, managed, allowed := m.beginHTTP3Attempt(t.Context(), target)
			if !allowed || retry != first || managed {
				t.Fatal("a late arrival postponed the H3 retry")
			}
			// H2 confirms reachability while the retry is still dialing.
			m.observeHTTP3PendingFallback(target, sibling, nil, true)
			switch result {
			case "success":
				m.observeHTTP3Attempt(target, retry, managed, nil, nil, false)
			case "failure":
				m.markHTTP3FailurePending(target, retry)
			case "canceled":
				m.abandonHTTP3Attempt(target, retry)
			}
			// The original callback is too late to change either result.
			// In the failure cases only the sibling supplied a usable H2.
			m.observeHTTP3Attempt(target, first, false, context.DeadlineExceeded, nil, result == "success")
			next, _, allowed := m.beginHTTP3Attempt(t.Context(), target)
			if result == "success" {
				if !allowed || next == first {
					t.Fatal("late H2 overrode H3 recovery")
				}
			} else if allowed || next != 0 {
				t.Fatal("lost H2 reachability after an unsuccessful retry")
			}
		})
	}
}

func TestHTTP3PendingRetryBounded(t *testing.T) {
	now := time.Unix(1800000000, 0)
	m := &connectProxyManager{now: func() time.Time { return now }}
	target := &config.Target{
		Address:      "mixed.example:443",
		ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3, config.ConnectProxyH2}},
	}
	ctx := t.Context()
	first, _, _ := m.beginHTTP3Attempt(ctx, target)
	m.markHTTP3FailurePending(target, first)
	// Keep the first H2 outstanding even as entire batches come and go.
	batch := func(ctx context.Context, want int32) {
		t.Helper()
		var admitted atomic.Int32
		var group sync.WaitGroup
		for range 32 {
			group.Go(func() {
				token, _, ok := m.beginHTTP3Attempt(ctx, target)
				if ok {
					admitted.Add(1)
					return
				}
				m.observeHTTP3PendingFallback(target, token, context.Canceled, false)
			})
		}
		group.Wait()
		if admitted.Load() != want {
			t.Fatalf("H3 admissions = %d, want %d", admitted.Load(), want)
		}
	}
	failover := context.WithValue(ctx, cachedBoostFailoverKey{}, true)
	for round := range 3 {
		batch(ctx, 0)
		now = now.Add(http3FallbackCooldownBase)
		batch(ctx, 1)
		batch(ctx, 0)
		// Only one hard failover may overlap a retry, even if the
		// extra attempt fails and more requests arrive in the same epoch.
		if round == 0 {
			batch(failover, 1)
			m.markHTTP3FailurePending(target, first)
			m.observeHTTP3Attempt(target, first, false, context.DeadlineExceeded, context.Canceled, false)
		}
		batch(failover, 0)
		m.markHTTP3FailurePending(target, first)
		m.observeHTTP3Attempt(target, first, false, context.DeadlineExceeded, context.Canceled, false)
	}
	m.observeHTTP3Attempt(target, first, false, context.DeadlineExceeded, context.Canceled, false)
	if next, managed, ok := m.beginHTTP3Attempt(ctx, target); !ok || managed || next == first {
		t.Fatal("canceled H2 attempts left H3 suppressed after drain")
	}
}
