package controller

import (
	"context"
	"errors"
	"moto/config"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go/http3"
)

func TestHTTP3SparseRequestsAfterFailedH2Validation(t *testing.T) {
	m := newConnectProxyManager()
	defer m.close()
	now := time.Unix(1800000000, 0)
	m.now = func() time.Time { return now }
	target := &config.Target{Address: "proxy.example:443", ConnectProxy: &config.ConnectProxyConfig{
		Protocols: []string{config.ConnectProxyH3, config.ConnectProxyH2},
	}}
	rule := t.Name()
	key := http3ConnectKey(target)
	m.registerHTTP3RuleTarget(rule, target)
	for gen := uint64(1); gen <= 2; gen++ {
		if gen == 2 {
			m.noteHTTP3Recovery(key)
			now = now.Add(45 * time.Second)
		}
		m.noteHTTP3Degradation(key, http3DegradationReasonSustainedSignals)
		m.noteHTTP3RuleDegradation(http3RuleDegradationEvent{key: key, generationID: gen, at: now, reason: http3DegradationReasonSustainedSignals})
	}
	h2Down := errors.New("H2 unavailable")
	m.dialers[config.ConnectProxyH2] = func(context.Context, *config.Target, string) (net.Conn, error) { return nil, h2Down }
	m.dialers[config.ConnectProxyH3] = func(context.Context, *config.Target, string) (net.Conn, error) {
		return newHTTP3CooldownTestConnection(t), nil
	}
	if _, err := m.dialForRule(t.Context(), rule, target, "first.example:443"); !errors.Is(err, h2Down) {
		t.Fatalf("first H2 check = %v", err)
	}
	// The next request arrives after both the rule evaluation and endpoint retry intervals.
	now = now.Add(40 * time.Second)
	conn, err := m.dialForRule(t.Context(), rule, target, "second.example:443")
	if err != nil {
		t.Fatalf("H3 was still suppressed after inconclusive H2: %v", err)
	}
	_ = conn.Close()
}

func TestHTTP3HalfOpenCountsWaitingFallback(t *testing.T) {
	now := time.Unix(1800000000, 0)
	m := &connectProxyManager{now: func() time.Time { return now }}
	target := &config.Target{Address: "proxy.example:443", ConnectProxy: &config.ConnectProxyConfig{
		Protocols: []string{config.ConnectProxyH3, config.ConnectProxyH2},
	}}
	start := func() (uint64, bool, bool) { return m.beginHTTP3Attempt(t.Context(), target) }
	first, _, _ := start()
	m.markHTTP3FailurePending(target, first)
	m.observeHTTP3Attempt(target, first, false, context.DeadlineExceeded, nil, true)
	now = now.Add(http3FallbackCooldownBase)
	probe, managed, allowed := start()
	if !managed || !allowed {
		t.Fatal("expected a half-open probe")
	}
	if token, _, ok := start(); ok || token != probe {
		t.Fatal("sibling did not join the H2 fallback")
	}
	now = now.Add(http3FallbackCooldownBase)
	if _, _, ok := start(); ok {
		t.Fatal("overlapping probes")
	}
	m.markHTTP3FailurePending(target, probe)
	if token, managed, ok := start(); !ok || !managed || token != probe {
		t.Fatal("probe failure restarted the sibling's H2 wait")
	}
	if _, _, ok := start(); ok {
		t.Fatal("second retry in flight")
	}
}

func TestHTTP3PromotionReleasesObserverBeforeDrain(t *testing.T) {
	m := newHTTP3RotationTestManager(t)
	m.onRecovered = (&connectProxyManager{}).noteHTTP3Recovery
	key := http3ConnectTransportKey{address: "proxy.example:443"}
	source := &http3ConnectTransportSlot{
		lifecycle: http3TransportServing, health: http3TransportDegraded,
		connectionID: 1, active: 1, rotationReason: http3DegradationReasonConnectionError,
	}
	candidate := &http3ConnectTransportSlot{
		lifecycle: http3TransportWarming, active: 1, rotationReason: source.rotationReason,
		replaces: source, replacesConnID: source.connectionID,
	}
	source.replacement = candidate
	m.transports[key] = []*http3ConnectTransportSlot{source, candidate}
	// The first drain check reads the clock after releasing mu. Simulate
	// another promotion acquiring mu there without deadlocking the test.
	checked := false
	m.now = func() time.Time {
		if m.mu.TryLock() {
			checked = true
			if m.observerMu.TryLock() {
				m.observerMu.Unlock()
			} else {
				t.Error("drain would reacquire mu while holding observerMu")
			}
			m.mu.Unlock()
		}
		return time.Now()
	}
	m.promoteHTTP3Candidate(key, candidate)
	if !checked {
		t.Fatal("synchronous drain did not run")
	}
}

func TestHTTP3IdleSlotKeepsHealthierConnection(t *testing.T) {
	m := newHTTP3RotationTestManager(t)
	key := http3ConnectTransportKey{address: "proxy.example:443"}
	// A burst left a long tunnel on a degraded connection and a short
	// tunnel on a healthy one. The degraded slot is in rotation backoff.
	old := &http3ConnectTransportSlot{
		transport: &http3.Transport{}, lifecycle: http3TransportServing, health: http3TransportDegraded,
		limit: 2, active: 1, retryAt: time.Now().Add(time.Minute),
	}
	fresh := &http3ConnectTransportSlot{
		transport: &http3.Transport{}, lifecycle: http3TransportServing, health: http3TransportHealthy,
		limit: 2, active: 1,
	}
	m.transports[key] = []*http3ConnectTransportSlot{old, fresh}
	m.releaseTransport(key, fresh)
	_, next, release, err := m.acquireTransport(key)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if next != fresh {
		t.Fatal("lost the healthy connection when its last short tunnel closed")
	}
}

func TestHTTP3ProbationInheritsPeerStreamLimit(t *testing.T) {
	m := newHTTP3RotationTestManager(t)
	key := http3ConnectTransportKey{address: "proxy.example:443"}
	m.learnedStreamLimits[key] = 1
	_, probe, release, err := m.acquireHTTP3RuleProbationTransport(key)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	m.promoteHTTP3Candidate(key, probe)
	_, next, done, err := m.acquireTransport(key)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if next == probe {
		t.Fatal("assigned a second stream to the promoted one-stream connection")
	}
}

// Canceling a losing hedge does not penalize the next canary. A replacement
// that cannot finish a handshake within its budget must back off.
func TestHTTP3WarmingHandshakeDeadline(t *testing.T) {
	for _, reason := range []string{"canceled", "expired", "timeout"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				started := make(chan struct{})
				resolver := h3ReplacementResolver(func(context.Context) error {
					close(started)
					<-ctx.Done()
					return ctx.Err()
				})
				m := newHTTP3ConnectManager(func(k http3ConnectTransportKey, owner context.Context) *http3.Transport {
					return newHTTP3ConnectTransportWithResolver(k, owner, resolver)
				})
				defer m.close()
				target := &config.Target{Address: "proxy.example:443", ConnectProxy: &config.ConnectProxyConfig{
					Protocols: []string{config.ConnectProxyH3},
				}}
				key := http3ConnectKey(target)
				_, old, release, err := m.acquireTransport(key)
				if err != nil {
					t.Fatal(err)
				}
				defer release()
				conn := attachHTTP3TestConnection(t, m, key, old, time.Now().Add(-time.Minute))
				degradeHTTP3TestSlot(t, m, key, old, conn, time.Now())
				candidate := old.replacement
				if candidate == nil {
					t.Fatal("no warming slot")
				}
				want, expected := candidate, context.DeadlineExceeded
				switch reason {
				case "expired":
					time.Sleep(2 * time.Second)
				case "canceled":
					expected = context.Canceled
					go func() { <-started; cancel() }()
				case "timeout":
					want = old
				}
				if _, err := m.dial(ctx, target, "dst.example:443"); !errors.Is(err, expected) {
					t.Fatalf("dial = %v, want %v", err, expected)
				}
				synctest.Wait()
				_, next, done, err := m.acquireTransport(key)
				if err != nil {
					t.Fatal(err)
				}
				defer done()
				if next != want {
					t.Fatalf("next slot after %s: got %p want %p", reason, next, want)
				}
			})
		})
	}
}
