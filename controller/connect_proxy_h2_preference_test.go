package controller

import (
	"context"
	"errors"
	"io"
	"moto/config"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func h2FirstTestTarget() *config.Target {
	return &config.Target{Address: "proxy.example:443", ConnectProxy: &config.ConnectProxyConfig{
		ServerName: "proxy.example", Protocols: []string{config.ConnectProxyH2, config.ConnectProxyH3},
	}}
}

// Exercise the routing entry point, including its real per-protocol deadlines.
func TestConnectProxyH2FirstPreferenceExpiresAndPreservesBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		target := h2FirstTestTarget()
		var calls []string
		var budgets []time.Duration
		stall := config.ConnectProxyH2
		dial := func(protocol string) connectProxyDialFunc {
			return func(ctx context.Context, _ *config.Target, _ string) (net.Conn, error) {
				deadline, ok := ctx.Deadline()
				if !ok {
					t.Fatal("missing setup deadline")
				}
				calls = append(calls, protocol)
				budgets = append(budgets, time.Until(deadline))
				if stall == protocol {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return &relayEOFConn{}, nil
			}
		}
		manager := &connectProxyManager{dialers: map[string]connectProxyDialFunc{
			config.ConnectProxyH2: dial(config.ConnectProxyH2), config.ConnectProxyH3: dial(config.ConnectProxyH3),
		}}
		check := func(rule string, dest string, want ...string) {
			t.Helper()
			calls = nil
			budgets = nil
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			c, err := manager.dialForRule(ctx, rule, target, dest)
			if err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
			if !slices.Equal(calls, want) {
				t.Fatalf("attempts %v, want %v", calls, want)
			}
			for _, budget := range budgets {
				if budget != time.Second {
					t.Fatalf("attempt budgets %v, want 1s per attempt", budgets)
				}
			}
		}
		check("http", "one.example:443", "h2", "h3")
		check("http", "two.example:443", "h2", "h3")
		stall = ""
		check("socks", "two.example:443", "h2")
		check("http", "two.example:443", "h3")
		time.Sleep(http3PreferenceWindow - time.Nanosecond)
		check("http", "three.example:443", "h3")
		time.Sleep(time.Nanosecond)
		check("http", "one.example:443", "h2")
		stall = "h2"
		check("http", "one.example:443", "h2", "h3")
		check("http", "two.example:443", "h2", "h3")
		stall = "h3"
		check("http", "two.example:443", "h3", "h2")
		check("http", "two.example:443", "h2")
		if len(manager.h3Fallback) != 0 || !slices.Equal(target.ConnectProxy.Protocols, []string{"h2", "h3"}) {
			t.Fatal("temporary order changed shared H3 cooldown or configuration")
		}
	})
}

func TestConnectProxyH2FirstPreferenceRequiresConfirmedFallback(t *testing.T) {
	const h2, h3 = config.ConnectProxyH2, config.ConnectProxyH3
	for _, tc := range []struct {
		name         string
		h2err, h3err error
		want         []string
	}{
		{"capacity_timeout", errHTTP2SetupCleanupDeadline, nil, []string{h2, h3}},
		{"early_failure", io.ErrUnexpectedEOF, nil, []string{h2, h3}},
		{"incompatible", &connectProxyStatusError{protocol: h2, statusCode: http.StatusMethodNotAllowed}, nil, []string{h2, h3}},
		{"forbidden", &connectProxyStatusError{protocol: h2, statusCode: http.StatusForbidden}, nil, []string{h2}},
		{"fallback_failed", context.DeadlineExceeded, io.EOF, []string{h2, h3}},
		{"canceled", context.Canceled, nil, []string{h2, h3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := h2FirstTestTarget()
			var calls []string
			dial := func(proto string, err error) connectProxyDialFunc {
				return func(context.Context, *config.Target, string) (net.Conn, error) {
					calls = append(calls, proto)
					if err != nil {
						return nil, err
					}
					return &relayEOFConn{}, nil
				}
			}
			manager := &connectProxyManager{dialers: map[string]connectProxyDialFunc{h2: dial(h2, tc.h2err), h3: dial(h3, tc.h3err)}}
			recordRescuedHTTP2(t, manager, target)
			c, _ := manager.dialForRule(t.Context(), "mixed", target, "site.example:443")
			if c != nil {
				_ = c.Close()
			}
			if !slices.Equal(calls, tc.want) {
				t.Fatalf("attempts %v, want %v", calls, tc.want)
			}
			if manager.beginHTTP2First("mixed", target).preferH3 {
				t.Fatal("preferred H3 without a confirmed timeout fallback")
			}
		})
	}
}

func recordRescuedHTTP2(t *testing.T, m *connectProxyManager, target *config.Target) {
	t.Helper()
	a := m.beginHTTP2First("mixed", target)
	if a.preferH3 {
		t.Fatal("unexpected H3 preference before timeout")
	}
	a.observe(m, t.Context(), "h2", connectProxyAttemptTimeout, context.DeadlineExceeded)
	a.observe(m, t.Context(), "h3", connectProxyAttemptSuccess, nil)
}

func TestConnectProxyH2FirstPreferenceHonorsH3Restrictions(t *testing.T) {
	const rule = "mixed"
	target := h2FirstTestTarget()
	m := newConnectProxyManager()
	defer m.close()
	recordRescuedHTTP2(t, m, target)
	recordRescuedHTTP2(t, m, target)
	if !m.beginHTTP2First(rule, target).preferH3 {
		t.Fatal("missing H3 preference")
	}
	other := h2FirstTestTarget()
	other.Address = "other.example:443"
	if m.beginHTTP2First(rule, other).preferH3 {
		t.Fatal("preference leaked across addresses")
	}
	other.Address = target.Address
	other.ConnectProxy.ServerName = "different.example"
	if m.beginHTTP2First(rule, other).preferH3 {
		t.Fatal("preference leaked across server names")
	}
	key := http3ConnectKey(target)
	for _, state := range []*http3FallbackState{{pending: true}, {probing: true}, {failures: 1}, {degradationActive: true}} {
		m.h3Fallback[key] = state
		if m.beginHTTP2First(rule, target).preferH3 {
			t.Fatalf("preferred restricted H3: %+v", state)
		}
	}
	delete(m.h3Fallback, key)
	m.h3RuleBreaker.rules[rule] = &http3RuleBreakerState{phase: http3RuleBreakerCooldown, retryAt: time.Now().Add(time.Minute)}
	if m.beginHTTP2First(rule, target).preferH3 {
		t.Fatal("ignored rule cooldown")
	}
}

func TestConnectProxyH2FirstPreferenceRejectsStaleResults(t *testing.T) {
	m := &connectProxyManager{dialers: map[string]connectProxyDialFunc{
		config.ConnectProxyH3: func(context.Context, *config.Target, string) (net.Conn, error) { return &relayEOFConn{}, nil },
	}}
	target := h2FirstTestTarget()
	start := func() http2FirstAttempt { return m.beginHTTP2First("mixed", target) }
	ctx := t.Context()
	recordRescuedHTTP2(t, m, target)
	slow := start()
	slow.observe(m, ctx, "h2", connectProxyAttemptTimeout, context.DeadlineExceeded)
	healthy := start()
	healthy.observe(m, ctx, "h2", connectProxyAttemptSuccess, nil)
	slow.observe(m, ctx, "h3", connectProxyAttemptSuccess, nil)
	if start().preferH3 || !start().state.confirmBy.IsZero() {
		t.Fatal("late H3 fallback overrode healthy H2")
	}
	recordRescuedHTTP2(t, m, target)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	a := start()
	a.observe(m, ctx, "h2", connectProxyAttemptTimeout, context.DeadlineExceeded)
	a.observe(m, canceled, "h3", connectProxyAttemptSuccess, nil)
	if start().preferH3 {
		t.Fatal("canceled race enabled preference")
	}
	recordRescuedHTTP2(t, m, target)
	b := start()
	b.observe(m, canceled, "h3", connectProxyAttemptCanceled, context.Canceled)
	if !start().preferH3 {
		t.Fatal("canceled race removed preference")
	}
}

func TestConnectProxyH2FirstPreferredH3RejectionIsFinal(t *testing.T) {
	target := h2FirstTestTarget()
	h2Calls := 0
	reject := &connectProxyStatusError{protocol: "h3", statusCode: http.StatusTooManyRequests}
	m := &connectProxyManager{dialers: map[string]connectProxyDialFunc{
		"h2": func(context.Context, *config.Target, string) (net.Conn, error) {
			h2Calls++
			return nil, context.DeadlineExceeded
		},
		"h3": func(context.Context, *config.Target, string) (net.Conn, error) { return nil, reject },
	}}
	recordRescuedHTTP2(t, m, target)
	recordRescuedHTTP2(t, m, target)
	c, err := m.dialForRule(t.Context(), "mixed", target, "site.example:443")
	if c != nil || !errors.Is(err, reject) || h2Calls != 0 || m.beginHTTP2First("mixed", target).preferH3 {
		t.Fatalf("H3 rejection: conn %v, err %v, H2 calls %d", c, err, h2Calls)
	}
}

func TestConnectProxyH2FirstPreferenceRequiresIndependentTimeouts(t *testing.T) {
	now := time.Unix(1800000000, 0)
	m := &connectProxyManager{now: func() time.Time { return now }, dialers: map[string]connectProxyDialFunc{
		config.ConnectProxyH3: func(context.Context, *config.Target, string) (net.Conn, error) { return &relayEOFConn{}, nil },
	}}
	target := h2FirstTestTarget()
	recordRescuedHTTP2(t, m, target)
	now = now.Add(http3PreferenceWindow)
	recordRescuedHTTP2(t, m, target)
	if m.beginHTTP2First("mixed", target).preferH3 {
		t.Fatal("expired observation counted")
	}
	healthy := m.beginHTTP2First("mixed", target)
	healthy.observe(m, t.Context(), "h2", connectProxyAttemptSuccess, nil)
	// All of these overlapping requests could be waiting for a single TCP handshake.
	ctx := t.Context()
	var wg sync.WaitGroup
	release := make(chan struct{})
	for range 16 {
		a := m.beginHTTP2First("mixed", target)
		a.observe(m, ctx, "h2", connectProxyAttemptTimeout, context.DeadlineExceeded)
		wg.Go(func() { <-release; a.observe(m, ctx, "h3", connectProxyAttemptSuccess, nil) })
	}
	close(release)
	wg.Wait()
	if m.beginHTTP2First("mixed", target).preferH3 {
		t.Fatal("a burst counted as two independent failures")
	}
	recordRescuedHTTP2(t, m, target)
	if !m.beginHTTP2First("mixed", target).preferH3 {
		t.Fatal("second independent timeout failed to enable preference")
	}
}
