package controller

import (
	"context"
	"errors"
	"moto/config"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go/http3"
)

type h3ReplacementResolver func(context.Context) error

func (r h3ReplacementResolver) LookupIPAddr(ctx context.Context, _ string) ([]net.IPAddr, error) {
	return nil, r(ctx)
}

// Model a caller whose deadline has arrived while its cancellation callback
// is still queued. The independent physical dial timer fires first.
type h3PendingCallerDeadline struct {
	context.Context
	deadline time.Time
}

func (ctx h3PendingCallerDeadline) Deadline() (time.Time, bool) {
	return ctx.deadline, true
}

func TestHTTP3SharedSetupReplacementLimits(t *testing.T) {
	const short = 100 * time.Millisecond
	const capTimeout = http3ConnectMaxHandshakeTimeout
	for _, test := range []struct {
		name  string
		first time.Duration
		want  []time.Duration
	}{
		{"longest_waiter", short, []time.Duration{short, 3 * time.Second}},
		{"caller_timer_pending", time.Second, []time.Duration{short, 3 * time.Second}},
		{"retired", short, []time.Duration{short}},
		{"draining", short, []time.Duration{short}},
		{"probe", short, []time.Duration{short}},
		{"canceled", short, []time.Duration{short}},
		{"physical_cap", capTimeout + time.Second, []time.Duration{capTimeout}},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var mu sync.Mutex
				var deadlines []time.Duration
				fail := errors.New("replacement failed immediately")
				resolver := h3ReplacementResolver(func(ctx context.Context) error {
					deadline, _ := ctx.Deadline()
					mu.Lock()
					deadlines = append(deadlines, deadline.Sub(start))
					n := len(deadlines)
					mu.Unlock()
					if n > 1 {
						return fail
					}
					<-ctx.Done()
					return ctx.Err()
				})
				manager := newHTTP3ConnectManager(func(key http3ConnectTransportKey, owner context.Context) *http3.Transport {
					return newHTTP3ConnectTransportWithResolver(key, owner, resolver)
				})
				defer manager.close()
				target := &config.Target{Address: "proxy.example:443", ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3}}}
				var results [3]chan error
				for i, budget := range []time.Duration{test.first, time.Second, 3 * time.Second} {
					if test.name == "physical_cap" && i > 0 {
						budget += capTimeout + time.Second
					}
					ctx, cancel := context.WithTimeout(t.Context(), budget)
					defer cancel()
					if test.name == "caller_timer_pending" && i == 0 {
						ctx = h3PendingCallerDeadline{ctx, start.Add(short)}
					}
					if test.name == "probe" && i > 0 {
						ctx = withHTTP3ManagedProbe(ctx)
					}
					results[i] = make(chan error, 1)
					go func() {
						conn, err := manager.dial(ctx, target, "destination.example:443")
						if conn != nil {
							_ = conn.Close()
						}
						results[i] <- err
					}()
					synctest.Wait()
					if test.name == "canceled" && i > 0 {
						cancel()
						synctest.Wait()
					}
				}
				switch test.name {
				case "retired":
					manager.retire()
				case "draining":
					key := http3ConnectKey(target)
					manager.mu.Lock()
					slot := manager.transports[key][0]
					manager.mu.Unlock()
					manager.drainHTTP3ErroredTransport(key, slot)
				}
				for i, result := range results {
					want := context.DeadlineExceeded
					if i > 0 {
						switch test.name {
						case "longest_waiter", "caller_timer_pending":
							want = fail
						case "canceled":
							want = context.Canceled
						}
					}
					if got := <-result; !errors.Is(got, want) {
						t.Errorf("caller %d got %v, want %v", i, got, want)
					}
				}
				mu.Lock()
				defer mu.Unlock()
				if !slices.Equal(deadlines, test.want) {
					t.Errorf("physical deadlines %v, want %v", deadlines, test.want)
				}
			})
		})
	}
}
