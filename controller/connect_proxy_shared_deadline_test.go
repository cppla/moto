package controller

import (
	"context"
	"crypto/tls"
	"errors"
	"moto/config"
	xhttp2 "moto/internal/browserhttp2"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go/http3"
)

type sharedDeadlineResolver func(context.Context) error

func (r sharedDeadlineResolver) LookupIPAddr(ctx context.Context, _ string) ([]net.IPAddr, error) {
	return nil, r(ctx)
}

// Block physical setup before any network I/O. The lookup result uniquely
// identifies callers that stayed alive long enough to observe it. The first
// caller's own deadline must not be returned to unrelated, longer-lived waiters.
func TestConnectProxySharedSetupDifferentDeadlines(t *testing.T) {
	const short = 100 * time.Millisecond
	const long = 2 * time.Second
	for _, protocol := range []string{config.ConnectProxyH2, config.ConnectProxyH3} {
		for _, tc := range []struct {
			name         string
			budgets      [3]time.Duration
			earlyTimeout bool
		}{
			{"short_first", [3]time.Duration{short, long, long}, false},
			{"short_follower", [3]time.Duration{long, short, long}, false},
			{"physical_timeout", [3]time.Duration{short, long, long}, true},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					lookupDone := errors.New("lookup finished")
					var calls atomic.Int32
					setup := func(ctx context.Context) error {
						calls.Add(1)
						if tc.earlyTimeout {
							// A timeout before any caller expires is a shared
							// physical failure. It must not trigger a redial.
							time.Sleep(50 * time.Millisecond)
							return context.DeadlineExceeded
						}
						select {
						case <-ctx.Done():
							return ctx.Err()
						case <-time.After(150 * time.Millisecond):
							return lookupDone
						}
					}
					var dial connectProxyDialFunc
					if protocol == config.ConnectProxyH2 {
						manager := newHTTP2ConnectManager(func(key http2ConnectTransportKey) *xhttp2.Transport {
							tr := newHTTP2ConnectTransport(key)
							tr.DialTLSContext = func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
								return nil, setup(ctx)
							}
							return tr
						})
						defer manager.closeIdle()
						dial = manager.dial
					} else {
						manager := newHTTP3ConnectManager(func(key http3ConnectTransportKey, owner context.Context) *http3.Transport {
							return newHTTP3ConnectTransportWithResolver(key, owner, sharedDeadlineResolver(setup))
						})
						defer manager.close()
						dial = manager.dial
					}
					target := &config.Target{Address: "proxy.example:443", ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{protocol}}}
					type result struct {
						err     error
						elapsed time.Duration
					}
					start := time.Now()
					var results [3]chan result
					for i, budget := range tc.budgets {
						ctx, cancel := context.WithTimeout(t.Context(), budget)
						defer cancel()
						results[i] = make(chan result, 1)
						go func() {
							conn, err := dial(ctx, target, "destination.example:443")
							if conn != nil {
								_ = conn.Close()
							}
							results[i] <- result{err, time.Since(start)}
						}()
						// The first physical dial starts before any waiter.
						// Subsequent waiters join before virtual time advances.
						synctest.Wait()
						if got := calls.Load(); got != 1 {
							t.Fatalf("after caller %d, got %d physical setups, want one shared setup", i, got)
						}
					}

					for i, budget := range tc.budgets {
						var got result
						select {
						case got = <-results[i]:
						case <-time.After(long):
							t.Fatalf("caller %d did not finish", i)
						}
						switch {
						case tc.earlyTimeout:
							if got.elapsed != 50*time.Millisecond || !errors.Is(got.err, context.DeadlineExceeded) {
								t.Errorf("caller %d got %v at %s, want shared timeout at 50ms", i, got.err, got.elapsed)
							}
						case budget == short:
							if got.elapsed != short || !errors.Is(got.err, context.DeadlineExceeded) {
								t.Errorf("caller %d got %v at %s, want own deadline at %s", i, got.err, got.elapsed, short)
							}
						case !errors.Is(got.err, lookupDone) || got.elapsed >= budget:
							t.Errorf("caller %d got %v at %s, want independent lookup result before %s", i, got.err, got.elapsed, budget)
						}
					}
					// The initiator may retain one shared dial or hand the
					// remaining callers over to one replacement.
					maxCalls := int32(1)
					if !tc.earlyTimeout && tc.budgets[0] == short {
						maxCalls = 2
					}
					if count := calls.Load(); count > maxCalls {
						t.Fatalf("got %d physical setups, want at most %d", count, maxCalls)
					}
				})
			})
		}
	}
}
