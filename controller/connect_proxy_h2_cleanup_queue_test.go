package controller

import (
	"context"
	"crypto/tls"
	"errors"
	xhttp2 "moto/internal/browserhttp2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The old handshake has no remaining callers. Its cancellation is in
// progress, so new requests have neither joined it nor dialed the endpoint.
// A queue timeout cannot prove failure or recovery of that endpoint.
func TestHTTP2AbandonedSetupQueueDoesNotChangeHealth(t *testing.T) {
	for _, tc := range []struct {
		name  string
		prior int
	}{
		{"closed", 0},
		{"previous failures", routeFailureThreshold - 1},
		{"half open", routeFailureThreshold},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const address = "shared.example:443"
				rule := http2SetupFailureTestRule("queued", address, false)
				stopped, finish := make(chan struct{}), make(chan struct{})
				release := sync.OnceFunc(func() { close(finish) })
				defer release()
				oldErr, freshErr := errors.New("abandoned"), errors.New("fresh setup")
				var dials atomic.Int32
				r := newHTTP2SetupFailureTestRuntime(t, func(key http2ConnectTransportKey) *xhttp2.Transport {
					tr := newHTTP2ConnectTransport(key)
					tr.DialTLSContext = func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
						if dials.Add(1) == 1 {
							<-ctx.Done()
							close(stopped)
							<-finish
							return nil, oldErr
						}
						return nil, freshErr
					}
					return tr
				}, nil)
				manager := r.connectProxy.h2
				start := func(ctx context.Context) <-chan error {
					rc := make(chan error, 1)
					go func() {
						conn, err := manager.dial(ctx, rule.Targets[0], "service.example:443")
						if conn != nil {
							_ = conn.Close()
						}
						rc <- err
					}()
					synctest.Wait()
					return rc
				}
				first, cancel := context.WithCancel(t.Context())
				original := start(first)
				cancel()
				if err := <-original; !errors.Is(err, context.Canceled) {
					t.Fatalf("owner: %v", err)
				}
				synctest.Wait()
				select {
				case <-stopped:
				default:
					t.Fatal("physical dial has not entered cleanup")
				}
				for range tc.prior {
					attempt, err := r.routes.begin(rule, address, time.Now())
					if err != nil {
						t.Fatal(err)
					}
					routeObserve(attempt, 0, errors.New("prior failure"), time.Now())
				}
				count := routeFailureThreshold
				if tc.prior == routeFailureThreshold {
					time.Sleep(routeInitialCooldown + time.Millisecond)
					count = 1 // the single half-open probe
				}
				before := r.routes.snapshot(rule, address, time.Now())
				short, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer stop()
				results := make(chan error, count)
				for range count {
					go func() { results <- dialHTTP2SetupFailureTestRoute(short, r, rule) }()
					synctest.Wait()
				}
				for range count {
					err := <-results
					if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, errConnectProxyProtocolCapacity) || errors.Is(err, oldErr) {
						t.Errorf("waiting on cleanup: %v, want local capacity and caller deadline", err)
					}
					if group, other := connectProxySetupFailureGroups(err); group != nil || other != nil {
						t.Errorf("cleanup inherited a physical failure group: %p/%p", group, other)
					}
				}
				after := r.routes.snapshot(rule, address, time.Now())
				if dials.Load() != 1 || after.ConsecutiveFailures != before.ConsecutiveFailures || after.CircuitOpen != before.CircuitOpen ||
					after.HalfOpen || after.ProbeRequired != before.ProbeRequired || after.OpenUntil != before.OpenUntil || after.LastRecovery != before.LastRecovery {
					t.Errorf("cleanup changed health after %d dials: before=%+v after=%+v", dials.Load(), before, after)
				}
				// A caller whose budget extends past cleanup still gets the new
				// handshake's identity and error, without the capacity marker.
				next := start(t.Context())
				release()
				err := <-next
				group, _ := connectProxySetupFailureGroups(err)
				if !errors.Is(err, freshErr) || group == nil || errors.Is(err, errConnectProxyProtocolCapacity) || dials.Load() != 2 {
					t.Fatalf("after cleanup got %v, group=%p, dials=%d", err, group, dials.Load())
				}
				synctest.Wait()
				manager.mu.Lock()
				active := len(manager.active)
				manager.mu.Unlock()
				if active != 0 {
					t.Fatalf("retained %d transport leases", active)
				}
			})
		})
	}
}
