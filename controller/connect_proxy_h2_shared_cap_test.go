package controller

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"moto/config"
	xhttp2 "moto/internal/browserhttp2"
)

// Requests arrive often enough that the shared setup never runs out of
// waiters. Each caller's timeout must still apply, but a new waiter must
// neither restart the physical timer nor inherit the first caller's timer.
func TestHTTP2SharedSetupBoundedUnderContinuousArrivals(t *testing.T) {
	const (
		limit  = 3 * time.Second
		budget = time.Second
		step   = 450 * time.Millisecond
		n      = 7 // arrivals at 0, 450, ..., 2700 ms. None expire at 3000 ms.
	)

	for _, tc := range []struct {
		name     string
		duration time.Duration
	}{
		{"stalled", limit},
		{"finishes_before_cap", limit - 10*time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var dials atomic.Int32
				completed := errors.New("physical dial completed before cap")
				recovered := errors.New("next physical dial reached")
				manager := newHTTP2ConnectManager(func(key http2ConnectTransportKey) *xhttp2.Transport {
					tr := newHTTP2ConnectTransport(key)
					tr.DialTLSContext = func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
						if dials.Add(1) != 1 {
							return nil, recovered
						}
						if tc.duration < limit {
							select {
							case <-time.After(tc.duration):
								// A distinct result proves the caller waited long
								// enough to observe the original physical setup.
								return nil, completed
							case <-ctx.Done():
								return nil, ctx.Err()
							}
						}
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return tr
				})
				defer manager.closeIdle()
				target := &config.Target{
					Address:      "shared.example:443",
					ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH2}},
				}
				type observation struct {
					at  time.Duration
					err error
				}
				t0 := time.Now()
				start := func() <-chan observation {
					result := make(chan observation, 1)
					ctx, cancel := context.WithTimeout(t.Context(), budget)
					go func() {
						defer cancel()
						conn, err := manager.dial(ctx, target, "service.example:443")
						if conn != nil {
							_ = conn.Close()
						}
						result <- observation{time.Since(t0), err}
					}()
					synctest.Wait()
					return result
				}
				var pending [n]<-chan observation
				for i := range pending {
					if i > 0 {
						time.Sleep(step)
					}
					pending[i] = start()
					if got := dials.Load(); got != 1 {
						t.Errorf("at %v: %d physical dials, want one", time.Since(t0), got)
					}
				}
				// Two caller deadlines are still in the future at 3100 ms.
				// If the dial has no cap, this caller joins the stalled cohort.
				const freshAt = limit + 100*time.Millisecond
				time.Sleep(freshAt - time.Since(t0))
				fresh := start()
				var group *routeFailureGroup
				for i, ch := range pending {
					got := <-ch
					wantAt := time.Duration(i)*step + budget
					wantErr := context.DeadlineExceeded
					if wantAt > tc.duration {
						wantAt = tc.duration
						if tc.duration < limit {
							wantErr = completed
						}
					}
					if got.at != wantAt || !errors.Is(got.err, wantErr) {
						t.Errorf("caller %d finished at %v with %v, want %v with %v", i, got.at, got.err, wantAt, wantErr)
					}
					var setup *http2SetupError
					if !errors.As(got.err, &setup) || setup.group == nil {
						t.Errorf("caller %d missing setup group: %v", i, got.err)
					} else if group != nil && setup.group != group {
						t.Errorf("caller %d attributed to a different setup", i)
					} else {
						group = setup.group
					}
				}
				got := <-fresh
				var setup *http2SetupError
				if !errors.Is(got.err, recovered) || got.at != freshAt || dials.Load() != 2 {
					t.Errorf("fresh caller got %v at %v after %d physical dials, want new result at %v after two dials", got.err, got.at, dials.Load(), freshAt)
				} else if !errors.As(got.err, &setup) || setup.group == nil || setup.group == group {
					t.Errorf("fresh caller missing independent setup group: %v", got.err)
				}
				synctest.Wait()
				manager.mu.Lock()
				active := len(manager.active)
				manager.mu.Unlock()
				if active != 0 {
					t.Errorf("retained %d active leases", active)
				}
			})
		})
	}
}

func TestHTTP2SharedSetupArrivalDuringTimeoutCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		expired, finish := make(chan struct{}), make(chan struct{})
		freshErr := errors.New("fresh dial")
		manager, start := h2BudgetDialer(t, func(ctx context.Context) (net.Conn, error) {
			if dials.Add(1) != 1 {
				return nil, freshErr
			}
			<-ctx.Done()
			close(expired)
			<-finish
			return nil, ctx.Err()
		})
		defer manager.closeIdle()

		// The owner has no caller deadline and is still waiting when the
		// physical timer fires. Hold cleanup open while two callers arrive.
		owner := start(t.Context())
		<-expired
		late := start(t.Context())
		short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		queued := <-start(short)
		// Only the owner and the live late caller should keep a lease.
		// The canceled caller never joined the physical dial.
		synctest.Wait()
		manager.mu.Lock()
		active := manager.active[http2ConnectTransportKey{address: "shared.example:443"}]
		manager.mu.Unlock()
		if active != 2 {
			t.Errorf("active leases during cleanup = %d, want 2", active)
		}
		if dials.Load() != 1 {
			t.Error("replacement dial started before cleanup")
		}
		close(finish)

		first, next := <-owner, <-late
		var old, fresh *http2SetupError
		if !errors.Is(queued.err, context.DeadlineExceeded) || !errors.Is(queued.err, errConnectProxyProtocolCapacity) || errors.As(queued.err, &old) {
			t.Errorf("queue timeout got %v, want local capacity without a setup group", queued.err)
		}
		if !errors.Is(first.err, context.DeadlineExceeded) || !errors.As(first.err, &old) || old.group == nil {
			t.Fatalf("owner got %v, want a physical setup timeout", first.err)
		}
		if !errors.Is(next.err, freshErr) || !errors.As(next.err, &fresh) || fresh.group == nil || fresh.group == old.group || dials.Load() != 2 {
			t.Fatalf("late caller got %v after %d dials, want a fresh setup and group", next.err, dials.Load())
		}
	})
}
