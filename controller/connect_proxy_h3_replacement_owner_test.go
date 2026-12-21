package controller

import (
	"context"
	"crypto/tls"
	"errors"
	"moto/config"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

type h3SetupOwnerResolver func(context.Context) error

func (r h3SetupOwnerResolver) LookupIPAddr(ctx context.Context, _ string) ([]net.IPAddr, error) {
	return nil, r(ctx)
}

func TestHTTP3SharedSetupReplacementOwner(t *testing.T) {
	const short = 100 * time.Millisecond
	for _, tc := range []struct {
		name          string
		abandonFirst  bool
		probeFirst    bool
		physicalError error
		early         bool
	}{
		{name: "new_caller_after_last_waiter_left", abandonFirst: true},
		{name: "probe_then_ordinary", probeFirst: true},
		{name: "idle_at_short_deadline", physicalError: &quic.IdleTimeoutError{}},
		{name: "handshake_at_short_deadline", physicalError: &quic.HandshakeTimeoutError{}},
		{name: "idle_before_deadline", physicalError: &quic.IdleTimeoutError{}, early: true},
		{name: "handshake_before_deadline", physicalError: &quic.HandshakeTimeoutError{}, early: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				second := errors.New("second physical dial")
				third := errors.New("unexpected third physical dial")
				resolver := h3SetupOwnerResolver(func(ctx context.Context) error {
					switch calls.Add(1) {
					case 1:
						if tc.early {
							time.Sleep(short / 2)
						} else {
							<-ctx.Done()
						}
						return ctx.Err()
					case 2:
						return second
					default:
						return third
					}
				})
				mgr := newHTTP3ConnectManager(func(key http3ConnectTransportKey, owner context.Context) *http3.Transport {
					tr := newHTTP3ConnectTransportWithResolver(key, owner, resolver)
					if tc.physicalError != nil {
						// Keep the real slot-owned timeout. Substitute the QUIC
						// timer result that can win the race with ctx.Done.
						dial := tr.Dial
						tr.Dial = func(ctx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
							conn, err := dial(ctx, addr, tlsCfg, quicCfg)
							if calls.Load() == 1 {
								return nil, tc.physicalError
							}
							return conn, err
						}
					}
					return tr
				})
				defer mgr.close()
				target := &config.Target{Address: "proxy.example:443", ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3}}}
				start := func(ctx context.Context) <-chan error {
					result := make(chan error, 1)
					go func() {
						conn, err := mgr.dial(ctx, target, "destination.example:443")
						if conn != nil {
							_ = conn.Close()
						}
						result <- err
					}()
					synctest.Wait()
					return result
				}
				budget := short
				if tc.abandonFirst {
					// The successor cannot afford to wait out the original DNS timeout.
					budget = 3 * time.Second
				}
				firstCtx, cancelFirst := context.WithTimeout(t.Context(), budget)
				defer cancelFirst()
				if tc.probeFirst {
					firstCtx = withHTTP3ManagedProbe(firstCtx)
				}
				first := start(firstCtx)
				if tc.abandonFirst {
					// No waiters are left in quic-go. The next caller waits
					// for cleanup but cannot join the abandoned physical dial.
					cancelFirst()
					if err := <-first; !errors.Is(err, context.Canceled) {
						t.Fatalf("first caller got %v, want canceled", err)
					}
				}
				nextCtx, cancelNext := context.WithTimeout(t.Context(), time.Second)
				defer cancelNext()
				next := start(nextCtx)
				wantStarted := int32(1)
				if tc.abandonFirst {
					wantStarted = 2
				}
				if got := calls.Load(); got != wantStarted {
					t.Errorf("before first timeout: got %d physical dials, want %d", got, wantStarted)
				}
				if !tc.abandonFirst {
					<-first
				}
				want, n := second, int32(2)
				if tc.early {
					want, n = tc.physicalError, 1
				}
				if err := <-next; !errors.Is(err, want) {
					t.Errorf("second caller got %v, want %v", err, want)
				}
				if got := calls.Load(); got != n {
					t.Errorf("physical dials = %d, want %d", got, n)
				}
			})
		})
	}
}

func TestHTTP3AbandonedReplacementCancelsDNS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dials := make(chan context.Context, 2)
		resolver := h3SetupOwnerResolver(func(ctx context.Context) error {
			dials <- ctx
			<-ctx.Done()
			return ctx.Err()
		})
		manager := newHTTP3ConnectManager(func(key http3ConnectTransportKey, owner context.Context) *http3.Transport {
			return newHTTP3ConnectTransportWithResolver(key, owner, resolver)
		})
		defer manager.close()
		target := &config.Target{Address: "proxy.example:443", ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3}}}
		start := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, err := manager.dial(ctx, target, "destination.example:443")
				done <- err
			}()
			synctest.Wait()
			return done
		}

		short, cancelShort := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancelShort()
		long, cancelLong := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancelLong()
		first := start(short)
		shared := <-dials
		second := start(long)
		if err := <-first; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(dials) != 1 || !errors.Is(shared.Err(), context.DeadlineExceeded) {
			t.Fatal("live second caller did not receive a replacement dial")
		}
		replacement := <-dials
		if replacement.Err() != nil {
			t.Fatal("short caller canceled the live replacement")
		}
		cancelLong()
		if err := <-second; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		synctest.Wait()
		if !errors.Is(replacement.Err(), context.Canceled) {
			t.Fatalf("replacement DNS still running after its last waiter left: %v", replacement.Err())
		}
	})
}
