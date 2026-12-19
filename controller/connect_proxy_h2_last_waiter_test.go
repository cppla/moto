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
)

// An abandoned dial can finish with an ordinary network error even when its
// context was canceled. Late callers must neither join it nor share its error.
func TestHTTP2SharedSetupLastWaiterCancelsDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		stopped := make(chan struct{})
		finish := make(chan struct{})
		oldErr, freshErr := errors.New("abandoned"), errors.New("fresh")
		manager := newHTTP2ConnectManager(func(key http2ConnectTransportKey) *xhttp2.Transport {
			tr := newHTTP2ConnectTransport(key)
			tr.DialTLSContext = func(ctx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
				if dials.Add(1) == 1 {
					<-ctx.Done()
					close(stopped)
					<-finish
					return nil, oldErr
				}
				return nil, freshErr
			}
			return tr
		})
		defer manager.closeIdle()
		target := &config.Target{Address: "shared.example:443", ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH2}}}
		start := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				conn, err := manager.dial(ctx, target, "service.example:443")
				if conn != nil {
					_ = conn.Close()
				}
				done <- err
			}()
			synctest.Wait()
			return done
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		first, leaveA := context.WithCancel(ctx)
		second, leaveB := context.WithCancel(ctx)
		a, b := start(first), start(second)
		leaveB()
		if err := <-b; !errors.Is(err, context.Canceled) {
			t.Fatalf("second: %v", err)
		}
		synctest.Wait()
		select {
		case <-stopped:
			t.Error("dial stopped while initiator was waiting")
		default:
		}
		leaveA()
		if err := <-a; !errors.Is(err, context.Canceled) {
			t.Fatalf("first: %v", err)
		}
		synctest.Wait()
		select {
		case <-stopped:
		default:
			t.Error("dial left running without waiters")
		}
		next := start(ctx)
		if dials.Load() != 1 {
			t.Error("replacement started before old dial finished")
		}
		close(finish)
		if err := <-next; !errors.Is(err, freshErr) || dials.Load() != 2 {
			t.Fatalf("new request got %v after %d dials, want fresh setup", err, dials.Load())
		}
		synctest.Wait()
		manager.mu.Lock()
		active := len(manager.active)
		manager.mu.Unlock()
		if active != 0 {
			t.Fatalf("retained %d active leases", active)
		}
	})
}
