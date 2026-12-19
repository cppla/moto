package controller

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"moto/config"
	xhttp2 "moto/internal/browserhttp2"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestHTTP2SharedSetupCancelsBlockedPreface(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, peer := net.Pipe()
		defer raw.Close()
		defer peer.Close() // Unblock the old implementation even on a failed assertion.
		if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		var pool *http2ConnectConnPool
		var dialCtx context.Context
		manager := newHTTP2ConnectManager(func(key http2ConnectTransportKey) *xhttp2.Transport {
			tr := newHTTP2ConnectTransport(key)
			pool = tr.ConnPool.(*http2ConnectConnPool)
			tr.DialTLSContext = func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				dialCtx = ctx
				return raw, nil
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
		first, leaveFirst := context.WithCancel(t.Context())
		defer leaveFirst()
		second, leaveSecond := context.WithCancel(t.Context())
		defer leaveSecond()
		a := start(first)
		// Read only the first byte. The rest of the client preface cannot
		// drain, and the setup socket itself has no write deadline.
		var prefix [1]byte
		if _, err := io.ReadFull(peer, prefix[:]); err != nil || prefix[0] != xhttp2.ClientPreface[0] {
			t.Fatalf("preface %q, err %v", prefix, err)
		}
		b := start(second)
		leaveFirst()
		if err := <-a; !errors.Is(err, context.Canceled) {
			t.Fatalf("first caller: %v", err)
		}
		synctest.Wait()
		if dialCtx.Err() != nil {
			t.Fatal("canceled a preface with another active waiter")
		}
		leaveSecond()
		if err := <-b; !errors.Is(err, context.Canceled) {
			t.Fatalf("second caller: %v", err)
		}
		synctest.Wait()
		manager.mu.Lock()
		active := len(manager.active)
		manager.mu.Unlock()
		pool.mu.Lock()
		pending, cached := len(pool.dialing), len(pool.keys)
		pool.mu.Unlock()
		if !errors.Is(dialCtx.Err(), context.Canceled) || active != 0 || pending != 0 || cached != 0 {
			t.Fatalf("after last waiter: context %v, leases %d, pending %d, cached %d", dialCtx.Err(), active, pending, cached)
		}
		if n, err := peer.Read(prefix[:]); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("setup socket still open: read %d, %v", n, err)
		}
	})
}

// Cancel after the peer accepts the initial bytes but before the socket
// reports success to NewClientConn.
type cancelAfterPrefaceWrite struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *cancelAfterPrefaceWrite) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err == nil {
		c.cancel()
	}
	return n, err
}

func TestHTTP2PrefaceCancellationBoundary(t *testing.T) {
	for _, stage := range []string{"during flush", "after publication"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw, peer := net.Pipe()
				defer raw.Close()
				defer peer.Close()
				if err := peer.SetDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				tr := newHTTP2ConnectTransport(http2ConnectTransportKey{address: "shared.example:443"})
				pool := tr.ConnPool.(*http2ConnectConnPool)
				tr.DialTLSContext = func(context.Context, string, string, *tls.Config) (net.Conn, error) {
					if stage == "during flush" {
						return &cancelAfterPrefaceWrite{raw, cancel}, nil
					}
					return raw, nil
				}
				var cc *xhttp2.ClientConn
				var setupErr error
				go func() { cc, setupErr = pool.newClientConn(ctx, "shared.example:443") }()
				preface := make([]byte, len(xhttp2.ClientPreface))
				if _, err := io.ReadFull(peer, preface); err != nil || string(preface) != xhttp2.ClientPreface {
					t.Fatalf("preface %q, err %v", preface, err)
				}
				fr := xhttp2.NewFramer(peer, peer)
				for range 2 { // SETTINGS, WINDOW_UPDATE
					if _, err := fr.ReadFrame(); err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				if stage == "during flush" {
					if cc != nil || !errors.Is(setupErr, context.Canceled) {
						t.Fatalf("canceled socket published: client %v, err %v", cc != nil, setupErr)
					}
					return
				}
				if cc == nil || setupErr != nil {
					t.Fatalf("setup: client %v, err %v", cc != nil, setupErr)
				}
				defer cc.Close()
				// A completed shared dial always cancels its private setup
				// context. This must not close an established connection.
				cancel()
				synctest.Wait()
				if err := fr.WriteSettings(); err != nil {
					t.Fatal(err)
				}
				frame, err := fr.ReadFrame()
				if ack, ok := frame.(*xhttp2.SettingsFrame); err != nil || !ok || !ack.IsAck() {
					t.Fatalf("expected SETTINGS ack after setup cleanup, got %T, %v", frame, err)
				}
			})
		})
	}
}
