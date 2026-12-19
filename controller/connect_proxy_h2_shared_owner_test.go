package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"moto/config"
	xhttp2 "moto/internal/browserhttp2"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The remaining caller can afford the original setup but not a new one.
func TestHTTP2SharedSetupRetainsInFlightProgress(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				outcome := errors.New("original physical setup finished")
				manager := newHTTP2ConnectManager(func(key http2ConnectTransportKey) *xhttp2.Transport {
					tr := newHTTP2ConnectTransport(key)
					tr.DialTLSContext = func(ctx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
						calls.Add(1)
						select {
						case <-ctx.Done():
							return nil, ctx.Err()
						case <-time.After(150 * time.Millisecond):
							return nil, outcome
						}
					}
					return tr
				})
				defer manager.closeIdle()
				target := &config.Target{Address: "shared.example:443", ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH2}}}
				start := func(ctx context.Context) <-chan error {
					result := make(chan error, 1)
					go func() {
						conn, err := manager.dial(ctx, target, "test.example:443")
						if conn != nil {
							_ = conn.Close()
						}
						result <- err
					}()
					synctest.Wait()
					return result
				}
				t0 := time.Now()
				first, cancelFirst := context.WithTimeout(t.Context(), 100*time.Millisecond)
				if cause == context.Canceled {
					cancelFirst()
					first, cancelFirst = context.WithCancel(t.Context())
				}
				defer cancelFirst()
				second, cancelSecond := context.WithTimeout(t.Context(), 210*time.Millisecond)
				defer cancelSecond()
				a, b := start(first), start(second)
				if cause == context.Canceled {
					time.Sleep(100 * time.Millisecond)
					cancelFirst()
				}
				errA := <-a
				if !errors.Is(errA, cause) || time.Since(t0) != 100*time.Millisecond {
					t.Fatalf("initiator got %v at %s", errA, time.Since(t0))
				}
				errB := <-b
				if !errors.Is(errB, outcome) || time.Since(t0) != 150*time.Millisecond || calls.Load() != 1 {
					t.Fatalf("remaining caller got %v at %s after %d physical dials, want original result at 150ms after one dial", errB, time.Since(t0), calls.Load())
				}
				var setupA, setupB *http2SetupError
				if !errors.As(errB, &setupB) || setupB.group == nil {
					t.Fatalf("missing physical failure identity: %v", errB)
				}
				if cause == context.DeadlineExceeded && (!errors.As(errA, &setupA) || setupA.group != setupB.group) {
					t.Fatalf("deadline and physical failure did not share a group: %v / %v", errA, errB)
				}
			})
		})
	}
}

// Hold the server between ClientHello and ServerHello. Cancellation of the
// first request simulates a lost Boost race while another user needs the dial.
func TestHTTP2SharedSetupRetainsTLSHandshake(t *testing.T) {
	var handshakes, requests atomic.Int32
	hello := make(chan struct{})
	proceed := make(chan struct{})
	release := sync.OnceFunc(func() { close(proceed) })
	const destination = "second.example:443"
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.ProtoMajor != 2 || r.Method != http.MethodConnect || r.Host != destination {
			t.Errorf("unexpected request %s %s %s", r.Proto, r.Method, r.Host)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		var data [4]byte
		if _, err := io.ReadFull(r.Body, data[:]); err == nil {
			_, _ = w.Write(data[:])
			w.(http.Flusher).Flush()
		}
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if handshakes.Add(1) == 1 {
			close(hello)
			<-proceed
		}
		return nil, nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	defer release()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	target := http2ConnectTestTarget(server, "", "")
	joined := make(chan struct{}, 8)
	physical := make(chan context.Context, 1)
	var dials atomic.Int32
	manager := newHTTP2ConnectManager(func(key http2ConnectTransportKey) *xhttp2.Transport {
		tr := newHTTP2ConnectTransport(key)
		tr.TLSClientConfig.RootCAs = roots
		pool := tr.ConnPool.(*http2ConnectConnPool)
		t.Cleanup(pool.closeIdleConnections)
		tr.ConnPool = &http2SetupFailureTestPool{pool: pool, joined: joined}
		dial := tr.DialTLSContext
		tr.DialTLSContext = func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			if dials.Add(1) == 1 {
				physical <- ctx
			}
			return dial(ctx, network, addr, cfg)
		}
		return tr
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	first, cancelFirst := context.WithCancel(ctx)
	defer cancelFirst()
	type result struct {
		conn net.Conn
		err  error
	}
	start := func(parent context.Context, host string) <-chan result {
		ch := make(chan result, 1)
		go func() {
			conn, err := manager.dial(parent, target, host)
			ch <- result{conn, err}
		}()
		awaitHTTP2SetupFailureTestWaiters(t, joined, 1)
		return ch
	}
	a := start(first, "first.example:443")
	select {
	case <-hello:
	case <-ctx.Done():
		t.Fatal("server received no ClientHello")
	}
	dialCtx := <-physical
	b := start(ctx, destination)
	cancelFirst()
	select {
	case r := <-a:
		if r.conn != nil {
			_ = r.conn.Close()
		}
		if r.conn != nil || !errors.Is(r.err, context.Canceled) {
			t.Fatalf("first request returned %v, %v", r.conn, r.err)
		}
	case <-ctx.Done():
		t.Fatal("canceled initiator did not return")
	}
	if err := dialCtx.Err(); err != nil {
		t.Errorf("canceled the shared handshake: %v", err)
	}
	release()
	select {
	case r := <-b:
		if r.err != nil || r.conn == nil {
			t.Fatalf("surviving request failed: %v", r.err)
		}
		defer r.conn.Close()
		assertHTTP2PingTestEcho(t, r.conn, "ping")
	case <-ctx.Done():
		t.Fatal("surviving request timed out")
	}
	if dials.Load() != 1 || handshakes.Load() != 1 || requests.Load() != 1 {
		t.Fatalf("dials=%d ClientHellos=%d CONNECTs=%d, want one of each", dials.Load(), handshakes.Load(), requests.Load())
	}
}
