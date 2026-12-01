package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"moto/config"
	xhttp2 "moto/internal/browserhttp2"
)

func TestHTTP2FirstSharedH2H3SetupFailuresCountOnce(t *testing.T) {
	for _, waiters := range []int{1, 6} {
		t.Run(fmt.Sprintf("%d_requests", waiters), func(t *testing.T) {
			endpoint, roots, _, _ := startHTTP3CloseObservationServer(t, "", 0)
			listener, err := net.Listen("tcp", endpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			joined := make(chan struct{}, waiters)
			var h2Dials, h3Dials atomic.Int32
			runtime := newHTTP2SetupFailureTestRuntime(t, func(key http2ConnectTransportKey) *xhttp2.Transport {
				transport := newHTTP2ConnectTransport(key)
				dial := transport.DialTLSContext
				transport.DialTLSContext = func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
					h2Dials.Add(1)
					return dial(ctx, network, address, cfg)
				}
				return transport
			}, joined)

			// Hold the first QUIC handshake for the fallback requests, then let it
			// fail certificate verification. The next handshake trusts the server.
			releaseQUIC := make(chan struct{})
			runtime.connectProxy.h3.newTransport = func(key http3ConnectTransportKey, owner context.Context) *http3.Transport {
				transport := newHTTP3ConnectTransportWithOwner(key, owner)
				transport.TLSClientConfig.RootCAs = roots
				dial := transport.Dial
				transport.Dial = func(ctx context.Context, address string, cfg *tls.Config, options *quic.Config) (*quic.Conn, error) {
					if h3Dials.Add(1) == 1 {
						select {
						case <-releaseQUIC:
						case <-ctx.Done():
							return nil, ctx.Err()
						}
						cfg = cfg.Clone()
						cfg.RootCAs = x509.NewCertPool()
					}
					return dial(ctx, address, cfg, options)
				}
				return transport
			}

			rule := http2SetupFailureTestRule("mixed-shared-setup", endpoint, true)
			target := rule.Targets[0]
			target.ConnectProxy.Protocols = []string{config.ConnectProxyH2, config.ConnectProxyH3}
			target.ConnectProxy.ServerName = "example.com"
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			results := make(chan error, waiters)
			for range waiters {
				go func() { results <- dialHTTP2SetupFailureTestRoute(ctx, runtime, rule) }()
			}
			awaitHTTP2SetupFailureTestWaiters(t, joined, waiters)
			peer, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var hello [1]byte
			if _, err := io.ReadFull(peer, hello[:]); err != nil {
				t.Fatal(err)
			}
			_ = peer.Close()
			_ = listener.Close()
			waitForHTTP3ActiveSlots(t, runtime.connectProxy.h3, http3ConnectKey(target), waiters)
			close(releaseQUIC)
			for range waiters {
				select {
				case err := <-results:
					var h2 *http2SetupError
					var h3 *http3SetupError
					if !errors.As(err, &h2) || !errors.As(err, &h3) {
						t.Fatalf("expected both failed handshakes, got %v", err)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			if h2Dials.Load() != 1 || h3Dials.Load() != 1 {
				t.Fatalf("physical handshakes H2/H3 = %d/%d, want 1/1", h2Dials.Load(), h3Dials.Load())
			}
			state := runtime.routes.snapshot(rule, endpoint, time.Now())
			if state.ConsecutiveFailures != 1 || state.CircuitOpen {
				t.Errorf("shared dual failure: consecutive=%d open=%v, want 1 and false", state.ConsecutiveFailures, state.CircuitOpen)
			}

			conn, _, err := runtime.outboundDialRoute(withConnectDestination(ctx, "echo.example:443"), rule, endpoint)
			if err != nil {
				t.Fatalf("next request after QUIC recovery: %v", err)
			}
			defer conn.Close()
			timer := time.AfterFunc(5*time.Second, func() { _ = conn.Close() })
			defer timer.Stop()
			assertConnectTunnelEcho(t, conn, "immediate H3 recovery")
		})
	}
}
