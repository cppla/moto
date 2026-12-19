package controller

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"moto/config"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// Keep the local client in memory so repeated short tunnels don't exhaust
// ephemeral TCP ports. Reads and writes use independent buffers.
type relayMemoryConn struct {
	relayEOFConn
	in  bytes.Reader
	out bytes.Buffer
}

// BenchmarkHTTPConnectTransfer includes the local TCP listener and both relay
// directions, with a single established CONNECT stream per case. The upstream
// waits for the entire upload before replying, so the echo can't mask stalls
// with overlapping reads. The client verifies every byte of every round trip.
func BenchmarkHTTPConnectTransfer(b *testing.B) {
	for _, protocol := range []string{config.ConnectProxyH2, config.ConnectProxyH3} {
		for _, size := range []int{4096, 32 << 10, 1 << 20} {
			b.Run(fmt.Sprintf("%s/%d", protocol, size), func(b *testing.B) {
				target, install := newHTTPConnectIntegrationUpstream(b, protocol, func(w http.ResponseWriter, req *http.Request) {
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					buf := make([]byte, size)
					for {
						if _, err := io.ReadFull(req.Body, buf); err != nil {
							return
						}
						if _, err := w.Write(buf); err != nil {
							return
						}
						w.(http.Flusher).Flush()
					}
				})
				rule := httpConnectIntegrationRule(config.ModeBoost, target)
				server := startHTTPConnectIntegrationServer(b, rule, install)
				client := dialHTTPConnectIntegrationClient(b, server)
				reader := bufio.NewReader(client)
				writeHTTPConnectIntegrationRequest(b, client, "web.example:443")
				response := readHTTPConnectIntegrationResponse(b, reader)
				if response.StatusCode != http.StatusOK {
					b.Fatalf("CONNECT failed: %s", response.Status)
				}
				data, echo := make([]byte, size), make([]byte, size)
				for i := range data {
					data[i] = byte(i % 251)
				}
				exchange := func() {
					if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
						b.Fatal(err)
					}
					data[0]++
					if _, err := client.Write(data); err != nil {
						b.Fatal(err)
					}
					if _, err := io.ReadFull(reader, echo); err != nil || !bytes.Equal(data, echo) {
						b.Fatalf("CONNECT echo mismatch at %d bytes: %v", size, err)
					}
				}
				exchange()
				b.ReportAllocs()
				for b.Loop() {
					exchange()
				}
			})
		}
	}
}

func (c *relayMemoryConn) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c *relayMemoryConn) Write(p []byte) (int, error) { return c.out.Write(p) }

func TestConnectRelayConcurrentPayloadAndMetrics(t *testing.T) {
	// Mix the two frontends and distinct payloads across buffer boundaries.
	// Every tunnel must retain both its bytes and its own accounting.
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			request := bytes.Repeat([]byte{byte(i)}, (32<<10)+i)
			response := bytes.Repeat([]byte{byte(i + 16)}, (64<<10)-i)
			var local, upstream relayMemoryConn
			local.in.Reset(request)
			upstream.in.Reset(response)
			var client net.Conn = &httpConnectClientConn{Conn: &local}
			if i%2 != 0 {
				client = &socks5ClientConn{Conn: &local}
			}
			metrics := &connectProxyTunnelMetrics{}
			target := &observedConnectProxyConn{Conn: &upstream, metrics: metrics}
			result := relayBidirectional(t.Context(), client, target)
			if relayHasError(result) || !bytes.Equal(local.out.Bytes(), response) || !bytes.Equal(upstream.out.Bytes(), request) {
				t.Errorf("tunnel %d: corrupt payload or relay error: %+v", i, result)
			}
			if result.ClientToTarget.Bytes != int64(len(request)) || result.TargetToClient.Bytes != int64(len(response)) ||
				metrics.clientToTargetBytes.Load() != uint64(len(request)) || metrics.targetToClientBytes.Load() != uint64(len(response)) {
				t.Errorf("tunnel %d: bytes=%+v counters=%d/%d", i, result, metrics.clientToTargetBytes.Load(), metrics.targetToClientBytes.Load())
			}
		})
	}
	wg.Wait()
}

func BenchmarkConnectRelay(b *testing.B) {
	request := bytes.Repeat([]byte("up"), 2048)
	response := bytes.Repeat([]byte("down"), 1024)
	for _, protocol := range []string{config.ProtocolHTTP, config.ProtocolSOCKS5} {
		b.Run(protocol, func(b *testing.B) {
			var local, upstream relayMemoryConn
			var client net.Conn = &httpConnectClientConn{Conn: &local}
			if protocol == config.ProtocolSOCKS5 {
				client = &socks5ClientConn{Conn: &local}
			}
			b.ReportAllocs()
			for b.Loop() {
				local.in.Reset(request)
				upstream.in.Reset(response)
				local.out.Reset()
				upstream.out.Reset()
				result := relayBidirectional(b.Context(), client, &upstream)
				if relayHasError(result) || !bytes.Equal(local.out.Bytes(), response) || !bytes.Equal(upstream.out.Bytes(), request) {
					b.Fatalf("relay failed: %+v", result)
				}
			}
		})
	}
}

// Exercise parsing, routing, a new CONNECT stream, and a byte-checked echo
// over a warmed TLS/QUIC loopback upstream. Counts include the test server.
func BenchmarkHTTPConnectLoopback(b *testing.B) {
	payload := bytes.Repeat([]byte("moto"), 1024)
	request := append([]byte("CONNECT web.example:443 HTTP/1.1\r\nHost: web.example:443\r\n\r\n"), payload...)
	response := append([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"), payload...)
	for _, protocol := range []string{config.ConnectProxyH2, config.ConnectProxyH3} {
		b.Run(protocol, func(b *testing.B) {
			target, install := newHTTPConnectIntegrationUpstream(b, protocol, func(w http.ResponseWriter, req *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				_, _ = io.Copy(w, req.Body)
			})
			r := newRoutingRuntime()
			defer r.stopBackground()
			install(r)
			rule := httpConnectIntegrationRule(config.ModeNormal, target)
			var local relayMemoryConn
			run := func() {
				local.in.Reset(request)
				local.out.Reset()
				ctx, cancel := context.WithTimeout(b.Context(), 5*time.Second)
				r.dispatch(ctx, &local, rule)
				cancel()
				if !bytes.Equal(local.out.Bytes(), response) {
					b.Fatalf("CONNECT reply mismatch: got %d bytes, want %d", local.out.Len(), len(response))
				}
			}
			run()
			b.ReportAllocs()
			for b.Loop() {
				run()
			}
		})
	}
}
