package controller

import (
	"bytes"
	"context"
	"io"
	"moto/config"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

// Model a local TCP client that sends its final payload only after receiving FIN.
type http3LateUploadPeer struct {
	net.Conn
	closedWrite chan struct{}
	closeOnce   sync.Once
	src         *bytes.Reader
}

func (p *http3LateUploadPeer) Read(b []byte) (int, error)  { <-p.closedWrite; return p.src.Read(b) }
func (p *http3LateUploadPeer) Write(b []byte) (int, error) { return len(b), nil }
func (p *http3LateUploadPeer) CloseWrite() error {
	p.closeOnce.Do(func() { close(p.closedWrite) })
	return nil
}
func (p *http3LateUploadPeer) Close() error { return p.CloseWrite() }

func TestHTTP3RelayResponseFINBeforeLastUpload(t *testing.T) {
	type acceptedTunnel struct {
		stream *http3.Stream
		peer   *quic.Conn
	}
	for _, tc := range []struct {
		name      string
		window    uint64
		retire    bool
		lastLease bool
		delayRead bool
	}{
		{name: "default"},
		{name: "flow controlled", window: 1024},
		{name: "retired", retire: true},
		{name: "read after peer close", retire: true, delayRead: true},
		{name: "retired and flow controlled", window: 1024, retire: true},
		{name: "last generation lease", window: 1024, lastLease: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch := make(chan acceptedTunnel, 1)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				str := w.(http3.HTTPStreamer).HTTPStream()
				_ = str.Close()
				ch <- acceptedTunnel{str, r.Context().Value(http3TestServerConnKey{}).(*quic.Conn)}
			})
			endpoint, roots, closeServer, _ := startHTTP3ConnectTestServerWithQUICConfig(t, handler, &quic.Config{InitialStreamReceiveWindow: tc.window})
			defer closeServer()
			manager := newHTTP3ConnectManager(func(key http3ConnectTransportKey, owner context.Context) *http3.Transport {
				tr := newHTTP3ConnectTransportWithOwner(key, owner)
				tr.TLSClientConfig.RootCAs = roots
				return tr
			})
			defer manager.close()
			target := &config.Target{Address: endpoint, ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH3}}}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			conn, err := manager.dial(ctx, target, "example.org:443")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			tunnel := <-ch
			str := tunnel.stream
			if err := str.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			manager.mu.Lock()
			physical := conn.(*http3TunnelConn).stats.slot.connection.(*quic.Conn)
			manager.mu.Unlock()
			var generation *routingGeneration
			if tc.lastLease {
				generation = &routingGeneration{runtime: newRoutingRuntime(), done: make(chan struct{})}
				generation.runtime.connectProxy.h3.close()
				generation.runtime.connectProxy.h3 = manager
				if !generation.tryAcquire() {
					t.Fatal("cannot acquire fresh generation")
				}
				generation.retire()
			} else if tc.retire {
				manager.retire()
			}
			payload := bytes.Repeat([]byte{'x'}, 8192)
			client := &http3LateUploadPeer{closedWrite: make(chan struct{}), src: bytes.NewReader(payload)}
			res := relayBidirectional(ctx, client, conn)
			if res.ClientToTarget.Bytes != int64(len(payload)) || res.ClientToTarget.Err != nil || res.TargetToClient.Err != nil {
				t.Fatalf("relay=%+v", res)
			}
			// The caller immediately closes the tunnel. A small receive
			// window keeps the asynchronous upload blocked until we read.
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if generation != nil {
				// Releasing the last lease runs the entire generation cleanup.
				go generation.release()
				select {
				case <-generation.done:
					t.Fatal("generation cleanup overtook a flow-controlled upload")
				case <-time.After(20 * time.Millisecond):
				}
			}
			if tc.delayRead {
				// The full upload fits in the initial window. Let QUIC acknowledge it
				// and process the peer's close before consuming any application bytes.
				waitHTTP3PhysicalClosed(t, tunnel.peer)
			}
			got, err := io.ReadAll(str)
			if !bytes.Equal(got, payload) || err != nil {
				t.Fatalf("relay=%+v, got %d, err=%v", res, len(got), err)
			}
			if tc.retire || generation != nil {
				waitHTTP3PhysicalClosed(t, physical)
			}
			if generation != nil {
				select {
				case <-generation.done:
				case <-ctx.Done():
					t.Fatal("generation cleanup did not finish after its last stream")
				}
			}
		})
	}
}

func TestHTTP3UploadCloseGracePeriod(t *testing.T) {
	for _, event := range []string{"already sent", "sent", "timeout", "shutdown"} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := newHTTP3ConnectManager(nil)
				defer manager.close()
				done := make(chan struct{})
				released := make(chan struct{})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if event == "already sent" {
					close(done)
				}
				start := time.Now()
				manager.finishHTTP3Upload(done, cancel, func() { close(released) })
				synctest.Wait()
				if event != "already sent" {
					select {
					case <-released:
						t.Fatal("released a pending upload")
					default:
					}
				}
				var elapsed time.Duration
				switch event {
				case "sent":
					close(done)
				case "timeout":
					elapsed = http3CloseGracePeriod
				case "shutdown":
					manager.close()
				}
				<-released
				if time.Since(start) != elapsed {
					t.Fatalf("released after %v, want %v", time.Since(start), elapsed)
				}
				wantCanceled := event == "timeout" || event == "shutdown"
				if (ctx.Err() != nil) != wantCanceled {
					t.Fatalf("upload cancellation = %v, want canceled %v", ctx.Err(), wantCanceled)
				}
			})
		})
	}
}
