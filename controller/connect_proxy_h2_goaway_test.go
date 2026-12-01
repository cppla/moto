package controller

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"moto/config"
	xhttp2 "moto/internal/browserhttp2"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

func TestHTTP2ConnectGracefulGoAway(t *testing.T) {
	for _, repeat := range []bool{false, true} {
		name := "recovers"
		if repeat {
			name = "retry_is_bounded"
		}
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			proxy := newHTTP2FrameTestProxy(t, 0, func(id uint64, h *xhttp2.MetaHeadersFrame, f *xhttp2.Framer) (bool, error) {
				requests.Add(1)
				wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("test:user"))
				authorized := false
				for _, field := range h.RegularFields() {
					if field.Name == "proxy-authorization" && field.Value == wantAuth {
						authorized = true
					}
				}
				if !authorized {
					t.Error("missing original CONNECT credentials")
				}
				if id == 1 && h.StreamID > 1 {
					return true, f.WriteGoAway(1, xhttp2.ErrCodeNo, nil)
				}
				if repeat && id > 1 {
					return true, f.WriteGoAway(0, xhttp2.ErrCodeNo, nil)
				}
				return false, nil
			})
			manager, target := proxy.newManager(t)
			target.ConnectProxy.BasicAuth = &config.BasicAuthConfig{Username: "test", Password: "user"}
			active := dialHTTP2PingTestTunnel(t, manager, target)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			tunnel, err := manager.dial(ctx, target, "service.example:443")
			if repeat {
				if tunnel != nil || !errors.Is(err, xhttp2.ErrUnprocessedConnect) {
					t.Fatalf("repeated graceful refusals returned tunnel=%v, err=%v", tunnel, err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				defer tunnel.Close()
				assertHTTP2PingTestEcho(t, tunnel, "new tunnel")
			}
			assertHTTP2PingTestEcho(t, active, "original tunnel survives drain")
			if requests.Load() != 3 || proxy.accepted.Load() != 2 {
				t.Fatalf("CONNECTs=%d physical connections=%d, want 3 and 2", requests.Load(), proxy.accepted.Load())
			}
		})
	}
}

func TestHTTP2ConnectGoAwayDoesNotReplayAmbiguousStreams(t *testing.T) {
	tests := []struct {
		name          string
		code          xhttp2.ErrCode
		included      bool
		closePeer     bool
		informational bool
	}{
		{name: "connection_error", code: xhttp2.ErrCodeInternal},
		{name: "stream_included_before_disconnect", code: xhttp2.ErrCodeNo, included: true, closePeer: true},
		{name: "disconnect_without_goaway", closePeer: true},
		{name: "103_received_before_contradictory_goaway", informational: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			proxy := newHTTP2FrameTestProxy(t, 0, func(_ uint64, h *xhttp2.MetaHeadersFrame, f *xhttp2.Framer) (bool, error) {
				if requests.Add(1) == 1 {
					return false, nil
				}
				if test.informational {
					var block bytes.Buffer
					if err := hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "103"}); err != nil {
						return true, err
					}
					if err := f.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: h.StreamID, BlockFragment: block.Bytes(), EndHeaders: true}); err != nil {
						return true, err
					}
				}
				if test.included {
					if err := f.WriteGoAway(h.StreamID, test.code, nil); err != nil {
						return true, err
					}
				}
				if test.closePeer {
					return true, io.EOF
				}
				return true, f.WriteGoAway(1, test.code, nil)
			})
			manager, target := proxy.newManager(t)
			_ = dialHTTP2PingTestTunnel(t, manager, target)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			tunnel, err := manager.dial(ctx, target, "service.example:443")
			if tunnel != nil || err == nil || errors.Is(err, xhttp2.ErrUnprocessedConnect) || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("unexpected tunnel=%v, err=%v", tunnel, err)
			}
			if requests.Load() != 2 || proxy.accepted.Load() != 1 {
				t.Fatalf("CONNECTs=%d physical connections=%d, want 2 and 1", requests.Load(), proxy.accepted.Load())
			}
		})
	}
}

func TestHTTP2ConnectGoAwayRetryUsesCallerDeadline(t *testing.T) {
	var attempts atomic.Int32
	proxy := newHTTP2FrameTestProxy(t, 0, func(_ uint64, _ *xhttp2.MetaHeadersFrame, f *xhttp2.Framer) (bool, error) {
		if attempts.Add(1) == 1 {
			return true, f.WriteGoAway(0, xhttp2.ErrCodeNo, nil)
		}
		return true, nil // Leave the replacement CONNECT awaiting its response.
	})
	manager, target := proxy.newManager(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tunnel, err := manager.dial(ctx, target, "service.example:443")
	if tunnel != nil || !errors.Is(err, context.DeadlineExceeded) || attempts.Load() != 2 {
		t.Fatalf("tunnel=%v err=%v CONNECTs=%d", tunnel, err, attempts.Load())
	}
}
