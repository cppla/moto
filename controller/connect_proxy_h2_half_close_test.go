package controller

import (
	"bytes"
	"context"
	"fmt"
	"io"
	xhttp2 "moto/internal/browserhttp2"
	"testing"
	"testing/synctest"
	"time"
)

// The proxy ends its response before the client's final upload. Make the
// upload wait for one WINDOW_UPDATE after the pipe has accepted all its bytes.
func TestHTTP2ConnectResponseFINBeforeLastUpload(t *testing.T) {
	for _, headersOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("headersOnly=%t", headersOnly), func(t *testing.T) {
			payload := bytes.Repeat([]byte("last"), 2048)
			received := make(chan error, 1)
			release := make(chan struct{})
			proxy := newHTTP2FrameTestProxy(t, 0, func(_ uint64, h *xhttp2.MetaHeadersFrame, f *xhttp2.Framer) (bool, error) {
				id := h.StreamID
				if id != 1 {
					return false, nil
				}
				err := receiveHTTP2LateUpload(f, id, headersOnly, release, payload)
				received <- err
				return true, err
			})
			manager, target := proxy.newManager(t)
			conn := dialHTTP2PingTestTunnel(t, manager, target)
			guard := time.AfterFunc(3*time.Second, func() { _ = conn.Close() })
			defer guard.Stop()
			if _, err := io.ReadAll(conn); err != nil {
				t.Fatal(err)
			}
			if n, err := conn.Write(payload); n != len(payload) || err != nil {
				t.Fatalf("write = %d, %v", n, err)
			}
			if err := closeWrite(conn); err != nil {
				t.Fatal(err)
			}
			time.AfterFunc(20*time.Millisecond, func() { close(release) })
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-received:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("proxy did not receive END_STREAM")
			}
			next := dialHTTP2PingTestTunnel(t, manager, target)
			assertHTTP2PingTestEcho(t, next, "after half-close")
			if got := proxy.accepted.Load(); got != 1 {
				t.Fatalf("opened %d TLS connections, want reuse", got)
			}
		})
	}
}

func TestHTTP2ConnectUploadCloseGracePeriod(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		readEOF, writeClosed bool
		finish, want         time.Duration
	}{
		{"already sent", true, true, 0, 0},
		{"waiting for credit", true, true, 20 * time.Millisecond, 20 * time.Millisecond},
		{"stalled", true, true, -1, time.Second},
		{"interrupted read", false, true, -1, 0},
		{"interrupted write", true, false, -1, 0},
		{"abort", false, false, -1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				reader, writer := io.Pipe()
				body := &http2UploadBody{PipeReader: reader, done: make(chan struct{})}
				defer body.Close()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				releases := 0
				conn := &http2TunnelConn{
					reader: io.NopCloser(bytes.NewReader(nil)), writer: writer,
					uploadDone: body.done, cancel: cancel, release: func() { releases++ },
				}
				if tc.readEOF {
					if _, err := io.ReadAll(conn); err != nil {
						t.Fatal(err)
					}
				}
				if tc.writeClosed {
					if err := conn.CloseWrite(); err != nil {
						t.Fatal(err)
					}
				}
				start := time.Now()
				if tc.finish == 0 {
					_ = body.Close()
				} else if tc.finish > 0 {
					time.AfterFunc(tc.finish, func() { _ = body.Close() })
				}
				for range 2 {
					if err := conn.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if got := time.Since(start); got != tc.want || ctx.Err() == nil || releases != 1 {
					t.Fatalf("close took %v, want %v, canceled=%v releases=%d", got, tc.want, ctx.Err(), releases)
				}
			})
		})
	}
}

func receiveHTTP2LateUpload(f *xhttp2.Framer, id uint32, headersOnly bool, release <-chan struct{}, want []byte) error {
	const window = 1024
	if err := f.WriteSettings(xhttp2.Setting{ID: xhttp2.SettingInitialWindowSize, Val: window}); err != nil {
		return err
	}
	if err := f.WriteHeaders(xhttp2.HeadersFrameParam{
		StreamID: id, EndHeaders: true, EndStream: headersOnly,
		BlockFragment: []byte{0x88}, // HPACK static table, :status 200
	}); err != nil {
		return err
	}
	if !headersOnly {
		if err := f.WriteData(id, true, []byte("ready")); err != nil {
			return err
		}
	}
	var got []byte
	for {
		frame, err := f.ReadFrame()
		if err != nil {
			return err
		}
		switch frame := frame.(type) {
		case *xhttp2.RSTStreamFrame:
			return fmt.Errorf("reset %v after %d/%d bytes", frame.ErrCode, len(got), len(want))
		case *xhttp2.DataFrame:
			got = append(got, frame.Data()...)
			if frame.StreamEnded() {
				if !bytes.Equal(got, want) {
					return fmt.Errorf("incorrect upload at END_STREAM (%d/%d bytes)", len(got), len(want))
				}
				return nil
			}
			if len(got) == window {
				select {
				case <-release:
				case <-time.After(2 * time.Second):
					return fmt.Errorf("timed out waiting for client half-close")
				}
				if err := f.WriteWindowUpdate(id, uint32(len(want))); err != nil {
					return err
				}
			}
		}
	}
}
