package controller

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2/hpack"

	"moto/config"
	xhttp2 "moto/internal/browserhttp2"
)

type h2BudgetResult struct {
	at   time.Duration
	conn net.Conn
	err  error
}

func h2BudgetDialer(t *testing.T, dial func(context.Context) (net.Conn, error)) (*http2ConnectManager, func(context.Context) <-chan h2BudgetResult) {
	t.Helper()
	manager := newHTTP2ConnectManager(func(key http2ConnectTransportKey) *xhttp2.Transport {
		tr := newHTTP2ConnectTransport(key)
		tr.DialTLSContext = func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return dial(ctx)
		}
		return tr
	})
	target := &config.Target{
		Address:      "shared.example:443",
		ConnectProxy: &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH2}},
	}
	start := time.Now()
	return manager, func(parent context.Context) <-chan h2BudgetResult {
		result := make(chan h2BudgetResult, 1)
		go func() {
			conn, err := manager.dial(parent, target, "service.example:443")
			result <- h2BudgetResult{time.Since(start), conn, err}
		}()
		synctest.Wait()
		return result
	}
}

// Simulate 3.2 seconds of combined DNS/TCP/TLS setup, then run a real H2
// CONNECT over net.Pipe. No Internet or wall-clock delay is involved.
func TestHTTP2SharedSetupLongBudget(t *testing.T) {
	for _, tc := range []struct {
		name       string
		shortOwner bool
	}{
		{"long_owner", false},
		{"short_owner_long_joiner", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const readyAt = 3200 * time.Millisecond
				var dials, requests atomic.Int32
				raw, peer := net.Pipe()
				defer raw.Close()
				defer peer.Close()
				manager, start := h2BudgetDialer(t, func(ctx context.Context) (net.Conn, error) {
					if dials.Add(1) != 1 {
						return nil, errors.New("unexpected replacement dial")
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(readyAt):
					}
					go serveH2BudgetReply(t, peer, &requests)
					return raw, nil
				})
				defer manager.closeIdle()
				var first <-chan h2BudgetResult
				if tc.shortOwner {
					short, stop := context.WithTimeout(t.Context(), 500*time.Millisecond)
					defer stop()
					first = start(short)
					time.Sleep(100 * time.Millisecond)
				}
				long, stop := context.WithTimeout(t.Context(), 4*time.Second)
				defer stop()
				survivor := start(long)
				if first != nil {
					got := <-first
					if got.conn != nil || !errors.Is(got.err, context.DeadlineExceeded) || got.at != 500*time.Millisecond {
						t.Fatalf("short owner got %+v", got)
					}
				}
				got := <-survivor
				if got.err != nil || got.conn == nil {
					t.Fatalf("long caller got %v after %v and %d dials", got.err, got.at, dials.Load())
				}
				defer got.conn.Close()
				if got.at != readyAt || dials.Load() != 1 || requests.Load() != 1 {
					t.Fatalf("setup at %v after %d dials and %d CONNECT requests", got.at, dials.Load(), requests.Load())
				}
				var data [2]byte
				if _, err := io.ReadFull(got.conn, data[:]); err != nil || string(data[:]) != "ok" {
					t.Fatalf("tunnel read %q, %v", data, err)
				}
			})
		})
	}
}

// Once a caller has supplied a longer setup budget, no later caller can
// move the deadline. A canceled owner cannot terminate another live caller.
func TestHTTP2SharedSetupLongBudgetDoesNotSlide(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		manager, start := h2BudgetDialer(t, func(ctx context.Context) (net.Conn, error) {
			dials.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		defer manager.closeIdle()
		short, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		a := start(short)
		time.Sleep(100 * time.Millisecond)
		long, stop := context.WithTimeout(t.Context(), 4*time.Second)
		defer stop()
		b := start(long)
		cancel()
		if got := <-a; !errors.Is(got.err, context.Canceled) || got.at != 100*time.Millisecond {
			t.Fatalf("owner got %+v", got)
		}
		time.Sleep(time.Second)
		later, stopLater := context.WithTimeout(t.Context(), 8*time.Second)
		defer stopLater()
		c := start(later)
		var group *routeFailureGroup
		for _, result := range []<-chan h2BudgetResult{b, c} {
			got := <-result
			var setup *http2SetupError
			if got.at != 4100*time.Millisecond || !errors.Is(got.err, context.DeadlineExceeded) || errors.Is(got.err, context.Canceled) || !errors.As(got.err, &setup) || setup.group == nil {
				t.Fatalf("expected one shared setup timeout at 4100ms, got %v at %v", got.err, got.at)
			}
			if group != nil && group != setup.group {
				t.Fatal("shared setup lost its failure group")
			}
			group = setup.group
		}
		if dials.Load() != 1 || later.Err() != nil {
			t.Fatalf("physical dials %d, last caller %v", dials.Load(), later.Err())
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

// Use a raw peer so that no pooled server channels cross synctest bubbles.
func serveH2BudgetReply(t *testing.T, peer net.Conn, requests *atomic.Int32) {
	defer peer.Close()
	var preface [len(xhttp2.ClientPreface)]byte
	if _, err := io.ReadFull(peer, preface[:]); err != nil || string(preface[:]) != xhttp2.ClientPreface {
		t.Errorf("client preface %q: %v", preface, err)
		return
	}
	// Read independently of SETTINGS and the peer's ACK: net.Pipe has no
	// write buffer, and either endpoint can send first.
	send := xhttp2.NewFramer(peer, nil)
	settings := make(chan error, 1)
	go func() { settings <- send.WriteSettings() }()
	receive := xhttp2.NewFramer(nil, peer)
	receive.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var id uint32
	var advertised, acked bool
	for id == 0 || !advertised || !acked {
		frame, err := receive.ReadFrame()
		if err != nil {
			t.Errorf("read HTTP/2 frame: %v", err)
			return
		}
		switch f := frame.(type) {
		case *xhttp2.SettingsFrame:
			if f.IsAck() {
				acked = true
			} else {
				advertised = true
			}
		case *xhttp2.MetaHeadersFrame:
			if f.PseudoValue("method") != http.MethodConnect || f.PseudoValue("authority") != "service.example:443" {
				t.Errorf("unexpected CONNECT headers: %v", f.Fields)
				return
			}
			requests.Add(1)
			id = f.StreamID
		}
	}
	if err := <-settings; err != nil {
		t.Errorf("SETTINGS: %v", err)
		return
	}
	if err := send.WriteSettingsAck(); err != nil {
		t.Errorf("SETTINGS ack: %v", err)
		return
	}
	// HPACK static table entry 8 is :status 200.
	if err := send.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: id, EndHeaders: true, BlockFragment: []byte{0x88}}); err != nil {
		t.Errorf("response headers: %v", err)
		return
	}
	if err := send.WriteData(id, false, []byte("ok")); err != nil {
		t.Errorf("response: %v", err)
		return
	}
	_, _ = io.Copy(io.Discard, peer)
}

// A fixed long setup has an immutable deadline. net.Dialer uses this
// information to apportion time across multiple resolved addresses.
func TestHTTP2SharedFixedLongDeadlineVisible(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, stop := context.WithTimeout(t.Context(), 4*time.Second)
		defer stop()
		want, _ := parent.Deadline()
		sentinel := errors.New("finished checking the dial context")
		var checked atomic.Int32
		manager, start := h2BudgetDialer(t, func(ctx context.Context) (net.Conn, error) {
			checked.Add(1)
			if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(want) {
				t.Errorf("physical dial deadline %v (set=%t), want %v", deadline, ok, want)
			}
			return nil, sentinel
		})
		defer manager.closeIdle()
		got := <-start(parent)
		if got.conn != nil || !errors.Is(got.err, sentinel) || checked.Load() != 1 {
			t.Fatalf("dial returned %+v, attempts %d", got, checked.Load())
		}
	})
}
