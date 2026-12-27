package controller

import (
	"context"
	"errors"
	"moto/config"
	xhttp2 "moto/internal/browserhttp2"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

func TestConnectProxySilentFallbackScope(t *testing.T) {
	target := h2FirstTestTarget()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var token, seen *xhttp2.ConnectTimeout
	manager := &connectProxyManager{dialers: map[string]connectProxyDialFunc{
		config.ConnectProxyH2: func(context.Context, *config.Target, string) (net.Conn, error) {
			if token == nil {
				return nil, context.DeadlineExceeded
			}
			return nil, token
		},
		config.ConnectProxyH3: func(ctx context.Context, _ *config.Target, _ string) (net.Conn, error) {
			seen = connectFallbackFromContext(ctx)
			return nil, context.DeadlineExceeded
		},
	}}
	check := func(want *xhttp2.ConnectTimeout) {
		t.Helper()
		seen = new(xhttp2.ConnectTimeout)
		_, err := manager.dial(ctx, target, "service.example:443")
		var leaked *xhttp2.ConnectTimeout
		if !errors.Is(err, context.DeadlineExceeded) || errors.As(err, &leaked) || seen != want {
			t.Fatalf("err=%v leaked=%p fallback=%p, want %p", err, leaked, seen, want)
		}
	}
	token = new(xhttp2.ConnectTimeout)
	check(token)
	token = nil
	check(nil)
	token = new(xhttp2.ConnectTimeout)
	target.ConnectProxy.Protocols = []string{config.ConnectProxyH3, config.ConnectProxyH2}
	check(nil)
	target.ConnectProxy.Protocols = []string{config.ConnectProxyH3}
	check(nil)
}

func TestHTTP3SilentConnectRequiresSameUnresponsiveConnection(t *testing.T) {
	for _, name := range []string{
		"silent", "last lease at capacity", "capacity with sibling", "no deadline", "short budget",
		"canceled hedge", "still waiting", "not acquired", "waiting for credit", "late headers",
		"retry after GOAWAY", "no prior connection", "redial", "connection closed", "closing slot",
		"retired", "removed", "warming", "replacement started", "already rotating",
		"one sent", "counter decreased", "incoming ACK",
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn := &fakeHTTP3StatsConnection{ctx: context.Background(), stats: quic.ConnectionStats{
					PacketsSent: 10, PacketsReceived: 20,
				}}
				key := http3ConnectKey(h2FirstTestTarget())
				slot := &http3ConnectTransportSlot{lifecycle: http3TransportServing, connection: conn, connectionID: 1, active: 2}
				manager := &http3ConnectManager{transports: map[http3ConnectTransportKey][]*http3ConnectTransportSlot{key: {slot}}}
				budget := time.Second
				if name == "short budget" {
					budget = connectSilenceWindow - 1
				}
				ctx, cancel := context.WithTimeout(context.Background(), budget)
				defer cancel()
				switch name {
				case "no deadline":
					ctx = context.Background()
				case "already rotating":
					slot.replacement = &http3ConnectTransportSlot{}
				case "no prior connection":
					slot.connection = nil
				}
				w := &http3SetupWaiter{ctx: ctx, http3SetupTrace: new(http3SetupTrace)}
				w.startLocked(ctx, slot)
				slot.connection, slot.replacement = conn, nil
				w.getConn("")
				if name != "not acquired" {
					w.gotConnection.Store(true)
				}
				if name == "late headers" {
					time.Sleep(budget - connectSilenceWindow + 1)
				}
				if name != "waiting for credit" {
					w.onWroteHeaders()
				}
				conn.stats.PacketsSent += 2
				switch name {
				case "canceled hedge":
					cancel()
				case "retry after GOAWAY":
					w.getConn("")
					w.gotConnection.Store(true)
				case "redial":
					slot.connectionID++
				case "connection closed":
					closed, stop := context.WithCancel(context.Background())
					stop()
					conn.ctx = closed
				case "closing slot":
					slot.closeRequested.Store(true)
				case "retired":
					manager.retired = true
				case "removed":
					delete(manager.transports, key)
				case "warming":
					slot.lifecycle = http3TransportWarming
				case "replacement started":
					slot.replacement = &http3ConnectTransportSlot{}
				case "capacity with sibling":
					manager.maxTransportsPerKey = 1
				case "last lease at capacity":
					slot.active, manager.maxTransportsPerKey = 1, 1
				case "one sent":
					conn.stats.PacketsSent--
				case "counter decreased":
					conn.stats.PacketsSent = 0
				case "incoming ACK":
					conn.stats.PacketsReceived++
				}
				if name != "still waiting" && name != "no deadline" {
					<-ctx.Done()
				}
				want := name == "silent" || name == "last lease at capacity"
				if got := manager.drainSilentHTTP3Locked(key, slot, w); got != want || (slot.lifecycle == http3TransportDraining) != want {
					t.Fatalf("drained=%v lifecycle=%s, want drain=%v", got, slot.lifecycle, want)
				}
				if !want {
					return
				}
				manager.releaseTransport(key, slot)
				if slot.active > 0 {
					if slot.closeRequested.Load() || !manager.containsSlotLocked(key, slot) {
						t.Fatal("closed transport with an active sibling")
					}
					manager.releaseTransport(key, slot)
				}
				if !slot.closeRequested.Load() || manager.containsSlotLocked(key, slot) {
					t.Fatal("last lease failed to release the silent transport")
				}
			})
		})
	}
}

type silentReplyPacketConn struct {
	net.PacketConn
	drop atomic.Bool
}

func (p *silentReplyPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if p.drop.Load() {
		return len(b), nil
	}
	return p.PacketConn.WriteTo(b, addr)
}

// Exercise both real transports, including the reset PING and QUIC counters.
// Keep one tunnel on each old connection to verify that neither is torn down.
func TestConnectProxySilentFallbackRecoversOnNextRequest(t *testing.T) {
	var stalled atomic.Bool
	var lastConnect atomic.Uint64
	peer := newHTTP2FrameTestProxy(t, 0, func(id uint64, _ *xhttp2.MetaHeadersFrame, _ *xhttp2.Framer) (bool, error) {
		lastConnect.Store(id)
		return id == 1 && stalled.Load(), nil
	})
	h2 := newHTTP2ConnectManager(func(key http2ConnectTransportKey) *xhttp2.Transport {
		tr := newHTTP2ConnectTransport(key)
		tr.TLSClientConfig.RootCAs = peer.roots
		return tr
	})
	t.Cleanup(h2.closeIdle)
	target := h2FirstTestTarget()
	target.Address, target.ConnectProxy.ServerName = peer.listener.Addr().String(), "127.0.0.1"
	socket, err := net.ListenPacket("udp4", target.Address)
	if err != nil {
		t.Fatal(err)
	}
	udp := &silentReplyPacketConn{PacketConn: socket}
	_, roots, _, accepts := serveHTTP3CloseObservation(t, udp, "", 0)
	h3 := newHTTP3ConnectManager(func(key http3ConnectTransportKey, owner context.Context) *http3.Transport {
		tr := newHTTP3ConnectTransportWithOwner(key, owner)
		tr.TLSClientConfig.RootCAs = roots
		return tr
	})
	t.Cleanup(h3.close)
	manager := &connectProxyManager{dialers: map[string]connectProxyDialFunc{
		config.ConnectProxyH2: h2.dial, config.ConnectProxyH3: h3.dial,
	}}
	dial := func(fn connectProxyDialFunc) net.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		c, err := fn(ctx, target, "service.example:443")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	oldH2, oldH3 := dial(h2.dial), dial(h3.dial)
	assertHTTP2PingTestEcho(t, oldH2, "warm H2")
	assertHTTP2PingTestEcho(t, oldH3, "warm H3")
	stalled.Store(true)
	peer.dropFirstPingACK.Store(true)
	udp.drop.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 2400*time.Millisecond)
	_, err = manager.dial(ctx, target, "service.example:443")
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) || peer.accepted.Load() != 1 || accepts.Load() != 1 {
		t.Fatalf("first request: err=%v, physical H2=%d H3=%d", err, peer.accepted.Load(), accepts.Load())
	}
	if id := receiveHTTP2PingTestEvent(t, peer.droppedPings, "reset PING"); id != 1 {
		t.Fatalf("reset PING on connection %d", id)
	}
	failure, ok := errors.AsType[*connectResetTimeout](connectProxyRouteObservationError(err))
	if !ok || failure.progress == nil || resetHasProgress(failure.progress) {
		t.Fatalf("missing or premature reset evidence: %v", err)
	}
	stalled.Store(false)
	udp.drop.Store(false)
	assertHTTP2PingTestEcho(t, dial(manager.dial), "new H2")
	assertHTTP2PingTestEcho(t, dial(h3.dial), "new H3")
	if peer.accepted.Load() != 2 || accepts.Load() != 2 {
		t.Fatalf("new requests reused silent connections: physical H2=%d H3=%d", peer.accepted.Load(), accepts.Load())
	}
	if resetHasProgress(failure.progress) {
		t.Fatal("a different physical connection signalled recovery")
	}
	assertHTTP2PingTestEcho(t, oldH2, "live H2 sibling")
	if !resetHasProgress(failure.progress) {
		t.Fatal("sibling DATA did not signal recovery")
	}
	probe := dial(func(ctx context.Context, target *config.Target, dest string) (net.Conn, error) {
		return manager.dial(context.WithValue(ctx, connectResetProbeKey{}, failure.progress), target, dest)
	})
	assertHTTP2PingTestEcho(t, probe, "recovered H2")
	if lastConnect.Load() != 1 || peer.accepted.Load() != 2 || accepts.Load() != 2 {
		t.Fatal("probe missed the recovered H2 connection")
	}
	assertHTTP2PingTestEcho(t, oldH3, "live H3 sibling")
}
