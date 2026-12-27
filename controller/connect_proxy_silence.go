package controller

import (
	"context"
	xhttp2 "moto/internal/browserhttp2"
	"sync/atomic"
	"time"
)

// Allow nearly a full second after each CONNECT header write. A short
// remaining budget, a blocked stream or a slow handshake is inconclusive.
const connectSilenceWindow = 900 * time.Millisecond

type connectFallbackKey struct{}

type connectResetProbeKey struct{}

func connectResetProbe(ctx context.Context) <-chan struct{} {
	progress, _ := ctx.Value(connectResetProbeKey{}).(<-chan struct{})
	return progress
}

// Preserve the reset identity only for a failed H2 stream followed by a
// timed-out H3 fallback. A status, capacity error or cancellation is distinct.
type connectResetTimeout struct {
	error
	progress <-chan struct{}
}

func (e *connectResetTimeout) Unwrap() error { return e.error }

func connectFallbackFromContext(ctx context.Context) *xhttp2.ConnectTimeout {
	fallback, _ := ctx.Value(connectFallbackKey{}).(*xhttp2.ConnectTimeout)
	return fallback
}

// The detached stream retains the trace, not the caller's setup context.
type http3SetupTrace struct {
	gotConnection, wroteHeaders atomic.Bool
	connectionID                uint64
	sent, received              uint64
	headerCutoff                time.Time
	headersInTime               atomic.Bool
}

func (s *http3SetupTrace) getConn(string) {
	// A GOAWAY can retry the same CONNECT on a fresh connection. Only
	// the latest attempt can be waiting for stream credit or a response.
	s.gotConnection.Store(false)
	s.wroteHeaders.Store(false)
	s.headersInTime.Store(false)
}

func (s *http3SetupTrace) onWroteHeaders() {
	if s.connectionID != 0 {
		s.headersInTime.Store(!time.Now().After(s.headerCutoff))
	}
	s.wroteHeaders.Store(true)
}

// Snapshot only an ordinary request reusing an established physical connection.
// A slot can redial internally even if its address and transport stay the same.
func (s *http3SetupTrace) startLocked(ctx context.Context, slot *http3ConnectTransportSlot) {
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) < connectSilenceWindow || slot.connectionID == 0 ||
		slot.connection == nil || slot.connection.Context().Err() != nil || slot.replacement != nil {
		return
	}
	stats := slot.connection.ConnectionStats()
	s.connectionID = slot.connectionID
	s.sent, s.received = stats.PacketsSent, stats.PacketsReceived
	s.headerCutoff = deadline.Add(-connectSilenceWindow)
}

// Missing CONNECT response headers alone could be a slow destination. Require
// multiple outbound packets and no incoming QUIC packet (even an ACK) over the
// attempt. Keep existing leases alive and leave room for a replacement.
func (manager *http3ConnectManager) drainSilentHTTP3Locked(key http3ConnectTransportKey, slot *http3ConnectTransportSlot, s *http3SetupWaiter) bool {
	if s.ctx.Err() != context.DeadlineExceeded || !s.gotConnection.Load() || !s.wroteHeaders.Load() || !s.headersInTime.Load() {
		return false
	}
	if s.connectionID == 0 || s.connectionID != slot.connectionID || slot.closeRequested.Load() ||
		manager.retired || !manager.containsSlotLocked(key, slot) || slot.lifecycle != http3TransportServing ||
		slot.replacement != nil || slot.connection == nil || slot.connection.Context().Err() != nil ||
		(slot.active > 1 && len(manager.transports[key]) >= manager.transportLimitLocked()) {
		return false
	}
	after := slot.connection.ConnectionStats()
	if after.PacketsReceived != s.received || after.PacketsSent < s.sent || after.PacketsSent-s.sent < 2 {
		return false
	}
	slot.lifecycle = http3TransportDraining
	return true
}
