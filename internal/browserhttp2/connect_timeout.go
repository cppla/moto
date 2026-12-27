package http2

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// ConnectTimeout is the cancellation cause for one streaming CONNECT whose
// caller can independently verify a silent fallback. HeaderCutoff is the latest
// successful write that left enough time for a response before the deadline.
type ConnectTimeout struct {
	HeaderCutoff time.Time

	mu        sync.Mutex
	reset     *connectReset
	confirmed bool
}

// One reset PING can cover multiple timed-out streams. The channel identifies
// that interval without retaining a ClientConn, a stream or a request.
type connectReset struct {
	blocked  atomic.Bool
	progress chan struct{}
}

func (*ConnectTimeout) Error() string { return context.DeadlineExceeded.Error() }
func (*ConnectTimeout) Unwrap() error { return context.DeadlineExceeded }

// ResetProgress closes on the next PING ACK, response headers or DATA on
// the connection. A missing or inconclusive reset returns a nil channel.
func (t *ConnectTimeout) ResetProgress() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.reset == nil {
		return nil
	}
	return t.reset.progress
}

// ConfirmFallbackSilence may run before or after asynchronous stream cleanup.
// The token never retains the connection. Progress detaches the flag so a
// late confirmation cannot affect a later reset on the same connection.
func (t *ConnectTimeout) ConfirmFallbackSilence() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.confirmed = true
	if t.reset != nil {
		t.reset.blocked.Store(true)
	}
}

// Called under cc.mu when the existing reset PING is outstanding. Concurrent
// timeouts share its flag, so one cannot overwrite another's confirmation.
func (cc *ClientConn) noteConnectResetLocked(cs *clientStream) {
	if cs.connectHeadersAt.IsZero() || cc.readBeforeStreamID > cs.ID {
		return
	}
	t, ok := context.Cause(cs.ctx).(*ConnectTimeout)
	if !ok || cs.connectHeadersAt.After(t.HeaderCutoff) {
		return
	}
	if cc.connectReset == nil {
		cc.lastConnectProgress = nil
		cc.connectReset = &connectReset{progress: make(chan struct{})}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reset = cc.connectReset
	if t.confirmed {
		t.reset.blocked.Store(true)
	}
}

func (cc *ClientConn) finishConnectResetLocked() {
	if reset := cc.connectReset; reset != nil {
		cc.connectReset = nil
		cc.lastConnectProgress = reset.progress
		close(reset.progress)
	}
}

// ReserveAfterConnectReset reserves only the connection that demonstrated
// progress. Check the reset generation and stream capacity under the same lock.
func (cc *ClientConn) ReserveAfterConnectReset(progress <-chan struct{}) bool {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if progress == nil || cc.lastConnectProgress != progress || !cc.canReserveRequestLocked() {
		return false
	}
	cc.streamsReserved++
	return true
}

// Only new reservations consult the flag. Already reserved streams may open.
func (cc *ClientConn) canReserveRequestLocked() bool {
	if cc.pendingResets != 0 && cc.connectReset != nil && cc.connectReset.blocked.Load() {
		return false
	}
	return cc.canTakeNewRequestLocked()
}
