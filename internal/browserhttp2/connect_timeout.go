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
	reset     *atomic.Bool
	confirmed bool
}

func (*ConnectTimeout) Error() string { return context.DeadlineExceeded.Error() }
func (*ConnectTimeout) Unwrap() error { return context.DeadlineExceeded }

// ConfirmFallbackSilence may run before or after asynchronous stream cleanup.
// The token never retains the connection. Progress detaches the flag so a
// late confirmation cannot affect a later reset on the same connection.
func (t *ConnectTimeout) ConfirmFallbackSilence() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.confirmed = true
	if t.reset != nil {
		t.reset.Store(true)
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
		cc.connectReset = new(atomic.Bool)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reset = cc.connectReset
	if t.confirmed {
		t.reset.Store(true)
	}
}

// Only new reservations consult the flag. Already reserved streams may open.
func (cc *ClientConn) canReserveRequestLocked() bool {
	if cc.pendingResets != 0 && cc.connectReset != nil && cc.connectReset.Load() {
		return false
	}
	return cc.canTakeNewRequestLocked()
}
