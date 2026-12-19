package http2

// After BreakWithError no more data can be buffered. Only the first Close
// (or discard before RoundTrip returned a response) can refund these bytes.
func (p *pipe) takeUnread() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.unread
	p.unread = 0
	return n
}

// RoundTrip lost the race with cancellation. Stop buffering first so the
// read loop refunds any later DATA. The caller must not wait for a write.
func (cs *clientStream) discardUnclaimedResponse() {
	cs.bufPipe.BreakWithError(errClosedResponseBody)
	cs.cc.queueResponseRefund(cs.bufPipe.takeUnread())
}

// Return connection credit for bytes removed from a failed response without
// making the caller wait for a network write. The stream no longer needs credit.
func (cc *ClientConn) queueResponseRefund(n int) {
	if n == 0 {
		return
	}
	cc.mu.Lock()
	queued := cc.pendingRefund != 0
	cc.pendingRefund += n
	cc.mu.Unlock()
	if !queued {
		go cc.refundDiscardedResponses()
	}
}

// One pending writer per connection, even if a slow peer stops reading.
// Collect all refunds that accumulated while waiting for the write lock.
func (cc *ClientConn) refundDiscardedResponses() {
	cc.wmu.Lock()
	defer cc.wmu.Unlock()
	cc.mu.Lock()
	add := cc.inflow.add(cc.pendingRefund)
	cc.pendingRefund = 0
	closed := cc.closed
	cc.mu.Unlock()
	if add > 0 && !closed {
		cc.fr.WriteWindowUpdate(0, uint32(add))
		cc.bw.Flush()
	}
}
