package http2

import (
	"context"
	"sync"
	"testing"
	"time"
)

func newConnectResetFixture() (*receiveCreditFixture, *clientStream) {
	f := newReceiveCreditFixture(65535)
	f.cc.maxConcurrentStreams = 100
	f.cc.cond = sync.NewCond(&f.cc.mu)
	return f, f.open(true, 65535)
}

func (f *receiveCreditFixture) resetConnect(cause error, wroteAt time.Time) {
	cs := f.open(true, 65535)
	cs.donec = make(chan struct{})
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(cause)
	cs.ctx, cs.sentHeaders, cs.connectHeadersAt = ctx, true, wroteAt
	cs.cleanupWriteRequest(ctx.Err())
}

func (f *receiveCreditFixture) checkResets(t *testing.T, resets, pings int) {
	t.Helper()
	fr := NewFramer(nil, &f.frames)
	for f.frames.Len() != 0 {
		frame, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		switch frame.(type) {
		case *RSTStreamFrame:
			resets--
		case *PingFrame:
			pings--
		default:
			t.Fatalf("unexpected frame %T", frame)
		}
	}
	if resets != 0 || pings != 0 {
		t.Fatalf("unmatched frames: %d resets, %d pings", resets, pings)
	}
}

func TestConnectResetRequiresIndependentSilence(t *testing.T) {
	cutoff := time.Now()
	for _, tc := range []struct {
		name              string
		cause             error
		wroteAt           time.Time
		progress, blocked bool
		wantPings         int
	}{
		{"ordinary deadline", context.DeadlineExceeded, cutoff, false, false, 1},
		{"canceled hedge", context.Canceled, cutoff, false, false, 1},
		{"no completed write on reused stream", nil, time.Time{}, false, false, 1},
		{"insufficient time after write", nil, cutoff.Add(time.Nanosecond), false, false, 1},
		{"progress on sibling", nil, cutoff, true, false, 0},
		{"reset ping suppressed", nil, cutoff, false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := newConnectResetFixture()
			cc := f.cc
			if tc.progress {
				cc.readBeforeStreamID = cc.nextStreamID + 2
			}
			cc.rstStreamPingsBlocked = tc.blocked
			timeout := &ConnectTimeout{HeaderCutoff: cutoff}
			cause := tc.cause
			if cause == nil {
				cause = timeout
			}
			f.resetConnect(cause, tc.wroteAt)
			timeout.ConfirmFallbackSilence()
			f.checkResets(t, 1, tc.wantPings)
			if timeout.ResetProgress() != nil || cc.connectReset != nil || !cc.CanTakeNewRequest() || !cc.ReserveNewRequest() {
				t.Fatal("inconclusive timeout disabled reuse")
			}
		})
	}
}

func TestConnectResetSuspendsOnlyNewReservations(t *testing.T) {
	for _, progress := range []string{"ping ack", "sibling data"} {
		t.Run(progress, func(t *testing.T) {
			f, sibling := newConnectResetFixture()
			cc := f.cc
			a := &ConnectTimeout{HeaderCutoff: time.Now()}
			b := &ConnectTimeout{HeaderCutoff: a.HeaderCutoff}
			f.resetConnect(a, a.HeaderCutoff)
			f.resetConnect(b, b.HeaderCutoff)
			f.checkResets(t, 2, 1)
			reset := a.ResetProgress()
			if reset == nil || reset != b.ResetProgress() || cc.ReserveAfterConnectReset(reset) {
				t.Fatal("pending reset did not identify one shared, unconfirmed interval")
			}
			select {
			case <-reset:
				t.Fatal("reset confirmed before progress")
			default:
			}
			if !cc.ReserveNewRequest() {
				t.Fatal("H2 silence alone disabled reuse")
			}
			// The second timeout must not hide confirmation of the first.
			a.ConfirmFallbackSilence()
			if cc.CanTakeNewRequest() || cc.ReserveNewRequest() {
				t.Fatal("confirmed silence still allowed a new reservation")
			}
			cc.mu.Lock()
			cc.decrStreamReservationsLocked()
			err := cc.awaitOpenSlotForStreamLocked(&clientStream{})
			cc.mu.Unlock()
			if err != nil || cc.streams[sibling.ID] != sibling || cc.closed || cc.doNotReuse {
				t.Fatalf("existing stream or reservation disturbed: %v", err)
			}
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() { _ = cc.CanTakeNewRequest() })
			}
			if progress == "sibling data" {
				f.data(t, sibling, []byte("live"), 0)
			} else {
				rl := clientConnReadLoop{cc: cc}
				if err := rl.processPing(&PingFrame{FrameHeader: FrameHeader{Type: FramePing, Flags: FlagPingAck}}); err != nil {
					t.Fatal(err)
				}
			}
			wg.Wait()
			select {
			case <-reset:
			default:
				t.Fatal("missing progress on shared reset")
			}
			other, _ := newConnectResetFixture()
			if other.cc.ReserveAfterConnectReset(reset) || cc.ReserveAfterConnectReset(nil) {
				t.Fatal("probe reserved a connection without matching evidence")
			}
			if !cc.ReserveAfterConnectReset(reset) || cc.connectReset != nil {
				t.Fatal("progress did not restore reuse")
			}
			// A new stream after recovery starts a separate reset interval.
			f.data(t, sibling, []byte("live"), 0)
			c := &ConnectTimeout{HeaderCutoff: time.Now()}
			f.resetConnect(c, c.HeaderCutoff)
			if cc.ReserveAfterConnectReset(reset) || c.ResetProgress() == reset {
				t.Fatal("old evidence outlived a new reset")
			}
			b.ConfirmFallbackSilence()
			if !cc.CanTakeNewRequest() {
				t.Fatal("late confirmation affected a different reset")
			}
			c.ConfirmFallbackSilence()
			if cc.CanTakeNewRequest() {
				t.Fatal("current confirmation was lost")
			}
		})
	}
}

func TestConnectResetConcurrentConfirmation(t *testing.T) {
	for _, first := range []bool{true, false} {
		f, _ := newConnectResetFixture()
		timeout := &ConnectTimeout{HeaderCutoff: time.Now()}
		var wg sync.WaitGroup
		if first {
			timeout.ConfirmFallbackSilence()
		} else {
			wg.Go(timeout.ConfirmFallbackSilence)
		}
		f.resetConnect(timeout, timeout.HeaderCutoff)
		wg.Wait()
		if f.cc.ReserveNewRequest() {
			t.Fatal("confirmation lost during asynchronous reset")
		}
	}
}
