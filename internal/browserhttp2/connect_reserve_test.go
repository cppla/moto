package http2

import (
	"bytes"
	"io"
	"testing"
)

func TestConnectWindowReserveFourPaused(t *testing.T) {
	const initial = initialWindowSize + chromeConnectionWindowIncrement
	const batch = 16 << 10
	f := newReceiveCreditFixture(initial)
	f.cc.t.ChromeProfile = true
	src := bytes.Repeat([]byte{42}, batch)
	fill := func(cs *clientStream, n int) {
		t.Helper()
		for n > 0 {
			size := min(n, len(src))
			f.data(t, cs, src[:size], 0)
			n -= size
		}
	}
	paused := make([]*clientStream, 4)
	for i := range paused {
		paused[i] = f.open(true, chromeStreamWindow)
	}
	live := f.open(true, chromeStreamWindow)
	fill(paused[0], chromeStreamWindow)
	fill(paused[1], chromeStreamWindow)
	fill(paused[2], (3<<20)-1)
	if got := f.updates(t); len(got) != 0 || f.cc.inflow.avail != 1 {
		t.Fatalf("premature growth: %v, credit %+v", got, f.cc.inflow)
	}
	fill(paused[2], 1)
	if got := f.updates(t); len(got) != 1 || len(got[0]) != 1 || got[0][0] != 12<<20 {
		t.Fatalf("first exhaustion: %v", got)
	}
	fill(paused[2], 3<<20)
	fill(paused[3], chromeStreamWindow)
	if f.cc.inflow.avail != 3<<20 {
		t.Fatalf("remaining credit %+v", f.cc.inflow)
	}
	// Transfer more than the remaining capacity while all four stay paused.
	dst := make([]byte, batch)
	for range (6 << 20) / batch {
		fill(live, batch)
		if _, err := io.ReadFull(transportResponseBody{cs: live}, dst); err != nil || !bytes.Equal(src, dst) {
			t.Fatalf("sibling read: %v", err)
		}
	}
	got := f.updates(t)
	if len(got) != 2 || f.cc.inflow.avail != 3<<20 || live.inflow.avail != chromeStreamWindow {
		t.Fatalf("unexpected updates %v, connection %+v, stream %+v", got, f.cc.inflow, live.inflow)
	}
	// A fifth paused stream can reach the new limit but cannot raise it.
	fill(live, 3<<20)
	if got := f.updates(t); len(got) != 0 || f.cc.inflow.avail != 0 {
		t.Fatalf("repeated growth: %v, credit %+v", got, f.cc.inflow)
	}
}

func TestConnectWindowReserveGuards(t *testing.T) {
	const initial = initialWindowSize + chromeConnectionWindowIncrement
	for _, tc := range []string{"ordinary", "mixed", "no profile", "read credit", "queued refund", "padding"} {
		t.Run(tc, func(t *testing.T) {
			f := newReceiveCreditFixture(initial)
			cc := f.cc
			cc.t.ChromeProfile = tc != "no profile"
			if tc == "mixed" {
				// Even a completed non-CONNECT stream makes this connection mixed.
				ordinary := &clientStream{cc: cc}
				cc.mu.Lock()
				cc.addStreamLocked(ordinary)
				delete(cc.streams, ordinary.ID)
				cc.mu.Unlock()
			}
			cs := f.open(tc != "ordinary", chromeStreamWindow)
			// Prior DATA has consumed all but the last two bytes.
			if !cc.inflow.take(initial - 2) {
				t.Fatal("initial credit unavailable")
			}
			payload := []byte{1, 2}
			var padding int
			var want uint32
			switch tc {
			case "read credit":
				cc.inflow.unsent = 1
				want = 1
			case "queued refund":
				cc.pendingRefund = 1
			case "padding":
				payload = payload[:1]
				padding = 1
				want = 1
			}
			f.data(t, cs, payload, padding)
			got := f.updates(t)
			if want == 0 {
				if len(got) != 0 || cc.inflow.avail != 0 {
					t.Fatalf("unexpected growth: %v, credit %+v", got, cc.inflow)
				}
			} else if len(got) != 1 || len(got[0]) != 1 || got[0][0] != want || cc.inflow.avail != int32(want) {
				t.Fatalf("expected only pending credit: %v, credit %+v", got, cc.inflow)
			}
			if tc == "queued refund" {
				cc.refundDiscardedResponses()
				if got := f.updates(t); len(got) != 1 || len(got[0]) != 1 || got[0][0] != 1 {
					t.Fatalf("missing refund: %v", got)
				}
			}
		})
	}
}
