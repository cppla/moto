package http2

import (
	"reflect"
	"testing"
)

// Keep a cumulative byte ledger independent of inflow's refresh logic.
// Each event specifies the exact wire increments, including silent events.
func TestMixedReceiveCreditLedger(t *testing.T) {
	const batch, small = 256 << 10, 4 << 10
	const window = (1 << 20) + batch
	f := newReceiveCreditFixture(window)
	a, b, ordinary := f.open(true, window), f.open(true, window), f.open(false, window)
	type ledger struct {
		flow                          *inflow
		received, consumed, announced int
	}
	accounts := map[uint32]*ledger{
		0:           {flow: &f.cc.inflow},
		a.ID:        {flow: &a.inflow},
		b.ID:        {flow: &b.inflow},
		ordinary.ID: {flow: &ordinary.inflow},
	}
	buf := make([]byte, batch)
	step := func(cs *clientStream, data, read, connUpdate, streamUpdate int) {
		t.Helper()
		if data > 0 {
			f.data(t, cs, buf[:data], 0)
		} else if n, err := (transportResponseBody{cs: cs}).Read(buf[:read]); n != read || err != nil {
			t.Fatalf("stream %d read %d of %d: %v", cs.ID, n, read, err)
		}
		want := make(map[uint32][]uint32)
		if connUpdate > 0 {
			want[0] = []uint32{uint32(connUpdate)}
		}
		if streamUpdate > 0 {
			want[cs.ID] = []uint32{uint32(streamUpdate)}
		}
		got := f.updates(t)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("stream %d data=%d read=%d: updates %v, want %v", cs.ID, data, read, got, want)
		}
		for id, w := range accounts {
			if id == 0 || id == cs.ID {
				w.received += data
				w.consumed += read
			}
			for _, delta := range got[id] {
				w.announced += int(delta)
			}
			avail, pending := window-w.received+w.announced, w.consumed-w.announced
			if pending < 0 || int(w.flow.avail) != avail || int(w.flow.unsent) != pending {
				t.Fatalf("id %d: flow %+v, want avail=%d pending=%d", id, *w.flow, avail, pending)
			}
		}
	}
	fill := func(cs *clientStream, n int) {
		t.Helper()
		for n > 0 {
			size := min(n, 16<<10)
			step(cs, size, 0, 0, 0)
			n -= size
		}
	}

	// Exactly 1 MiB remains. A one-byte read on B completes the connection
	// batch while A still owes its own final byte.
	fill(a, batch-1)
	fill(b, 1)
	step(a, 0, batch-1, 0, 0)
	step(b, 0, 1, batch, 0)
	fill(a, 1)
	step(a, 0, 1, 0, batch)
	fill(b, batch-1)
	step(b, 0, batch-2, 0, 0)
	step(b, 0, 1, batch, batch)

	// B now pushes only the connection below 1 MiB. The ordinary reader
	// inherits two bytes of connection credit and crosses 4 KiB first.
	fill(a, batch)
	step(a, 0, batch-1, 0, 0)
	step(b, 1, 0, batch-1, 0)
	step(b, 0, 1, 0, 0)
	step(a, 0, 1, 0, batch)
	fill(ordinary, small)
	step(ordinary, 0, small-3, 0, 0)
	step(ordinary, 0, 1, small, 0)
	step(ordinary, 0, 2, 0, small)
	fill(b, batch-1)
	step(b, 0, batch-1, batch+1, batch)
	for id, w := range accounts {
		if w.received != w.announced || w.consumed != w.received {
			t.Fatalf("id %d: unbalanced ledger %+v", id, *w)
		}
	}
}
