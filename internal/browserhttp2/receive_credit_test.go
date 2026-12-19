package http2

import (
	"bufio"
	"bytes"
	"io"
	"testing"
)

type receiveCreditFixture struct {
	frames bytes.Buffer
	cc     *ClientConn
}

func newReceiveCreditFixture(window int32) *receiveCreditFixture {
	f := &receiveCreditFixture{}
	bw := bufio.NewWriter(&f.frames)
	f.cc = &ClientConn{t: &Transport{}, bw: bw, fr: NewFramer(bw, nil), nextStreamID: 1, streams: make(map[uint32]*clientStream)}
	f.cc.inflow.init(window)
	return f
}

func (f *receiveCreditFixture) open(streaming bool, window int32) *clientStream {
	cs := &clientStream{cc: f.cc, ID: f.cc.nextStreamID, bytesRemain: -1, pastHeaders: true, streamingConnect: streaming, abort: make(chan struct{})}
	f.cc.nextStreamID += 2
	f.cc.streams[cs.ID] = cs
	cs.bufPipe.setBuffer(&dataBuffer{})
	cs.inflow.init(window)
	return cs
}

func (f *receiveCreditFixture) data(t *testing.T, cs *clientStream, data []byte, padding int) {
	t.Helper()
	rl := clientConnReadLoop{cc: f.cc}
	frame := &DataFrame{FrameHeader: FrameHeader{Type: FrameData, valid: true, StreamID: cs.ID, Length: uint32(len(data) + padding)}, data: data}
	if padding > 0 {
		frame.Flags |= FlagDataPadded
	}
	if err := rl.processData(frame); err != nil {
		t.Fatal(err)
	}
}

func (f *receiveCreditFixture) updates(t *testing.T) map[uint32][]uint32 {
	t.Helper()
	res := make(map[uint32][]uint32)
	if f.cc.bw.Buffered() != 0 {
		t.Fatal("unflushed writes")
	}
	fr := NewFramer(nil, &f.frames)
	for f.frames.Len() > 0 {
		next, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		w, ok := next.(*WindowUpdateFrame)
		if !ok || w.Increment == 0 {
			t.Fatalf("unexpected frame %#v", next)
		}
		res[w.StreamID] = append(res[w.StreamID], w.Increment)
	}
	return res
}

// Read a complete frame at a time, just as a fast relay can. Use more
// bytes than both initial windows to require credit to be returned.
func TestResponseCreditFrames(t *testing.T) {
	const frameSize = 16 << 10
	const transfer = 16 << 20
	for _, tc := range []struct {
		name      string
		streaming bool
		window    int32
		want      int
	}{
		{"connect", true, chromeStreamWindow, 256 << 10},
		{"ordinary", false, chromeStreamWindow, frameSize},
		{"small", true, 65535, frameSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReceiveCreditFixture(tc.window)
			cs := f.open(tc.streaming, tc.window)
			body := transportResponseBody{cs: cs}
			src, dst := make([]byte, frameSize), make([]byte, frameSize)
			for i := range transfer / frameSize {
				src[0] = byte(i)
				f.data(t, cs, src, 0)
				if n, err := body.Read(dst); err != nil || n != len(src) || !bytes.Equal(src, dst) {
					t.Fatalf("frame %d, n=%d err=%v", i, n, err)
				}
			}
			got := f.updates(t)
			if len(got) != 2 {
				t.Fatalf("updates for %d IDs", len(got))
			}
			for _, id := range []uint32{0, cs.ID} {
				if n := len(got[id]); n != transfer/tc.want {
					t.Fatalf("id=%d, got %d WINDOW_UPDATE frames, want %d", id, n, transfer/tc.want)
				}
				for _, delta := range got[id] {
					if delta != uint32(tc.want) {
						t.Fatalf("id=%d increment=%d", id, delta)
					}
				}
			}
			for _, w := range []inflow{cs.inflow, f.cc.inflow} {
				if w.avail != tc.window || w.unsent != 0 {
					t.Fatalf("lost credit: %+v", w)
				}
			}
		})
	}
}

func TestConnectPendingCreditOnWindowPressure(t *testing.T) {
	const size = 16 << 10
	const window = (1 << 20) + size
	for _, other := range []bool{false, true} {
		f := newReceiveCreditFixture(window)
		a := f.open(true, window)
		b := a
		if other {
			b = f.open(true, window)
		}
		data := make([]byte, size)
		f.data(t, a, data, 0)
		if _, err := io.ReadFull(transportResponseBody{cs: a}, data); err != nil {
			t.Fatal(err)
		}
		if got := f.updates(t); len(got) > 0 {
			t.Fatalf("premature update %v", got)
		}
		// Even if the reader stops and the next DATA frame is not
		// padded, credit must not stay trapped as the window falls.
		f.data(t, b, data, 0)
		got := f.updates(t)
		if len(got[0]) != 1 || got[0][0] != size {
			t.Fatalf("connection updates: %v", got)
		}
		if other {
			if len(got) != 1 || a.inflow.unsent != size || b.inflow.unsent != 0 {
				t.Fatalf("mixed stream credit %v", got)
			}
		} else if len(got[a.ID]) != 1 || got[a.ID][0] != size {
			t.Fatalf("stream updates: %v", got)
		}
	}
}

func TestConnectPaddingAndResetCredit(t *testing.T) {
	for _, reset := range []bool{false, true} {
		f := newReceiveCreditFixture(chromeStreamWindow)
		cs := f.open(true, chromeStreamWindow)
		data := make([]byte, 8<<10)
		f.data(t, cs, data, 0)
		if _, err := io.ReadFull(transportResponseBody{cs: cs}, data); err != nil {
			t.Fatal(err)
		}
		if reset {
			cs.bufPipe.BreakWithError(io.ErrClosedPipe)
		}
		f.data(t, cs, data, 12)
		got := f.updates(t)
		if len(got[0]) != 1 {
			t.Fatalf("updates: %v", got)
		}
		if reset {
			if !cs.readAborted || cs.abortErr == nil || len(got) != 1 || got[0][0] != 2*uint32(len(data))+12 {
				t.Fatalf("reset: %v", got)
			}
		} else if got[0][0] != uint32(len(data))+12 || len(got[cs.ID]) != 1 || got[cs.ID][0] != got[0][0] {
			t.Fatalf("padding: %v", got)
		}
	}
}

const pendingConnectBytes = 8 << 10

func pendingConnectCredit(t *testing.T, streamWindow int32, unread int) (*receiveCreditFixture, *clientStream) {
	t.Helper()
	f := newReceiveCreditFixture(chromeStreamWindow)
	cs := f.open(true, streamWindow)
	data := make([]byte, pendingConnectBytes+unread)
	f.data(t, cs, data, 0)
	if _, err := io.ReadFull(transportResponseBody{cs: cs}, data[:pendingConnectBytes]); err != nil {
		t.Fatal(err)
	}
	if got := f.updates(t); len(got) != 0 || cs.inflow.unsent != pendingConnectBytes || f.cc.inflow.unsent != pendingConnectBytes {
		t.Fatalf("premature update %v, stream=%+v conn=%+v", got, cs.inflow, f.cc.inflow)
	}
	return f, cs
}

func TestConnectCloseRefundsPendingAndUnreadCredit(t *testing.T) {
	const unread = 8 << 10
	f, cs := pendingConnectCredit(t, chromeStreamWindow, unread)
	cs.ctx = t.Context()
	cs.donec = make(chan struct{})
	close(cs.donec)
	if err := (transportResponseBody{cs: cs}).Close(); err != nil {
		t.Fatal(err)
	}
	if got := f.updates(t); len(got) != 1 || len(got[0]) != 1 || got[0][0] != pendingConnectBytes+unread {
		t.Fatalf("close updates: %v", got)
	}
	if w := f.cc.inflow; w.avail != chromeStreamWindow || w.unsent != 0 {
		t.Fatalf("connection credit after close: %+v", w)
	}
}

func TestConnectStreamOnlyWindowPressure(t *testing.T) {
	const window = (1 << 20) + pendingConnectBytes
	f, cs := pendingConnectCredit(t, window, 0)
	f.data(t, cs, []byte{1}, 0) // One byte below the stream guard.
	if got := f.updates(t); len(got) != 1 || len(got[cs.ID]) != 1 || got[cs.ID][0] != pendingConnectBytes {
		t.Fatalf("stream updates: %v", got)
	}
	if cs.inflow.avail != window-1 || cs.inflow.unsent != 0 || f.cc.inflow.unsent != pendingConnectBytes {
		t.Fatalf("stream=%+v conn=%+v", cs.inflow, f.cc.inflow)
	}
}

func TestOrdinaryDataReleasesPendingConnectCredit(t *testing.T) {
	f, cs := pendingConnectCredit(t, chromeStreamWindow, 0)
	other := f.open(false, chromeStreamWindow)
	f.data(t, other, []byte{1}, 0)
	if got := f.updates(t); len(got) != 1 || len(got[0]) != 1 || got[0][0] != pendingConnectBytes {
		t.Fatalf("connection updates: %v", got)
	}
	if f.cc.inflow.avail != chromeStreamWindow-1 || f.cc.inflow.unsent != 0 || cs.inflow.unsent != pendingConnectBytes {
		t.Fatalf("stream=%+v conn=%+v", cs.inflow, f.cc.inflow)
	}
}
