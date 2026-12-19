package http2

import (
	"testing"
	"testing/synctest"
)

func TestResponseCloseReturnsCreditOnce(t *testing.T) {
	f := newReceiveCreditFixture(chromeStreamWindow)
	cs := f.open(true, chromeStreamWindow)
	cs.ctx = t.Context()
	cs.donec = make(chan struct{})
	close(cs.donec)
	body := transportResponseBody{cs: cs}
	const amount = 8 << 10
	f.data(t, cs, make([]byte, amount), 0)
	for range 3 {
		if err := body.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.updates(t); len(got) != 1 || len(got[0]) != 1 || got[0][0] != amount {
		t.Fatalf("close returned credit more than once: %v", got)
	}
}

func TestCanceledResponsesShareCreditWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newReceiveCreditFixture(chromeStreamWindow)
		const amount = 8 << 10
		const n = 128
		var streams []*clientStream
		for range n {
			cs := f.open(true, chromeStreamWindow)
			f.data(t, cs, make([]byte, amount), 0)
			streams = append(streams, cs)
		}
		f.cc.wmu.Lock()
		for _, cs := range streams {
			cs.discardUnclaimedResponse()
		}
		if f.cc.pendingRefund != n*amount {
			t.Errorf("pending refund %d, want %d", f.cc.pendingRefund, n*amount)
		}
		f.cc.wmu.Unlock()
		synctest.Wait()
		if got := f.updates(t); len(got) != 1 || len(got[0]) != 1 || got[0][0] != n*amount {
			t.Fatalf("pending refunds were not batched: %v", got)
		}
		if w := f.cc.inflow; w.avail != chromeStreamWindow || w.unsent != 0 {
			t.Fatalf("after refund: %+v", w)
		}
	})
}
