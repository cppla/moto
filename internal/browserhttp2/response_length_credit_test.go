package http2

import (
	"testing"
	"testing/synctest"
)

func TestTruncatedResponseReturnsConnectionCredit(t *testing.T) {
	const chunk = 8 << 10
	for _, tc := range []struct {
		name                      string
		streaming                 bool
		prefix, remaining, unread int
	}{
		{"ordinary", false, 0, 3, 0},
		{"zero-length", false, 0, 0, 0},
		{"unread-tail", false, 0, 3, chunk},
		{"rejected-connect", true, chunk, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newReceiveCreditFixture(chromeStreamWindow)
				cs := f.open(tc.streaming, chromeStreamWindow)
				cs.ctx = t.Context()
				cs.donec = make(chan struct{})
				close(cs.donec)
				cs.bytesRemain = int64(tc.prefix + tc.remaining)
				body := transportResponseBody{cs: cs}
				buf := make([]byte, chunk)
				if tc.prefix > 0 {
					// A rejected streaming CONNECT still validates Content-Length.
					// Credit for the successful read can be pending at truncation.
					f.data(t, cs, buf[:tc.prefix], 0)
					if n, err := body.Read(buf); n != tc.prefix || err != nil {
						t.Fatalf("prefix read %d, %v", n, err)
					}
				}
				f.data(t, cs, make([]byte, chunk+tc.unread), 0)
				n, err := body.Read(buf)
				if n != tc.remaining || err == nil || err != cs.abortErr {
					t.Fatalf("truncated read %d, %v, abort %v", n, err, cs.abortErr)
				}
				if n, next := body.Read(buf); n != 0 || next != err {
					t.Fatalf("repeat read %d, %v, want 0, %v", n, next, err)
				}
				synctest.Wait()
				if got := f.updates(t); len(got) != 1 || len(got[0]) != 1 || got[0][0] != uint32(tc.prefix+chunk) {
					t.Fatalf("truncation updates %v", got)
				}
				for range 2 {
					if err := body.Close(); err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				got := f.updates(t)
				if tc.unread == 0 {
					if len(got) != 0 {
						t.Fatalf("duplicate refund %v", got)
					}
				} else if len(got) != 1 || len(got[0]) != 1 || got[0][0] != uint32(tc.unread) {
					t.Fatalf("unread tail refund %v", got)
				}
				if w := f.cc.inflow; w.avail != chromeStreamWindow || w.unsent != 0 {
					t.Fatalf("connection credit after close %+v", w)
				}
			})
		})
	}
}
