package controller

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/iotest"
)

// Exercise the Darwin userspace path on every builder. A separate TCP
// integration test covers half-close and the platform's actual copy path.
func TestDarwinTCPBufferThreshold(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{"short", darwinBulkThreshold - 1},
		{"boundary", darwinBulkThreshold},
		{"tail", darwinBulkThreshold + 1},
		{"several buffers", darwinBulkThreshold + 3*len(darwinBulkBuffer{}) + 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pool darwinBulkPool
			checkDarwinCopy(t, &pool, tc.size)
			buf := pool.slots[0]
			if pool.busy != 0 || (buf != nil) != (tc.size >= darwinBulkThreshold) {
				t.Fatalf("unexpected buffer use for %d bytes", tc.size)
			}
			if buf != nil && *buf != (darwinBulkBuffer{}) {
				t.Fatal("returned buffer still contains payload")
			}
		})
	}
}

func checkDarwinCopy(t *testing.T, pool *darwinBulkPool, size int) {
	t.Helper()
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i % 251)
	}
	var dst bytes.Buffer
	n, err := copyDarwinTCP(&dst, bytes.NewReader(data), pool)
	if err != nil || n != int64(size) || !bytes.Equal(dst.Bytes(), data) {
		t.Fatalf("copied %d of %d bytes, err=%v", n, size, err)
	}
}

func TestDarwinBulkPoolReuse(t *testing.T) {
	var pool darwinBulkPool
	first := pool.take()
	if first == nil {
		t.Fatal("empty pool refused first buffer")
	}
	for range 4 * len(pool.slots) {
		pool.put(first)
		if pool.take() != first {
			t.Fatal("sequential copies did not reuse the first buffer")
		}
	}

	// Finish in acquisition order, then expect the last release first.
	held := []*darwinBulkBuffer{first}
	for len(held) < len(pool.slots) {
		buf := pool.take()
		if buf == nil {
			t.Fatal("pool exhausted before reaching its limit")
		}
		held = append(held, buf)
	}
	for _, buf := range held {
		pool.put(buf)
	}
	for i := len(held) - 1; i >= 0; i-- {
		if pool.take() != held[i] {
			t.Fatalf("wrong buffer after out-of-order release at index %d", i)
		}
	}
}

func TestDarwinBulkPoolConcurrent(t *testing.T) {
	var pool darwinBulkPool
	var wg sync.WaitGroup
	held := make([]*darwinBulkBuffer, len(pool.slots)+1)
	for i := range held {
		wg.Go(func() { held[i] = pool.take() })
	}
	wg.Wait()
	seen := make(map[*darwinBulkBuffer]bool)
	for _, buf := range held {
		if buf == nil {
			continue
		}
		if seen[buf] {
			t.Fatal("same buffer lent to two copies")
		}
		seen[buf] = true
		buf[len(buf)-1] = 1
	}
	if len(seen) != len(pool.slots) {
		t.Fatalf("got %d distinct buffers, want %d", len(seen), len(pool.slots))
	}

	// No buffer can be returned until this copy finishes via the fallback.
	checkDarwinCopy(t, &pool, darwinBulkThreshold+17)
	if pool.busy != len(pool.slots) {
		t.Fatal("fallback changed pool occupancy")
	}
	for buf := range seen {
		if buf[len(buf)-1] != 1 {
			t.Fatal("fallback touched an active buffer")
		}
		wg.Go(func() { pool.put(buf) })
	}
	wg.Wait()
	if pool.busy != 0 {
		t.Fatal("pool still busy after concurrent returns")
	}
	for _, buf := range pool.slots {
		if !seen[buf] || *buf != (darwinBulkBuffer{}) {
			t.Fatal("buffer lost, duplicated or not cleared on return")
		}
		delete(seen, buf)
	}
}

type relayFailAfter int

func (w *relayFailAfter) Write(p []byte) (int, error) {
	n := min(len(p), int(*w))
	*w -= relayFailAfter(n)
	if n < len(p) {
		return n, io.ErrClosedPipe
	}
	return n, nil
}

func TestDarwinTCPBufferFailure(t *testing.T) {
	const threshold = darwinBulkThreshold
	for _, want := range []int{41, threshold - 1, threshold, threshold + 1, threshold + 41} {
		check := func(dst io.Writer, src io.Reader, wantErr error) {
			t.Helper()
			var pool darwinBulkPool
			buf := pool.take()
			pool.put(buf)
			n, err := copyDarwinTCP(dst, src, &pool)
			if !errors.Is(err, wantErr) || n != int64(want) {
				t.Fatalf("got %d, %v, want %d, %v", n, err, want, wantErr)
			}
			if pool.busy != 0 || pool.slots[0] != buf || *buf != (darwinBulkBuffer{}) {
				t.Fatalf("buffer lost or not cleared after %v at %d", wantErr, want)
			}
		}
		data := bytes.Repeat([]byte{0xf0}, want+500)
		w := relayFailAfter(want)
		check(&w, bytes.NewReader(data), io.ErrClosedPipe)
		// Return the read error with the last bytes, even at the exact threshold.
		r := io.MultiReader(bytes.NewReader(data[:want]), iotest.ErrReader(io.ErrUnexpectedEOF))
		check(io.Discard, iotest.DataErrReader(r), io.ErrUnexpectedEOF)
	}
}
