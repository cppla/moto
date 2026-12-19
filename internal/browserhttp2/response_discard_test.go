package http2

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// Hold both halves of the upload until the peer's in-flight response
// has been buffered. The cancellation path waits for Close to return.
type discardUpload struct {
	reading, closing, release chan struct{}
}

func (b *discardUpload) Read([]byte) (int, error) {
	close(b.reading)
	<-b.release
	return 0, io.ErrClosedPipe
}

func (b *discardUpload) Close() error {
	close(b.closing)
	<-b.release
	return nil
}

func TestCancelUnclaimedResponseReturnsConnectionCredit(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	body := &discardUpload{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	release := sync.OnceFunc(func() { close(body.release) })
	defer release()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://target.example:443", body)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		res *http.Response
		err error
	}
	done := make(chan result, 1)
	go func() {
		cc, err := (&Transport{ChromeProfile: true}).newUserClientConn(client)
		if err != nil {
			done <- result{nil, err}
			return
		}
		res, err := cc.roundTrip(req)
		done <- result{res, err}
	}()

	preface := make([]byte, len(ClientPreface))
	if _, err := io.ReadFull(peer, preface); err != nil || string(preface) != ClientPreface {
		t.Fatalf("preface = %q, err = %v", preface, err)
	}
	fr := NewFramer(peer, peer)
	read := func() Frame {
		t.Helper()
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if _, ok := read().(*SettingsFrame); !ok {
		t.Fatal("missing client SETTINGS")
	}
	if f, ok := read().(*WindowUpdateFrame); !ok || f.StreamID != 0 {
		t.Fatal("missing initial connection WINDOW_UPDATE")
	}
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	// Request headers and the acknowledgement can be written in either order.
	var headers, ack bool
	for range 2 {
		switch f := read().(type) {
		case *SettingsFrame:
			ack = f.IsAck()
		case *HeadersFrame:
			headers = f.StreamID == 1 && !f.StreamEnded()
		}
	}
	if !headers || !ack {
		t.Fatal("missing request HEADERS or SETTINGS acknowledgement")
	}
	if err := fr.WriteSettingsAck(); err != nil {
		t.Fatal(err)
	}
	wait := func(c <-chan struct{}, op string) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(2 * time.Second):
			t.Fatalf("upload %s did not start", op)
		}
	}
	wait(body.reading, "read")
	cancel()
	wait(body.closing, "close")

	// HPACK static table index 8 is :status 200.
	if err := fr.WriteHeaders(HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x88}, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	const size = 8 << 10
	if err := fr.WriteData(1, false, make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	// A PING acknowledgement proves that the read loop processed the DATA.
	if err := fr.WritePing(false, [8]byte{}); err != nil {
		t.Fatal(err)
	}
	if f, ok := read().(*PingFrame); !ok || !f.IsAck() {
		t.Fatal("missing PING acknowledgement")
	}
	release()
	// The pipe has no write buffer. Do not read RST_STREAM or WINDOW_UPDATE
	// until the caller sees cancellation, even when the write mutex is busy.
	select {
	case got := <-done:
		if got.res != nil || !errors.Is(got.err, context.Canceled) {
			t.Fatalf("RoundTrip returned response=%t err=%v", got.res != nil, got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RoundTrip waited for network writes")
	}
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var reset, refund bool
	for range 2 {
		frame, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("stream reset=%t, connection refund=%t: %v", reset, refund, err)
		}
		switch f := frame.(type) {
		case *RSTStreamFrame:
			reset = f.StreamID == 1 && f.ErrCode == ErrCodeCancel
		case *WindowUpdateFrame:
			refund = f.StreamID == 0 && f.Increment == size
		}
	}
	if !reset || !refund {
		t.Fatalf("stream reset=%t, connection refund=%t", reset, refund)
	}
}
