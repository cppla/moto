package http2

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStreamingConnectBodyBuffer(t *testing.T) {
	for _, tc := range []struct {
		name      string
		streaming bool
		maxFrame  int
		length    int64
		want      int
	}{
		{"default frame", true, 16 << 10, -1, 16 << 10},
		{"peer limit", true, 24 << 10, -1, 24 << 10},
		{"relay size", true, 32 << 10, -1, 32 << 10},
		{"large frame", true, 1 << 20, -1, 32 << 10},
		{"known length", true, 1 << 20, 123, 124},
		{"other request", false, 1 << 20, -1, 512 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := clientStream{streamingConnect: tc.streaming, reqBodyContentLength: tc.length}
			if got := cs.frameScratchBufferLen(tc.maxFrame); got != tc.want {
				t.Fatalf("body buffer size = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestResponseContentLengthScope(t *testing.T) {
	for _, tc := range []struct {
		method     string
		status     int
		wantLength int64
		wantHeader string
	}{
		{http.MethodGet, http.StatusOK, 3, "3"},
		{http.MethodConnect, http.StatusForbidden, 3, "3"},
		{http.MethodConnect, http.StatusOK, -1, ""},
	} {
		t.Run(tc.method+"_"+http.StatusText(tc.status), func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "3")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "abc")
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			transport := &Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
			defer transport.CloseIdleConnections()

			// Response framing depends on the method even when there is no request body.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, tc.method, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != tc.status || res.ContentLength != tc.wantLength || res.Header.Get("Content-Length") != tc.wantHeader {
				t.Fatalf("status=%d contentLength=%d header=%q", res.StatusCode, res.ContentLength, res.Header.Get("Content-Length"))
			}
			if body, err := io.ReadAll(res.Body); err != nil || string(body) != "abc" {
				t.Fatalf("body=%q err=%v", body, err)
			}
		})
	}
}
