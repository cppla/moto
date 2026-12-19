package controller

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"

	xhttp2 "moto/internal/browserhttp2"
)

// Model a late waiter that is scheduled only after the initiator's cleanup.
// An Err check during the physical dial still observes a live context.
type h2PostDialCleanup struct {
	context.Context
	published <-chan struct{}
	cancel    context.CancelFunc
}

func (c *h2PostDialCleanup) Err() error {
	select {
	case <-c.published:
		c.cancel()
	default:
	}
	return c.Context.Err()
}

func TestHTTP2PoolCleanupDoesNotRetryPhysicalError(t *testing.T) {
	for _, failure := range []error{context.DeadlineExceeded, context.Canceled} {
		t.Run(failure.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				startDial := make(chan struct{})
				var calls atomic.Int32
				transport := &xhttp2.Transport{DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
					calls.Add(1)
					<-startDial
					return nil, failure
				}}
				pool := newHTTP2ConnectConnPool(transport)
				owner, cancel := context.WithCancel(t.Context())
				defer cancel()
				first := &h2PostDialCleanup{Context: owner, cancel: cancel}
				const address = "shared.example:443"
				start := func(ctx context.Context) <-chan error {
					req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+address, nil)
					if err != nil {
						t.Fatal(err)
					}
					result := make(chan error, 1)
					go func() { _, err := pool.GetClientConn(req, address); result <- err }()
					synctest.Wait()
					return result
				}
				initiator := start(first)
				waiter := start(t.Context())
				pool.mu.Lock()
				call := pool.dialing[address]
				pool.mu.Unlock()
				if call == nil || calls.Load() != 1 {
					t.Fatal("expected a shared dial")
				}
				first.published = call.done
				close(startDial)
				firstErr := <-initiator
				cancel()
				secondErr := <-waiter
				if calls.Load() != 1 || !errors.Is(firstErr, failure) || firstErr != secondErr {
					t.Fatalf("physical dials %d, errors %v / %v, want one shared %v", calls.Load(), firstErr, secondErr, failure)
				}
			})
		})
	}
}
