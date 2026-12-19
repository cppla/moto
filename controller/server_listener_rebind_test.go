package controller

import (
	"bufio"
	"context"
	"errors"
	"io"
	"moto/config"
	"net"
	"testing"
	"time"
)

// Replay a successful Accept that was descheduled before looking up its rule.
type pendingReloadAccept struct {
	net.Listener
	pending net.Conn
}

func (l *pendingReloadAccept) Accept() (net.Conn, error) {
	conn := l.pending
	if conn == nil {
		return nil, net.ErrClosed
	}
	l.pending = nil
	return conn, nil
}

type reloadPipeConn struct{ net.Conn }

func (*reloadPipeConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

func TestReloadPendingAcceptListenerIdentity(t *testing.T) {
	for _, scenario := range []string{"reused", "rebound", "rebound_with_lease"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			oldBackend := newReloadEchoBackend(t, "old")
			backend := newReloadEchoBackend(t, "new")
			server, err := NewServer([]*config.Rule{reloadRule("old", "127.0.0.1:0", oldBackend.addr())})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				server.Close()
				server.closeActiveConnections()
				server.wg.Wait()
				server.retiredWatcherWG.Wait()
			}()
			state := server.listeners[0]
			client, pending := net.Pipe()
			defer client.Close()
			defer pending.Close()
			state.listener = &pendingReloadAccept{Listener: state.listener, pending: &reloadPipeConn{pending}}

			if scenario == "rebound_with_lease" {
				old, _ := server.acquireBinding(state.key)
				if old == nil {
					t.Fatal("failed to retain the original generation")
				}
				defer old.release()
			}
			if scenario != "reused" {
				other := reloadRule("other", unusedReloadAddress(t), backend.addr())
				if _, err := server.ReloadRules(ctx, []*config.Rule{other}); err != nil {
					t.Fatal(err)
				}
				if scenario == "rebound" {
					server.retiredWatcherWG.Wait() // let the unused admission be pruned
				}
			}
			rule := reloadRule("new", state.key, backend.addr())
			rule.MaxConnections, rule.MaxConnectionsPerIP = 1, 1
			if _, err := server.ReloadRules(ctx, []*config.Rule{rule}); err != nil {
				t.Fatal(err)
			}
			current := server.listenersByKey[state.key]
			if current == nil || (current == state) != (scenario == "reused") {
				t.Fatal("unexpected listener reuse")
			}
			if (current.admission != state.admission) != (scenario == "rebound") {
				t.Fatal("unexpected admission reuse")
			}
			if scenario == "rebound" {
				if !current.admission.reserveRule(rule) {
					t.Fatal("could not fill the new listener's quota")
				}
				defer current.admission.releasePending()
			}
			if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := server.acceptLoop(ctx, state); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(client).ReadString('\n')
			if scenario == "reused" {
				if line != "new\n" || err != nil {
					t.Fatalf("reused listener received %q, %v", line, err)
				}
				return
			}
			if line != "" || err != io.EOF {
				t.Fatalf("removed listener received %q, %v, want immediate EOF", line, err)
			}
			generation := server.current.Load()
			generation.mu.Lock()
			refs := generation.refs
			generation.mu.Unlock()
			if refs != 0 || !state.admission.idle() || len(server.globalLimit) != 0 {
				t.Fatalf("removed listener leaked a lease or admission, generation refs = %d", refs)
			}
		})
	}
}

type pendingReloadAcceptError struct {
	net.Listener
	entered chan struct{}
	result  chan error
}

func (l *pendingReloadAcceptError) Accept() (net.Conn, error) {
	close(l.entered)
	return nil, <-l.result
}

func TestReloadPendingAcceptError(t *testing.T) {
	for _, scenario := range []string{"removed", "rebound", "reused", "closed"} {
		t.Run(scenario, func(t *testing.T) {
			listener := &pendingReloadAcceptError{entered: make(chan struct{}), result: make(chan error)}
			state := &listenerState{key: "127.0.0.1:9000", listener: listener, admission: &listenerAdmission{}}
			server := &Server{
				serveCtx:       context.Background(),
				errCh:          make(chan error, 1),
				listenersByKey: map[string]*listenerState{state.key: state},
			}
			server.lifecycleMu.Lock()
			server.startListenerLocked(state)
			server.lifecycleMu.Unlock()
			<-listener.entered

			// Commit the ownership change while the original Accept is pending.
			server.lifecycleMu.Lock()
			switch scenario {
			case "removed":
				delete(server.listenersByKey, state.key)
			case "rebound":
				server.listenersByKey[state.key] = &listenerState{key: state.key, admission: state.admission}
			case "closed":
				server.closed = true
			}
			server.lifecycleMu.Unlock()

			failure := errors.New("fatal accept failure")
			listener.result <- failure
			server.wg.Wait()
			select {
			case err := <-server.errCh:
				if scenario != "reused" || !errors.Is(err, failure) {
					t.Fatalf("unexpected listener error: %v", err)
				}
			default:
				if scenario == "reused" {
					t.Fatal("current listener failure was lost")
				}
			}
		})
	}
}
