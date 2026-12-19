package controller

import (
	"context"
	"errors"
	"moto/config"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestCanceledBoostProbeRemainsOwnedDuringCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, rule, target, start := newBoostHTTP3RecoveryFixture(t)
		lease := r.claimBoostRecoveryProbe(rule, start)
		if lease.token == 0 || lease.protocolProbe.token == 0 {
			t.Fatal("missing recovery lease")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		exited := make(chan struct{})
		dial := func(dc context.Context, addr string) (net.Conn, error) {
			defer close(exited)
			if addr != target.Address {
				t.Errorf("unexpected dial %q", addr)
			}
			cancel()
			<-dc.Done()
			time.Sleep(100 * time.Millisecond)
			return nil, dc.Err()
		}
		winner, err := r.raceBoostTargetsPreparedWithRecovery(ctx, rule, dial, nil, lease)
		if winner.conn != nil || !errors.Is(err, context.Canceled) || time.Since(start) != 0 {
			t.Errorf("canceled race: %v %v elapsed=%v", winner.addr, err, time.Since(start))
		}
		held := func() bool {
			r.routes.Lock()
			defer r.routes.Unlock()
			return r.routes.recovery[lease.ruleKey].token == lease.token
		}
		if !held() {
			t.Error("released recovery lease before canceled dial returned")
		}
		r.clear([]*config.Rule{rule})
		select {
		case <-exited:
		default:
			t.Fatal("generation did not wait for the dial")
		}
		if held() {
			t.Fatal("leaked recovery lease")
		}
	})
}

func TestBoostPrepareErrorDoesNotDelayFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const a, b = "a.example:443", "b.example:443"
		r := newRoutingRuntime()
		defer r.stopBackground()
		rule := boostTestRule(t.Name(), "127.0.0.1:9006", a, b)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		loser := &boostTrackingConn{Conn: &boostSlowCloseConn{}}
		dial := func(_ context.Context, addr string) (net.Conn, error) {
			if addr == a {
				return loser, nil
			}
			time.Sleep(15 * time.Millisecond)
			return &relayEOFConn{}, nil
		}
		prep := func(_ context.Context, _ net.Conn, addr string) error {
			if addr == a {
				return errors.New("prepare failed")
			}
			return nil
		}
		winner, err := r.raceBoostTargetsPrepared(ctx, rule, dial, prep)
		if winner.conn != nil {
			defer winner.conn.Close()
		}
		if winner.addr != b || err != nil || time.Since(start) != 15*time.Millisecond {
			t.Errorf("winner=%q err=%v elapsed=%v", winner.addr, err, time.Since(start))
		}
		r.clear([]*config.Rule{rule})
		if loser.closes.Load() != 1 {
			t.Fatalf("loser closed %d times", loser.closes.Load())
		}
	})
}
