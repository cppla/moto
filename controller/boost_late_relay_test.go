package controller

import (
	"context"
	"moto/config"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

func TestBoostRelaysBeforeSlowLoserReturns(t *testing.T) {
	for _, mode := range []string{"fresh", "cached"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newBoostPublicationFixture(t)
				f.rule.Timeout = 100
				f.reversed.Store(true) // Only the backup can establish a tunnel.
				primary := f.rule.Targets[0].Address
				backup := f.rule.Targets[1].Address
				if mode == "cached" {
					f.rule.Hedge = &config.HedgeConfig{MinDelay: 25, MaxDelay: 50}
					f.runtime.storeBoostWinner(boostRuleKey(f.rule), primary)
				}
				ready := make(chan struct{})
				loserExited := make(chan struct{})
				dial := f.runtime.connectProxy.dialers[config.ConnectProxyH2]
				f.runtime.connectProxy.dialers[config.ConnectProxyH2] = func(ctx context.Context, target *config.Target, dest string) (net.Conn, error) {
					if target.Address == primary {
						close(ready)
						<-ctx.Done()
						time.Sleep(100 * time.Millisecond)
						close(loserExited)
						return nil, ctx.Err()
					}
					select {
					case <-ready:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					if mode == "fresh" {
						time.Sleep(25 * time.Millisecond)
					}
					return dial(ctx, target, dest)
				}
				started := time.Now()
				client, _, done := f.start(false)
				if status := readBoostPublicationReply(t, client); status != http.StatusOK {
					t.Fatalf("CONNECT returned %d in %v", status, time.Since(started))
				}
				peer := f.peer(t)
				proveBoostPublicationRelay(t, client, peer)
				if elapsed := time.Since(started); elapsed != 25*time.Millisecond {
					t.Errorf("first payload reached the peer after %v, want 25ms", elapsed)
				}
				select {
				case <-loserExited:
					t.Error("slow dial finished before the first payload")
				default:
				}
				if winner, ok := f.runtime.loadBoostWinnerToken(boostRuleKey(f.rule)); !ok || winner.addr != backup {
					t.Errorf("winner=%q cached=%t, want %q", winner.addr, ok, backup)
				}
				_ = client.Close()
				_ = peer.Close()
				awaitBoostPublicationSignal(t, done)
				f.runtime.clear([]*config.Rule{f.rule})
				select {
				case <-loserExited:
				default:
					t.Error("generation cleared before the slow dial finished")
				}
			})
		})
	}
}
