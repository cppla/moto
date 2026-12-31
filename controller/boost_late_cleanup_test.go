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

// Run the same decision with an immediate fresh pair and a delayed hedge.
func runBoostCleanupRace(ctx context.Context, r *routingRuntime, rule *config.Rule, cached bool, dial boostDialFunc) (dialResult, error) {
	if !cached {
		return r.raceBoostTargets(ctx, rule, dial)
	}
	routeDial := func(ctx context.Context, _ *config.Rule, addr string, opts boostRouteDialOptions) (net.Conn, routeAttempt, error) {
		if opts.onStart != nil {
			opts.onStart()
		}
		conn, err := dial(ctx, addr)
		return conn, routeAttempt{}, err
	}
	out, err := r.raceCachedBoostTargetWithDial(ctx, rule, rule.Targets[0].Address, routeDial, nil, 25*time.Millisecond, nil)
	return out.winner, err
}

type boostSlowCloseConn struct{ relayEOFConn }

func (*boostSlowCloseConn) Close() error {
	time.Sleep(100 * time.Millisecond)
	return nil
}

// Make the decision deadline visible to the owner one tick before it
// propagates to the candidates, without relying on goroutine scheduling.
type delayedBoostDeadline struct{ context.Context }

func (delayedBoostDeadline) Value(any) any { return nil } // use the AfterFunc hook below

func (ctx delayedBoostDeadline) AfterFunc(f func()) func() bool {
	return context.AfterFunc(ctx.Context, func() {
		time.Sleep(time.Nanosecond)
		f()
	})
}

func TestBoostDecisionDeadlineReachesCandidates(t *testing.T) {
	for _, mode := range []string{"fresh", "cached"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRoutingRuntime()
				defer r.stopBackground()
				rule := boostTestRule(t.Name(), "127.0.0.1:9006", "primary.example:443")
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				var candidateErr error
				dial := func(ctx context.Context, _ string) (net.Conn, error) {
					<-ctx.Done()
					candidateErr = ctx.Err()
					return nil, candidateErr
				}
				_, err := runBoostCleanupRace(delayedBoostDeadline{ctx}, r, rule, mode == "cached", dial)
				r.boost.candidates.Wait()
				time.Sleep(time.Nanosecond) // drain the callback even if cleanup canceled the candidate first
				if err != context.DeadlineExceeded || candidateErr != context.DeadlineExceeded {
					t.Fatalf("decision error %v, candidate error %v, want both to time out", err, candidateErr)
				}
			})
		})
	}
}

func TestBoostWinnerBeforeDeadlineWithSlowLoserCleanup(t *testing.T) {
	for _, mode := range []string{"fresh", "cached"} {
		for _, loserResult := range []string{"success", "canceled", "conn_and_error", "slow_close"} {
			t.Run(mode+"/"+loserResult, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					const primary, backup = "primary.example:443", "backup.example:443"
					const delay = 25 * time.Millisecond
					r := newRoutingRuntime()
					defer r.stopBackground()
					rule := hedgedBoostTestRule(t.Name(), "127.0.0.1:9006", primary, backup)
					rule.Timeout = 100
					rule.Hedge.MaxDelay = 50
					ctx, cancel := context.WithTimeout(t.Context(), boostDecisionTimeout(rule))
					defer cancel()
					winner := &boostTrackingConn{Conn: &relayEOFConn{}}
					loser := &boostTrackingConn{Conn: &relayEOFConn{}}
					if loserResult == "slow_close" {
						loser.Conn = &boostSlowCloseConn{}
					}
					started := time.Now()
					dial := func(ctx context.Context, addr string) (net.Conn, error) {
						if addr == primary {
							<-ctx.Done()
							if loserResult == "slow_close" {
								return loser, nil
							}
							time.Sleep(100 * time.Millisecond)
							switch loserResult {
							case "success":
								return loser, nil
							case "conn_and_error":
								return loser, ctx.Err()
							default:
								return nil, ctx.Err()
							}
						}
						if mode == "fresh" {
							time.Sleep(delay)
						}
						return winner, nil
					}
					got, err := runBoostCleanupRace(ctx, r, rule, mode == "cached", dial)
					if elapsed := time.Since(started); err != nil || got.conn != winner || got.addr != backup || elapsed != delay {
						t.Errorf("decision in %v: winner=%q conn=%v err=%v, want backup in %v", elapsed, got.addr, got.conn, err, delay)
					}
					// The generation must still wait for the canceled dial before
					// discarding its route registry and unregistering its metrics.
					r.clear([]*config.Rule{rule})
					if elapsed := time.Since(started); elapsed != delay+100*time.Millisecond {
						t.Errorf("generation cleanup completed in %v with a slow dial outstanding", elapsed)
					}
					wantClosed := int32(1)
					if loserResult == "canceled" {
						wantClosed = 0
					}
					if loser.closes.Load() != wantClosed || winner.closes.Load() != 0 {
						t.Errorf("close counts: loser=%d winner=%d, want %d and 0", loser.closes.Load(), winner.closes.Load(), wantClosed)
					}
					if got.conn != nil {
						_ = got.conn.Close()
					}
				})
			})
		}
	}
}

func TestBoostCanceledDecisionClosesLateConnections(t *testing.T) {
	for _, mode := range []string{"fresh", "cached"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const primary, backup = "primary.example:443", "backup.example:443"
				r := newRoutingRuntime()
				defer r.stopBackground()
				rule := hedgedBoostTestRule(t.Name(), "127.0.0.1:9006", primary, backup)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				const cutoff = 40 * time.Millisecond
				started := time.Now()
				time.AfterFunc(cutoff, cancel)
				conns := map[string]*boostTrackingConn{
					primary: {Conn: &relayEOFConn{}},
					backup:  {Conn: &relayEOFConn{}},
				}
				got, err := runBoostCleanupRace(ctx, r, rule, mode == "cached", func(ctx context.Context, addr string) (net.Conn, error) {
					<-ctx.Done()
					time.Sleep(100 * time.Millisecond)
					return conns[addr], nil
				})
				if elapsed := time.Since(started); !errors.Is(err, context.Canceled) || got.conn != nil || elapsed != cutoff {
					t.Errorf("canceled in %v: winner=%q err=%v, want cancellation in %v", elapsed, got.addr, err, cutoff)
				}
				r.clear([]*config.Rule{rule})
				for addr, conn := range conns {
					if conn.closes.Load() != 1 {
						t.Errorf("%s closed %d times, want once", addr, conn.closes.Load())
					}
				}
			})
		})
	}
}

func TestBoostNilDialCannotWin(t *testing.T) {
	for _, mode := range []string{"fresh", "cached"} {
		t.Run(mode, func(t *testing.T) {
			r := newRoutingRuntime()
			defer r.stopBackground()
			rule := hedgedBoostTestRule(t.Name(), "127.0.0.1:9006", "a.example:443", "b.example:443")
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			got, err := runBoostCleanupRace(ctx, r, rule, mode == "cached", func(context.Context, string) (net.Conn, error) {
				return nil, nil
			})
			if err == nil || errors.Is(err, context.DeadlineExceeded) || got.conn != nil || got.addr != "" {
				t.Fatalf("nil dial: winner=%q conn=%v err=%v", got.addr, got.conn, err)
			}
		})
	}
}
