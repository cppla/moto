package controller

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"moto/config"
)

// The pool closes expired entries outside its mutex, after choosing a live
// socket and before returning it. Change route state at this exact boundary.
type prewarmExpiryHook struct {
	net.Conn
	onClose func()
}

func (c *prewarmExpiryHook) Close() error {
	c.onClose()
	return c.Conn.Close()
}

func TestPrewarmRecoveryDuringCheckout(t *testing.T) {
	if !prewarmReuseSupported {
		t.Skip("safe prewarm reuse is disabled on this platform")
	}
	for _, name := range []string{"healthy", "unhealthy", "unhealthy_miss", "cooling", "cooling_miss", "owned", "due", "saturated"} {
		t.Run(name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			addr := listener.Addr().String()
			pooled, err := net.DialTimeout("tcp", addr, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer pooled.Close()
			peer, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()

			runtime := newRoutingRuntime()
			defer runtime.stopBackground()
			rule := routeHealthTestRule(addr)
			rule.Prewarm = true
			if name == "unhealthy" || name == "unhealthy_miss" {
				rule.HealthCheck = &config.HealthCheckConfig{FailureThreshold: 1, SuccessThreshold: 1}
			}
			runtime.trafficDials = newDialBulkhead(1, 1, 0)
			if name == "saturated" || name == "unhealthy_miss" || name == "cooling_miss" {
				permit, _, err := runtime.trafficDials.tryAcquire(t.Context(), addr)
				if err != nil {
					t.Fatal(err)
				}
				defer permit.release()
			}
			pool := runtime.prewarm.newPool(addr, 2)
			runtime.prewarm.pools[addr] = pool
			expired, other := net.Pipe()
			defer expired.Close()
			defer other.Close()
			var owner routeAttempt
			hooked := false
			hook := &prewarmExpiryHook{Conn: expired, onClose: func() {
				hooked = true
				if name == "healthy" {
					return
				}
				if name == "unhealthy" || name == "unhealthy_miss" {
					runtime.health.observe(activeHealthKey{rule: rule, address: addr}, *rule.HealthCheck, false)
					return
				}
				failedAt := time.Now()
				if name != "cooling" && name != "cooling_miss" {
					// Simulate a pause longer than the cooldown without sleeping.
					failedAt = failedAt.Add(-routeInitialCooldown - time.Second)
				}
				tripRouteInRegistry(t, runtime.routes, rule, addr, failedAt)
				if name == "owned" {
					var err error
					owner, err = runtime.routes.begin(rule, addr, time.Now())
					if err != nil {
						t.Fatal(err)
					}
				}
			}}
			pool.idle = []idlePrewarmConn{{conn: hook, idleSince: time.Now().Add(-prewarmIdleTTL - time.Second)}}
			// A miss closes the last expired entry. A saturated dial queue
			// must not mask the resulting health failure or delay fallback.
			hasLiveEntry := name != "unhealthy_miss" && name != "cooling_miss"
			if hasLiveEntry {
				pool.idle = append(pool.idle, idlePrewarmConn{conn: pooled, idleSince: time.Now()})
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			starts := 0
			conn, attempt, err := runtime.outboundDialRouteWithOptions(ctx, rule, addr, true, func() {
				starts++
				if name == "due" && runtime.trafficDials.snapshot().Active != 1 {
					t.Error("recovery started without a fresh dial permit")
				}
			})
			if conn != nil {
				defer conn.Close()
			}
			if !hooked {
				t.Fatal("expired entry did not trigger the state change")
			}
			after := runtime.routes.snapshot(rule, addr, time.Now())
			switch name {
			case "healthy":
				if err != nil || conn != pooled || !attempt.valid || starts != 1 {
					t.Fatalf("healthy checkout: reused=%v valid=%v starts=%d err=%v", conn == pooled, attempt.valid, starts, err)
				}
			case "unhealthy", "unhealthy_miss":
				if !errors.Is(err, ErrActiveHealthUnhealthy) || conn != nil || attempt.valid || starts != 0 || !after.LastAttempt.IsZero() {
					t.Fatalf("unhealthy checkout: conn=%v valid=%v starts=%d state=%+v err=%v", conn, attempt.valid, starts, after, err)
				}
			case "due":
				if err != nil || conn == nil || conn == pooled || !attempt.valid || starts != 1 || after.CircuitOpen || after.LastRecovery.IsZero() {
					t.Fatalf("expected one successful fresh probe, reused=%v starts=%d state=%+v err=%v", conn == pooled, starts, after, err)
				}
				fresh, err := listener.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer fresh.Close()
				if fresh.RemoteAddr().String() != conn.LocalAddr().String() {
					t.Fatal("probe returned a different connection than the new TCP handshake")
				}
			case "cooling", "cooling_miss", "owned":
				if !errors.Is(err, ErrCircuitOpen) || conn != nil || attempt.valid || starts != 0 ||
					!after.CircuitOpen || after.HalfOpen != owner.valid || after.ProbeRequired {
					t.Fatalf("checkout changed open circuit: starts=%d state=%+v err=%v", starts, after, err)
				}
				if owner.valid {
					routeObserve(owner, time.Millisecond, nil, time.Now())
					if runtime.routes.snapshot(rule, addr, time.Now()).CircuitOpen {
						t.Fatal("original probe lost ownership")
					}
				}
			case "saturated":
				if !errors.Is(err, errDialBulkheadSaturated) || conn != nil || attempt.valid || starts != 0 || !after.ProbeRequired {
					t.Fatalf("blocked fresh probe must remain eligible: starts=%d state=%+v err=%v", starts, after, err)
				}
			}
			if hasLiveEntry && name != "healthy" && !errors.Is(pooled.SetDeadline(time.Time{}), net.ErrClosed) {
				t.Error("stale pooled connection was not closed")
			}
		})
	}
}
