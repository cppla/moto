package controller

import (
	"context"
	"errors"
	"fmt"
	"moto/config"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestConnectProxyCapacityDoesNotProveReachability(t *testing.T) {
	refused := errors.New("dial refused")
	full := fmt.Errorf("h3 CONNECT: %w", errConnectProxyProtocolCapacity)
	credit := errors.Join(errConnectProxyProtocolCapacity, context.DeadlineExceeded)
	timeout := fmt.Errorf("h2 CONNECT: %w", context.DeadlineExceeded)
	denied := &connectProxyStatusError{protocol: config.ConnectProxyH2, statusCode: http.StatusForbidden}
	for _, tc := range []struct {
		name      string
		err, want error
	}{
		{"full", full, context.Canceled},
		{"stream_credit", credit, context.Canceled},
		{"cleanup", errHTTP2SetupCleanupDeadline, context.Canceled},
		{"fallback_refused", errors.Join(full, refused), refused},
		{"fallback_timeout", errors.Join(full, timeout), context.DeadlineExceeded},
		{"reverse_order", errors.Join(timeout, full), context.DeadlineExceeded},
		{"credit_then_refusal", errors.Join(credit, refused), refused},
		{"proxy_response", errors.Join(full, denied), errRouteReachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := connectProxyRouteObservationError(fmt.Errorf("target: %w", tc.err))
			if !errors.Is(observed, tc.want) {
				t.Fatalf("route observation = %v, want %v", observed, tc.want)
			}
		})
	}
}

// Two pool rejections used to exhaust the CONNECT attempt budget without
// touching the network. A real attempt on either protocol must still count.
func TestConnectProxyPoolRejectionPreservesAttempt(t *testing.T) {
	for _, mode := range []string{config.ModeNormal, config.ModeRoundRobin, config.ModeBoost, "cached"} {
		for _, mixed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/mixed=%t", mode, mixed), func(t *testing.T) {
				r := newRoutingRuntime()
				defer r.stopBackground()
				rule := boostTestRule(t.Name(), "127.0.0.1:9110", "one.example:443", "two.example:443", "ready.example:443")
				rule.Protocol = config.ProtocolHTTP
				if mode != "cached" {
					rule.Mode = mode
				}
				ready := rule.Targets[2]
				ready.ConnectProxy = &config.ConnectProxyConfig{Protocols: []string{config.ConnectProxyH2}}
				h3 := r.connectProxy.h3
				h3.maxTransportsPerKey, h3.streamsPerTransport = 1, 1
				for _, target := range rule.Targets[:2] {
					protocols := []string{config.ConnectProxyH3}
					if mixed {
						protocols = []string{config.ConnectProxyH2, config.ConnectProxyH3}
					}
					target.ConnectProxy = &config.ConnectProxyConfig{Protocols: protocols}
					_, _, release, err := h3.acquireTransport(http3ConnectKey(target))
					if err != nil {
						t.Fatal(err)
					}
					defer release()
				}
				var dials atomic.Int32
				r.connectProxy.dialers[config.ConnectProxyH2] = func(_ context.Context, target *config.Target, _ string) (net.Conn, error) {
					dials.Add(1)
					if target == ready {
						return &relayEOFConn{}, nil
					}
					return nil, errors.New("H2 connection refused")
				}
				ctx, cancel := context.WithTimeout(withConnectDestination(t.Context(), "dst.example:443"), time.Second)
				defer cancel()
				var conn net.Conn
				var err error
				switch mode {
				case config.ModeBoost:
					result, e := r.raceBoostTargets(ctx, rule, func(ctx context.Context, addr string) (net.Conn, error) { return r.dialRouteTarget(ctx, rule, addr) })
					conn, err = result.conn, e
				case "cached":
					result, e := r.raceCachedBoostTarget(ctx, rule, rule.Targets[0].Address, nil)
					conn, err = result.winner.conn, e
				default:
					conn, _, _, err = r.dialSequentialConnectProxyTargets(ctx, rule, 0)
				}
				if conn != nil {
					defer conn.Close()
				}
				r.boost.candidates.Wait()
				if mixed {
					if conn != nil || !errors.Is(err, errConnectProxyProtocolCapacity) || dials.Load() != 2 {
						t.Fatalf("actual dial limit: calls=%d err=%v", dials.Load(), err)
					}
				} else if conn == nil || err != nil || dials.Load() != 1 {
					t.Fatalf("local rejection blocked fallback: calls=%d err=%v", dials.Load(), err)
				}
			})
		}
	}
}
