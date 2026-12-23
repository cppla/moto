package controller

import (
	"context"
	"errors"
	"moto/config"
	"time"
)

// Two consecutive H2 timeouts, each rescued by H3 within this window,
// temporarily reverse the order. An ordinary H3 success never extends it.
const http3PreferenceWindow = 5 * time.Second

type http2FirstKey struct {
	rule     string
	endpoint http3ConnectTransportKey
}

// Protected by h3FallbackMu. There is at most one entry per configured
// rule and endpoint in this generation, regardless of client destinations.
type http2FirstState struct {
	epoch         uint64
	confirmBy     time.Time
	preferH3Until time.Time
}

type http2FirstAttempt struct {
	state      *http2FirstState
	epoch      uint64
	preferH3   bool
	h2TimedOut bool
}

func (manager *connectProxyManager) beginHTTP2First(rule string, target *config.Target) http2FirstAttempt {
	protocols := target.ConnectProxy.Protocols
	if len(protocols) != 2 || protocols[0] != config.ConnectProxyH2 || protocols[1] != config.ConnectProxyH3 ||
		manager.dialers[config.ConnectProxyH3] == nil {
		return http2FirstAttempt{}
	}

	key := http2FirstKey{rule: rule, endpoint: http3ConnectKey(target)}
	now := manager.timeNow()
	manager.h3FallbackMu.Lock()
	if manager.h2First == nil {
		manager.h2First = make(map[http2FirstKey]*http2FirstState)
	}
	state := manager.h2First[key]
	if state == nil {
		state = &http2FirstState{}
		manager.h2First[key] = state
	}
	attempt := http2FirstAttempt{state: state, epoch: state.epoch, preferH3: now.Before(state.preferH3Until)}
	if h3 := manager.h3Fallback[key.endpoint]; h3 != nil &&
		(h3.pending || h3.probing || h3.failures > 0 || h3.degradationActive) {
		attempt.preferH3 = false
	}
	manager.h3FallbackMu.Unlock()

	// Consult existing H3 restrictions without claiming a recovery probe.
	// H3 remains available as a last resort if the ordinary H2 attempt fails.
	if attempt.preferH3 && manager.h3RuleBreaker.restrictsOrdinaryH3(rule, now) {
		attempt.preferH3 = false
	}
	return attempt
}

func (a *http2FirstAttempt) observe(manager *connectProxyManager, ctx context.Context, protocol, outcome string, err error) {
	if a.state == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return
	}
	var confirmed bool
	switch {
	case a.preferH3:
		// Revoke immediately on failure, even if the subsequent H2 fails.
		if protocol != config.ConnectProxyH3 || err == nil {
			return
		}
	case protocol == config.ConnectProxyH2:
		// Exclude HTTP responses and capacity errors, including a deadline
		// spent waiting for local pool cleanup.
		if outcome == connectProxyAttemptTimeout {
			a.h2TimedOut = true
			return
		}
	case !a.h2TimedOut:
		return
	default:
		confirmed = err == nil
	}

	now := manager.timeNow()
	manager.h3FallbackMu.Lock()
	defer manager.h3FallbackMu.Unlock()
	// Overlapping requests may share one physical dial. Count them once
	// and ignore stale fallback results after a successful H2.
	if a.state.epoch != a.epoch {
		return
	}
	next := http2FirstState{epoch: a.epoch + 1}
	if confirmed {
		if now.Before(a.state.confirmBy) {
			next.preferH3Until = now.Add(http3PreferenceWindow)
		} else {
			next.confirmBy = now.Add(http3PreferenceWindow)
		}
	}
	*a.state = next
}
