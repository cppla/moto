package controller

import (
	"context"
	"errors"
	"moto/config"
	"time"
)

func resetHasProgress(progress <-chan struct{}) bool {
	select {
	case <-progress:
		return true
	default:
		return false
	}
}

// The entire failure streak must refer to the same outstanding H2 reset.
// A reply that already arrived during the streak is not new recovery evidence.
func (state *routeHealthState) observeResetTimeout(err error) {
	failure, _ := errors.AsType[*connectResetTimeout](err)
	if failure == nil || resetHasProgress(failure.progress) {
		state.resetProgress = nil
	} else if state.consecutiveFailures == 0 {
		state.resetProgress = failure.progress
	} else if state.resetProgress != failure.progress {
		state.resetProgress = nil
	}
}

// Only a complete outage can justify an early probe. All routes must be in
// their first cooldown, with a full decision budget before the earliest expiry.
// The caller holds the registry lock. A regular probe always takes precedence.
func (registry *routeHealthRegistry) earlyRecoveryLocked(
	rule *config.Rule, ruleID string, now time.Time, excluded map[string]struct{},
) (*config.Target, time.Time) {
	if rule.Mode != config.ModeBoost || !config.IsConnectProtocol(rule.Protocol) {
		return nil, time.Time{}
	}
	var candidate *config.Target
	var earliest time.Time
	budget := boostDecisionTimeout(rule)
	for _, target := range rule.Targets {
		if target == nil || target.Address == "" {
			continue
		}
		state := registry.states[routeHealthKey{rule: ruleID, addr: target.Address}]
		if state == nil || !state.circuitOpen || state.halfOpen ||
			state.cooldown != routeInitialCooldown || state.openUntil.Sub(now) < budget {
			return nil, time.Time{}
		}
		if earliest.IsZero() || state.openUntil.Before(earliest) {
			earliest = state.openUntil
		}
		if _, skip := excluded[target.Address]; !skip && candidate == nil && resetHasProgress(state.resetProgress) {
			candidate = target
		}
	}
	return candidate, earliest
}

// Keep ordinary admission closed. Only the recovery owner may bypass the
// deadline, once, after acquiring dial capacity and rechecking active health.
func (registry *routeHealthRegistry) beginEarlyRecovery(rule *config.Rule, lease routeRecoveryLease, now time.Time) (routeAttempt, error) {
	key, ok := registry.routeKey(rule, lease.address)
	if !ok || key.rule != lease.ruleKey || lease.resetProgress == nil {
		return routeAttempt{}, ErrCircuitOpen
	}
	registry.Lock()
	defer registry.Unlock()
	claim := registry.recovery[key.rule]
	state := registry.states[key]
	if claim.done == nil || claim.token != lease.token || claim.address != key.addr || !now.Before(claim.expires) ||
		state == nil || !state.circuitOpen || state.halfOpen || state.resetProgress != lease.resetProgress {
		return routeAttempt{}, ErrCircuitOpen
	}
	state.resetProgress = nil
	attempt := registry.admitLocked(key, state, now)
	attempt.early = true
	return attempt, nil
}

func (registry *routeHealthRegistry) endRecoveryLocked(ruleID string) {
	if done := registry.recovery[ruleID].done; done != nil {
		close(done)
	}
	delete(registry.recovery, ruleID)
}

// Only callers with no usable route wait for the owner. They hold no dial
// permits and must select and open their own tunnels after the probe.
func (registry *routeHealthRegistry) waitForEarlyRecovery(ctx context.Context, rule *config.Rule) bool {
	key := registry.ruleID(rule)
	registry.Lock()
	done := registry.recovery[key].done
	registry.Unlock()
	if done == nil {
		return false
	}
	timer := time.NewTimer(min(boostDecisionTimeout(rule)/4, 500*time.Millisecond))
	defer timer.Stop()
	select {
	case <-done:
		return ctx.Err() == nil
	case <-ctx.Done():
	case <-timer.C:
	}
	return false
}
