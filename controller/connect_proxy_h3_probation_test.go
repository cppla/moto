package controller

import (
	"testing"
	"time"
)

func TestHTTP3ProbationDeadlineWithoutSamples(t *testing.T) {
	for _, scenario := range []string{"drained", "late_payload", "late_close", "late_unsampled"} {
		t.Run(scenario, func(t *testing.T) {
			b, now, key, old := recoveryResultFixture(t, true)
			start := *now
			state := b.rules["mixed"]
			state.probation.healthySamples = http3RuleProbationHealthyCount
			deadline := start.Add(http3RuleProbationMaxDuration)
			*now = deadline.Add(time.Second)
			switch scenario {
			case "drained":
				// A different rule promoted a new connection. No more samples arrive.
				*now = deadline.Add(http3RuleCooldownSteps[1])
			case "late_close":
				b.failProbation("mixed", old, "probe_closed")
			default:
				b.noteSample(http3RuleSampleEvent{
					key: key, at: *now, generationID: 3, payloadBytes: state.probation.initialPayload + http3RuleProbationMinPayload,
					decision: http3DegradationDecision{Signals: http3DegradationSignals{Sampled: scenario == "late_payload"}},
				})
			}
			if due := b.recoveryProbeDue("mixed", *now); due != (scenario == "drained") {
				t.Fatalf("probe due=%t", due)
			}
			if state.phase != http3RuleBreakerCooldown || state.lastRecovery.reason != "observation_timeout" ||
				state.lastRecovery.elapsed != http3RuleProbationMaxDuration || state.lastRecovery.payloadBytes != 0 ||
				!state.retryAt.Equal(deadline.Add(http3RuleCooldownSteps[1])) {
				t.Fatalf("unexpected recovery after lost sampling: %+v retry=%v", state.lastRecovery, state.retryAt)
			}
			*now = state.retryAt
			token, probe, ok := b.begin("mixed", key)
			if !probe || !ok || token == old {
				t.Fatal("missing new probation")
			}
			b.failProbation("mixed", old, "probe_closed")
			if state.probation.token != token || state.events["probation_failed"] != 1 {
				t.Fatal("late close changed newer probation")
			}
		})
	}
}

func TestHTTP3ProbationWaitsForBlackholeConfirmation(t *testing.T) {
	b, now, key, _ := recoveryResultFixture(t, true)
	state := b.rules["mixed"]
	state.probation.healthySamples = http3RuleProbationHealthyCount - 1
	*now = now.Add(http3RuleProbationMinDuration)
	event := http3RuleSampleEvent{
		key: key, at: *now, generationID: 3, payloadBytes: state.probation.initialPayload + http3RuleProbationMinPayload,
		decision: http3DegradationDecision{Signals: http3DegradationSignals{Sampled: true, ReadDemand: true, BlackholeWindows: 1}},
	}
	b.noteSample(event)
	if state.phase != http3RuleBreakerProbation || state.probation.healthySamples != 0 {
		t.Fatal("pending blackhole counted as healthy")
	}
	event.decision.Signals.BlackholeWindows = 0
	for i := 1; i <= http3RuleProbationHealthyCount; i++ {
		*now = now.Add(http3DegradationSampleInterval)
		event.at = *now
		b.noteSample(event)
		if (state.phase == http3RuleBreakerClosed) != (i == http3RuleProbationHealthyCount) {
			t.Fatalf("unexpected phase %v after %d healthy samples", state.phase, i)
		}
	}
}

func TestHTTP3BlackholeProbePreservesValidationDeadline(t *testing.T) {
	now := time.Unix(1800000000, 0)
	b := newHTTP3RuleBreaker(func() time.Time { return now })
	key := http3ConnectTransportKey{address: "proxy.example:443"}
	b.register("mixed", key)
	for _, id := range []uint64{1, 2} {
		b.noteDegradation(http3RuleDegradationEvent{key: key, at: now, generationID: id})
	}
	token, _, ok := b.begin("mixed", key)
	if token == 0 || ok {
		t.Fatal("expected H2 evaluation")
	}
	b.observeValidation("mixed", token, nil, false)
	deadline := now.Add(http3RuleValidationGrace)
	now = deadline.Add(-time.Second)
	scope := http3UDPBlackholeScope{key: key, slot: &http3ConnectTransportSlot{}, connectionID: 2}
	if got, claimed, _ := b.beginUDPBlackholeValidation("mixed", scope); !claimed || got != token {
		t.Fatal("probe did not join existing evaluation")
	}
	now = deadline
	if got := b.completeUDPBlackholeValidation("mixed", token, true); got != http3UDPBlackholeValidationStale {
		t.Fatalf("late H2 validation committed: %v", got)
	}
	if _, _, allowed := b.begin("mixed", key); !allowed {
		t.Fatal("expired validation continued to suppress H3")
	}
}
