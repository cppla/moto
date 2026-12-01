package controller

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

func TestHTTP3IdleCloseRequiresIdleBeforePeerClosePacket(t *testing.T) {
	noError := &quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeNoError)}
	for _, test := range []struct {
		name                string
		cause               error
		leaseAtPacket       bool
		releaseBeforeCancel bool
		reserveAfterCancel  bool
		wantNeutral         bool
	}{
		{name: "peer closes idle generation", cause: noError, wantNeutral: true},
		{name: "CONNECT still awaiting headers", cause: noError, leaseAtPacket: true},
		{name: "interrupted lease releases before QUIC context ends", cause: noError, leaseAtPacket: true, releaseBeforeCancel: true},
		{name: "new lease after close precedes observer", cause: noError, reserveAfterCancel: true, wantNeutral: true},
		{name: "idle timeout", cause: &quic.IdleTimeoutError{}},
		{name: "remote application error", cause: &quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeInternalError)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := newHTTP3RotationTestManager(t)
			key := http3ConnectTransportKey{address: "proxy.example:443"}
			ctx, cancel := context.WithCancelCause(context.Background())
			t.Cleanup(func() { cancel(nil) })
			physical := &fakeHTTP3StatsConnection{ctx: ctx, stats: quic.ConnectionStats{BytesReceived: 1000}}
			slot := &http3ConnectTransportSlot{
				transport: &http3.Transport{}, lifecycle: http3TransportServing, limit: 4,
				connection: physical, connectionID: 1, generationID: 1,
			}
			manager.transports[key] = []*http3ConnectTransportSlot{slot}
			targetStrikes, ruleStrikes := 0, 0
			manager.onDegraded = func(http3ConnectTransportKey, http3DegradationReason) { targetStrikes++ }
			manager.onConnectionDegraded = func(http3RuleDegradationEvent) { ruleStrikes++ }
			var ruleSawError atomic.Bool
			manager.onConnectionSample = func(event http3RuleSampleEvent) {
				if event.connectionErr != nil {
					ruleSawError.Store(true)
				}
			}

			reserve := func() func() {
				t.Helper()
				_, reserved, release, err := manager.acquireTransport(key)
				if err != nil || reserved != slot {
					t.Fatalf("reserve original slot: slot matches=%t, err=%v", reserved == slot, err)
				}
				return release
			}
			release := reserve()
			release()
			if test.leaseAtPacket {
				release = reserve()
				defer release()
			}
			// quic-go counts the packet before waking streams and canceling
			// Conn.Context. Exercise the teardown order directly without sleeps.
			physical.stats.BytesReceived += 60
			if test.releaseBeforeCancel {
				release()
			}
			cancel(test.cause)
			if test.reserveAfterCancel {
				release = reserve()
			}
			// The periodic sampler and the close watcher can see the same error.
			manager.sampleHTTP3DegradationAt(time.Now())
			manager.observeHTTP3ConnectionClosed(key, slot, physical, 1, test.cause)
			if !test.wantNeutral {
				if targetStrikes != 1 || ruleStrikes != 1 {
					t.Fatalf("target/rule strikes = %d/%d, want 1/1", targetStrikes, ruleStrikes)
				}
				return
			}
			if targetStrikes != 0 || ruleStrikes != 0 || ruleSawError.Load() {
				t.Fatalf("idle peer closure generated target/rule strikes %d/%d, rule saw error=%t", targetStrikes, ruleStrikes, ruleSawError.Load())
			}
			if test.reserveAfterCancel {
				release()
			}
			manager.mu.Lock()
			retained := manager.containsSlotLocked(key, slot)
			manager.mu.Unlock()
			if retained {
				t.Error("retained closed generation after the last lease left")
			}
		})
	}
}
