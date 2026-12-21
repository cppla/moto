package controller

import (
	"context"
	"errors"
	"fmt"
	"moto/config"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"go.uber.org/zap"
)

const (
	http3RotationBackoffBase = 30 * time.Second
	http3RotationBackoffMax  = 5 * time.Minute
)

type http3TransportLifecycle string

const (
	http3TransportWarming  http3TransportLifecycle = "warming"
	http3TransportServing  http3TransportLifecycle = "serving"
	http3TransportDraining http3TransportLifecycle = "draining"
	http3TransportFailed   http3TransportLifecycle = "failed"
)

type http3TransportHealth string

const (
	http3TransportHealthy  http3TransportHealth = "healthy"
	http3TransportSuspect  http3TransportHealth = "suspect"
	http3TransportDegraded http3TransportHealth = "degraded"
)

type http3StatsConnection interface {
	ConnectionStats() quic.ConnectionStats
	Context() context.Context
}

type http3RotationMetricKey struct {
	target  string
	reason  string
	outcome string
}

type http3TunnelStats struct {
	slot                *http3ConnectTransportSlot
	ruleName            string
	target              *config.Target
	destination         string
	probation           http3RuleProbationBinding
	pending             atomic.Int64
	writeStarted        atomic.Int64
	pendingReads        atomic.Int64
	readStarted         atomic.Int64
	payloadRead         atomic.Uint64
	payloadWritten      atomic.Uint64
	lastReadProgress    atomic.Int64
	lastPayloadProgress atomic.Int64
	fastFailSelected    atomic.Bool
	closed              atomic.Bool
	fastFail            func() bool
}

type http3UDPBlackholeProbe struct {
	ruleName    string
	target      *config.Target
	destination string
}

type http3UDPBlackholeEvent struct {
	key          http3ConnectTransportKey
	slot         *http3ConnectTransportSlot
	connectionID uint64
	generationID uint64
	probes       []http3UDPBlackholeProbe
}

type http3DegradationSnapshot struct {
	key          http3ConnectTransportKey
	slot         *http3ConnectTransportSlot
	connection   http3StatsConnection
	connectionID uint64
	payloadBytes uint64
	payloadRead  uint64
	blocked      int
	peakBlocked  int
	tunnels      []*http3TunnelStats
	historical   time.Duration
}

func (manager *http3ConnectManager) timeNow() time.Time {
	if manager != nil && manager.now != nil {
		return manager.now()
	}
	return time.Now()
}

// newTransportSlotLocked creates only a lazy HTTP/3 transport. A warming
// replacement performs its physical QUIC handshake when exactly one later
// CONNECT request is admitted as the canary.
func (manager *http3ConnectManager) newTransportSlotLocked(
	key http3ConnectTransportKey,
	lifecycle http3TransportLifecycle,
	limit int,
) (*http3ConnectTransportSlot, error) {
	// Rule probation and replacement slots share the peer's learned limit.
	if learned := manager.learnedStreamLimits[key]; learned > 0 && (limit <= 0 || learned < limit) {
		limit = learned
	}
	setupOwner, cancelSetup := context.WithCancel(manager.dialCtx)
	transport := manager.newTransport(key, setupOwner)
	if transport == nil {
		cancelSetup()
		return nil, errors.New("HTTP/3 CONNECT transport factory returned nil")
	}
	tracker := &http3SetupFlightTracker{}
	slot := &http3ConnectTransportSlot{
		transport:    transport,
		setupFlights: tracker,
		cancelSetup:  cancelSetup,
		limit:        limit,
		lifecycle:    lifecycle,
		health:       http3TransportHealthy,
		tunnels:      make(map[*http3TunnelStats]struct{}),
	}
	instrumentHTTP3SetupFlights(key, transport, tracker, func(connection *quic.Conn, err error) {
		manager.observeHTTP3PhysicalDial(key, slot, connection, err)
	})
	manager.transports[key] = append(manager.transports[key], slot)
	manager.startHTTP3SamplerLocked()
	return slot, nil
}

func (manager *http3ConnectManager) observeHTTP3PhysicalDial(
	key http3ConnectTransportKey,
	slot *http3ConnectTransportSlot,
	connection *quic.Conn,
	err error,
) {
	if manager == nil || slot == nil || connection == nil || err != nil {
		return
	}
	// Register before checking pool membership: Close may have removed the slot
	// while its detached physical Dial was completing. A late connection must
	// either become owned or be closed immediately, never escape both owners.
	if !slot.ownPhysicalConnection(connection) {
		return
	}
	now := manager.timeNow()
	var closeCandidate *http3ConnectTransportSlot
	var recovered func(http3ConnectTransportKey)
	manager.mu.Lock()
	if !manager.containsSlotLocked(key, slot) {
		manager.mu.Unlock()
		_ = connection.CloseWithError(0, "")
		return
	}
	slot.connection = connection
	slot.connectionID++
	slot.idleObserved = false
	if slot.active == 0 {
		// A detached handshake can finish after its last caller leaves.
		slot.observeIdleLocked()
	}
	manager.nextGenerationID++
	if manager.nextGenerationID == 0 {
		manager.nextGenerationID++
	}
	slot.generationID = manager.nextGenerationID
	observation := &http3ConnectionCloseObservation{generation: slot.generationID, establishedAt: now, logger: manager.logger}
	slot.closeObservation = observation
	slot.remoteIP = http3RemoteIP(connection.RemoteAddr())
	connectionID := slot.connectionID
	slot.detector = newHTTP3DegradationDetector(now)
	slot.lastDecision = http3DegradationDecision{}
	// Payload counters belong to the slot and can still be updated by sibling
	// tunnels on an older physical connection. Preserve those totals, but never
	// inherit the old generation's idle interval into this connection's detector
	// or a subsequently armed forced drain.
	slot.lastPayloadProgress.Store(now.UnixNano())
	slot.lastSampledPayload = saturatingAdd(slot.payloadRead.Load(), slot.payloadWritten.Load())
	if candidate := slot.replacement; candidate != nil && candidate.lifecycle == http3TransportWarming {
		// A candidate replaces a physical generation, not the reusable slot.
		// An in-flight candidate may already carry a successful CONNECT, so let
		// its current user finish, but do not let it promote against this redial.
		slot.replacement = nil
		candidate.replaces = nil
		candidate.replacesConnID = 0
		candidate.lifecycle = http3TransportDraining
		if candidate.active == 0 {
			manager.removeSlotLocked(key, candidate)
			closeCandidate = candidate
		}
	}
	if slot.lifecycle == http3TransportServing {
		wasDegraded := slot.health == http3TransportDegraded
		slot.health = http3TransportHealthy
		slot.rotationFailures = 0
		slot.retryAt = time.Time{}
		if closeCandidate != nil {
			manager.recordHTTP3RotationEventLocked(key, string(slot.rotationReason), "recovered")
		}
		if wasDegraded {
			recovered = manager.onRecovered
		}
	}
	if slot.lifecycle != http3TransportWarming {
		// Warming slots retain the reason for replacing their bound source.
		// Serving and draining redials have no degradation evidence of their own.
		slot.rotationReason = http3DegradationReasonNone
	}
	if recovered != nil {
		// Reserve publication order while the transport state lock still defines
		// it, then invoke the cross-manager callback only after releasing mu.
		manager.observerMu.Lock()
	}
	manager.mu.Unlock()
	if closeCandidate != nil {
		closeCandidate.close()
	}
	if recovered != nil {
		recovered(key)
		manager.observerMu.Unlock()
	}

	go func() {
		<-connection.Context().Done()
		cause := context.Cause(connection.Context())
		manager.observeHTTP3ConnectionClosed(key, slot, connection, connectionID, cause)
		// A slow diagnostic sink must not delay the existing failure callbacks.
		manager.recordHTTP3ConnectionClose(key, slot, observation, cause)
	}()
}

func (manager *http3ConnectManager) observeHTTP3ConnectionClosed(
	key http3ConnectTransportKey,
	slot *http3ConnectTransportSlot,
	connection http3StatsConnection,
	connectionID uint64,
	cause error,
) {
	if cause == nil {
		cause = context.Canceled
	}
	manager.applyHTTP3DegradationSample(http3DegradationSnapshot{
		key:          key,
		slot:         slot,
		connection:   connection,
		connectionID: connectionID,
	}, http3DegradationSample{
		At:            manager.timeNow(),
		ConnectionErr: cause,
	})
	manager.publishHTTP3RuleSample(http3DegradationSnapshot{
		key:          key,
		slot:         slot,
		connection:   connection,
		connectionID: connectionID,
	}, http3DegradationSample{
		At:            manager.timeNow(),
		ConnectionErr: cause,
	})
}

func (manager *http3ConnectManager) startHTTP3SamplerLocked() {
	if manager == nil || manager.retired || manager.samplerCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	manager.samplerCancel = cancel
	manager.samplerDone = done
	go func() {
		defer close(done)
		ticker := time.NewTicker(http3DegradationSampleInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				// Ticker values are scheduled timestamps and may be stale after the
				// process is descheduled or the host resumes from sleep. Sampling at
				// processing time lets the detector reset on the real long gap.
				manager.sampleHTTP3DegradationAt(manager.timeNow())
			case <-ctx.Done():
				return
			}
		}
	}()
}

func (manager *http3ConnectManager) detachHTTP3SamplerLocked() (context.CancelFunc, <-chan struct{}) {
	if manager == nil {
		return nil, nil
	}
	cancel := manager.samplerCancel
	done := manager.samplerDone
	manager.samplerCancel = nil
	manager.samplerDone = nil
	return cancel, done
}

func stopHTTP3Sampler(cancel context.CancelFunc, done <-chan struct{}) {
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (manager *http3ConnectManager) sampleHTTP3DegradationAt(now time.Time) {
	if manager == nil || now.IsZero() {
		return
	}
	manager.mu.Lock()
	if manager.retired {
		manager.mu.Unlock()
		return
	}
	snapshots := make([]http3DegradationSnapshot, 0)
	for key, slots := range manager.transports {
		for _, slot := range slots {
			if slot == nil || slot.lifecycle != http3TransportServing || slot.connection == nil {
				continue
			}
			pending := int(slot.pendingWrites.Load())
			peakBlocked := int(slot.maxBlockedWrites.Swap(int64(pending)))
			if pending > peakBlocked {
				peakBlocked = pending
			}
			tunnels := make([]*http3TunnelStats, 0, len(slot.tunnels))
			for tunnel := range slot.tunnels {
				tunnels = append(tunnels, tunnel)
			}
			payloadBytes := saturatingAdd(slot.payloadRead.Load(), slot.payloadWritten.Load())
			payloadRead := slot.payloadRead.Load()
			if payloadBytes > slot.lastSampledPayload {
				slot.lastPayloadProgress.Store(now.UnixNano())
			}
			slot.lastSampledPayload = payloadBytes
			snapshots = append(snapshots, http3DegradationSnapshot{
				key:          key,
				slot:         slot,
				connection:   slot.connection,
				connectionID: slot.connectionID,
				payloadBytes: payloadBytes,
				payloadRead:  payloadRead,
				blocked:      pending,
				peakBlocked:  peakBlocked,
				tunnels:      tunnels,
				historical:   manager.healthyRTT[key],
			})
		}
	}
	manager.mu.Unlock()

	for _, snapshot := range snapshots {
		sample := http3DegradationSample{
			At:                    now,
			Stats:                 snapshot.connection.ConnectionStats(),
			PayloadBytes:          snapshot.payloadBytes,
			PayloadReadBytes:      snapshot.payloadRead,
			BlockedWrites:         snapshot.blocked,
			PeakBlockedWrites:     snapshot.peakBlocked,
			HistoricalBaselineRTT: snapshot.historical,
		}
		sample.OldestBlockedFor, sample.LongBlockedWrites = http3BlockedWriteDurations(now, snapshot.tunnels)
		sample.BlockedReads, sample.OldestReadBlockedFor, sample.RecentReadDemand =
			http3BlockedReadDemand(now, snapshot.tunnels)
		lastProgress := snapshot.slot.lastPayloadProgress.Load()
		if demandStarted := snapshot.slot.demandStarted.Load(); demandStarted > lastProgress {
			lastProgress = demandStarted
		}
		if lastProgress > 0 {
			sample.LastPayloadProgressAt = time.Unix(0, lastProgress)
		}
		if err := context.Cause(snapshot.connection.Context()); err != nil {
			sample.ConnectionErr = err
		}
		manager.applyHTTP3DegradationSample(snapshot, sample)
		manager.publishHTTP3RuleSample(snapshot, sample)
	}
}

func (manager *http3ConnectManager) applyHTTP3DegradationSample(
	snapshot http3DegradationSnapshot,
	sample http3DegradationSample,
) {
	if manager == nil || snapshot.slot == nil {
		return
	}
	var transition *http3DegradationLogEvent
	var degraded func(http3ConnectTransportKey, http3DegradationReason)
	var connectionDegraded func(http3RuleDegradationEvent)
	var connectionEvent http3RuleDegradationEvent
	var udpBlackhole func(http3UDPBlackholeEvent)
	var udpBlackholeEvent http3UDPBlackholeEvent
	manager.mu.Lock()
	slot := snapshot.slot
	if manager.retired || !manager.containsSlotLocked(snapshot.key, slot) ||
		slot.connection != snapshot.connection || slot.connectionID != snapshot.connectionID ||
		slot.lifecycle != http3TransportServing {
		manager.mu.Unlock()
		return
	}
	if slot.closedNormallyWhileIdleLocked(sample.ConnectionErr) {
		// Retire this generation without a target or rule degradation event.
		// Invalidate outstanding sampler snapshots before releasing the lock.
		slot.connection = nil
		slot.lifecycle = http3TransportDraining
		closeNow := slot.active == 0
		if closeNow {
			manager.removeSlotLocked(snapshot.key, slot)
		}
		manager.mu.Unlock()
		if closeNow {
			slot.close()
		}
		return
	}
	if slot.detector == nil {
		slot.detector = newHTTP3DegradationDetector(sample.At)
	}
	sample.HistoricalBaselineRTT = manager.healthyRTT[snapshot.key]
	decision := slot.detector.observe(sample)
	if !decision.Signals.Sampled && sample.ConnectionErr == nil {
		// Keep the last quality evidence across early ticks, but never
		// publish it as another healthy sample to the rule breaker.
		decision.Signals = slot.lastDecision.Signals
		decision.Signals.Sampled = false
	}
	slot.lastDecision = decision
	signals := decision.Signals
	if signals.Sampled && !signals.WindowReset && !signals.Warmup && !signals.RTTBad &&
		!signals.LossBad && !signals.PayloadStalled && sample.Stats.MinRTT > 0 {
		manager.learnHealthyHTTP3RTTLocked(snapshot.key, sample.Stats.MinRTT)
	}
	if !decision.Rotate {
		if !signals.Warmup && signals.BadSignalCount > 0 {
			slot.health = http3TransportSuspect
		} else if signals.Sampled && !signals.WindowReset {
			slot.health = http3TransportHealthy
		}
		manager.mu.Unlock()
		return
	}
	firstDegradation := slot.health != http3TransportDegraded
	blackholeUpgrade := !firstDegradation && decision.Reason == http3DegradationReasonUDPBlackhole &&
		slot.rotationReason != http3DegradationReasonUDPBlackhole
	if firstDegradation || blackholeUpgrade {
		slot.health = http3TransportDegraded
		slot.rotationReason = decision.Reason
		manager.recordHTTP3RotationEventLocked(snapshot.key, string(decision.Reason), "detected")
		transition = &http3DegradationLogEvent{key: snapshot.key, decision: decision, generation: slot.generationID}
		if firstDegradation {
			if !manager.hasHealthyHTTP3ServingSlotLocked(snapshot.key) {
				degraded = manager.onDegraded
			}
			connectionDegraded = manager.onConnectionDegraded
			connectionEvent = http3RuleDegradationEvent{
				key:          snapshot.key,
				remoteIP:     slot.remoteIP,
				generationID: slot.generationID,
				at:           sample.At,
				reason:       decision.Reason,
			}
		}
		if decision.Reason == http3DegradationReasonUDPBlackhole {
			udpBlackhole = manager.onUDPBlackhole
			udpBlackholeEvent = http3UDPBlackholeEvent{
				key:          snapshot.key,
				slot:         slot,
				connectionID: slot.connectionID,
				generationID: slot.generationID,
				probes:       make([]http3UDPBlackholeProbe, 0, len(slot.tunnels)),
			}
			for tunnel := range slot.tunnels {
				if tunnel == nil || tunnel.closed.Load() {
					continue
				}
				// A complete UDP blackhole is physical-connection scoped. Include
				// every active rule on this QUIC generation, even if this stream is
				// idle or only just blocked. The drain monitor still applies the full
				// per-stream stall timeout and confirmations before cancellation.
				udpBlackholeEvent.probes = append(udpBlackholeEvent.probes, http3UDPBlackholeProbe{
					ruleName:    tunnel.ruleName,
					target:      tunnel.target,
					destination: tunnel.destination,
				})
			}
		}
	}
	candidate, err := manager.ensureHTTP3RotationCandidateLocked(snapshot.key, slot, sample.At)
	if err != nil {
		manager.recordHTTP3RotationEventLocked(snapshot.key, string(decision.Reason), "candidate_failed")
		if transition == nil {
			transition = &http3DegradationLogEvent{key: snapshot.key, decision: decision, generation: slot.generationID, err: err}
		} else {
			transition.err = err
		}
	} else if transition != nil {
		transition.candidateCreated = candidate != nil
		if candidate == nil {
			manager.recordHTTP3RotationEventLocked(snapshot.key, string(decision.Reason), "candidate_deferred")
		}
	}
	if degraded != nil {
		manager.observerMu.Lock()
	}
	manager.mu.Unlock()
	if transition != nil {
		manager.logHTTP3DegradationTransition(*transition)
	}
	if degraded != nil {
		degraded(snapshot.key, transition.decision.Reason)
		manager.observerMu.Unlock()
	}
	if connectionDegraded != nil {
		connectionDegraded(connectionEvent)
	}
	if udpBlackhole != nil && len(udpBlackholeEvent.probes) > 0 {
		udpBlackhole(udpBlackholeEvent)
	}
}

func (manager *http3ConnectManager) hasHealthyHTTP3ServingSlotLocked(key http3ConnectTransportKey) bool {
	for _, slot := range manager.transports[key] {
		if slot != nil && slot.lifecycle == http3TransportServing && slot.health == http3TransportHealthy {
			return true
		}
	}
	return false
}

func http3BlockedWriteDurations(now time.Time, tunnels []*http3TunnelStats) (time.Duration, int) {
	var oldest time.Duration
	longBlocked := 0
	for _, tunnel := range tunnels {
		if tunnel == nil {
			continue
		}
		started := tunnel.writeStarted.Load()
		if started <= 0 {
			continue
		}
		blockedFor := now.Sub(time.Unix(0, started))
		if blockedFor > oldest {
			oldest = blockedFor
		}
		if blockedFor >= http3DegradationMultiWriteBlock {
			longBlocked++
		}
	}
	return oldest, longBlocked
}

// http3BlockedReadDemand distinguishes an actively interrupted downstream flow
// from an ordinary idle CONNECT. Every idle tunnel can have a Read blocked in
// relayBidirectional, so a pending Read alone is never demand. The stream must
// also have transferred a meaningful amount of downstream payload recently.
func http3BlockedReadDemand(
	now time.Time,
	tunnels []*http3TunnelStats,
) (blocked int, oldest time.Duration, recent bool) {
	for _, tunnel := range tunnels {
		blockedFor, ok := http3TunnelReadBlockedFor(tunnel, now)
		if !ok {
			continue
		}
		blocked++
		if blockedFor > oldest {
			oldest = blockedFor
		}
		if http3TunnelHasRecentReadDemand(tunnel, now) {
			recent = true
		}
	}
	return blocked, oldest, recent
}

func http3TunnelReadBlockedFor(tunnel *http3TunnelStats, now time.Time) (time.Duration, bool) {
	if tunnel == nil || tunnel.pendingReads.Load() <= 0 {
		return 0, false
	}
	startedUnix := tunnel.readStarted.Load()
	if startedUnix <= 0 {
		return 0, false
	}
	started := time.Unix(0, startedUnix)
	if started.After(now) {
		return 0, false
	}
	return now.Sub(started), true
}

func http3TunnelHasRecentReadDemand(tunnel *http3TunnelStats, now time.Time) bool {
	if _, blocked := http3TunnelReadBlockedFor(tunnel, now); !blocked ||
		tunnel.payloadRead.Load() < http3UDPBlackholeRecentReadMinBytes {
		return false
	}
	progressUnix := tunnel.lastReadProgress.Load()
	if progressUnix <= 0 {
		return false
	}
	progressAt := time.Unix(0, progressUnix)
	return !progressAt.After(now) && now.Sub(progressAt) <= http3UDPBlackholeRecentReadWindow
}

func (manager *http3ConnectManager) learnHealthyHTTP3RTTLocked(key http3ConnectTransportKey, observed time.Duration) {
	if observed <= 0 {
		return
	}
	previous := manager.healthyRTT[key]
	if previous <= 0 {
		manager.healthyRTT[key] = observed
		return
	}
	manager.healthyRTT[key] = (previous*7 + observed) / 8
}

func (manager *http3ConnectManager) ensureHTTP3RotationCandidateLocked(
	key http3ConnectTransportKey,
	source *http3ConnectTransportSlot,
	now time.Time,
) (*http3ConnectTransportSlot, error) {
	if manager.retired || source == nil || source.lifecycle != http3TransportServing {
		return nil, nil
	}
	if source.replacement != nil && source.replacement.lifecycle == http3TransportWarming {
		if source.replacement.replaces == source && source.replacement.replacesConnID == source.connectionID {
			source.replacement.rotationReason = source.rotationReason
		}
		return source.replacement, nil
	}
	for _, slot := range manager.transports[key] {
		if slot != nil && slot.lifecycle == http3TransportWarming {
			if slot.replaces == source && slot.replacesConnID == source.connectionID {
				slot.rotationReason = source.rotationReason
			}
			return slot, nil
		}
	}
	if now.Before(source.retryAt) {
		return nil, nil
	}
	maxTransports := manager.maxTransportsPerKey
	if maxTransports <= 0 {
		maxTransports = http3ConnectMaxTransportsPerKey
	}
	if len(manager.transports[key]) >= maxTransports {
		return nil, nil
	}
	limit := source.limit
	if limit <= 0 {
		limit = manager.streamsPerTransport
	}
	candidate, err := manager.newTransportSlotLocked(key, http3TransportWarming, limit)
	if err != nil {
		source.rotationFailures++
		source.retryAt = now.Add(http3RotationBackoff(source.rotationFailures))
		return nil, err
	}
	candidate.replaces = source
	candidate.replacesConnID = source.connectionID
	candidate.rotationReason = source.rotationReason
	source.replacement = candidate
	manager.recordHTTP3RotationEventLocked(key, string(source.rotationReason), "candidate_created")
	return candidate, nil
}

func http3RotationBackoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	delay := http3RotationBackoffBase
	for step := 1; step < failures && delay < http3RotationBackoffMax; step++ {
		delay *= 2
		if delay > http3RotationBackoffMax {
			delay = http3RotationBackoffMax
		}
	}
	return delay
}

func (manager *http3ConnectManager) markHTTP3CandidateFailed(
	key http3ConnectTransportKey,
	candidate *http3ConnectTransportSlot,
	cause error,
) (*http3CandidateRetrySource, bool) {
	if manager == nil || candidate == nil {
		return nil, false
	}
	manager.mu.Lock()
	if candidate.lifecycle != http3TransportWarming || !manager.containsSlotLocked(key, candidate) {
		manager.mu.Unlock()
		return nil, false
	}
	candidate.lifecycle = http3TransportFailed
	source := candidate.replaces
	var retrySource *http3CandidateRetrySource
	if source != nil && source.replacement == candidate {
		source.replacement = nil
		if source.connectionID == candidate.replacesConnID && source.lifecycle == http3TransportServing &&
			manager.containsSlotLocked(key, source) && source.transport != nil {
			source.rotationFailures++
			source.retryAt = manager.timeNow().Add(http3RotationBackoff(source.rotationFailures))
			retrySource = &http3CandidateRetrySource{slot: source, connectionID: candidate.replacesConnID}
		}
	}
	candidate.replaces = nil
	candidate.replacesConnID = 0
	manager.recordHTTP3RotationEventLocked(key, string(candidate.rotationReason), "candidate_failed")
	retryAfter := http3RotationBackoff(max(1, sourceRotationFailures(source)))
	manager.mu.Unlock()
	if retrySource != nil {
		manager.logger.Warn("HTTP/3 轮换候选建立失败，继续使用旧连接",
			zap.String("targetAddr", key.address),
			zap.Duration("retryAfter", retryAfter),
			zap.Error(cause))
	} else {
		manager.logger.Warn("HTTP/3 轮换候选建立失败，旧连接已不可复用",
			zap.String("targetAddr", key.address),
			zap.Error(cause))
	}
	return retrySource, true
}

func sourceRotationFailures(source *http3ConnectTransportSlot) int {
	if source == nil {
		return 1
	}
	return source.rotationFailures
}

func (manager *http3ConnectManager) promoteHTTP3Candidate(
	key http3ConnectTransportKey,
	candidate *http3ConnectTransportSlot,
) {
	if manager == nil || candidate == nil {
		return
	}
	var closeSource *http3ConnectTransportSlot
	var forcedDrain *http3ForcedDrainMonitor
	var recovered func(http3ConnectTransportKey)
	manager.mu.Lock()
	if candidate.lifecycle != http3TransportWarming || !manager.containsSlotLocked(key, candidate) {
		manager.mu.Unlock()
		return
	}
	source := candidate.replaces
	matchingSource := source != nil && source.replacement == candidate && source.connectionID == candidate.replacesConnID
	candidate.replaces = nil
	candidate.replacesConnID = 0
	if source != nil && source.replacement == candidate {
		source.replacement = nil
	}
	if source != nil && !matchingSource {
		// A delayed response must not drain, forgive failures, or publish a
		// recovery for a newer source generation. Keep its own tunnel alive until
		// releaseTransport retires this superseded candidate.
		candidate.lifecycle = http3TransportDraining
		manager.mu.Unlock()
		return
	}
	candidate.health = http3TransportHealthy
	candidate.rotationFailures = 0
	candidate.retryAt = time.Time{}
	if manager.retired {
		candidate.lifecycle = http3TransportDraining
	} else {
		candidate.lifecycle = http3TransportServing
	}
	if matchingSource && manager.containsSlotLocked(key, source) {
		source.lifecycle = http3TransportDraining
		source.retryAt = time.Time{}
		source.rotationFailures = 0
		if source.active == 0 {
			manager.removeSlotLocked(key, source)
			closeSource = source
		} else {
			forcedDrain = manager.prepareHTTP3ForcedDrainLocked(key, source, manager.timeNow(), nil)
		}
	}
	manager.recordHTTP3RotationEventLocked(key, string(candidate.rotationReason), "promoted")
	newState := candidate.lifecycle
	if newState == http3TransportServing {
		recovered = manager.onRecovered
	}
	if recovered != nil {
		manager.observerMu.Lock()
	}
	manager.mu.Unlock()
	// The first drain check takes mu synchronously. Finish publishing
	// before any cleanup so a second promotion can lock mu then observerMu.
	if recovered != nil {
		recovered(key)
		manager.observerMu.Unlock()
	}
	if closeSource != nil {
		manager.closeIdleTransport(closeSource)
	}
	if forcedDrain != nil {
		manager.startHTTP3ForcedDrainMonitor(forcedDrain)
	}
	manager.logger.Info("HTTP/3 退化连接已平滑轮换",
		zap.String("targetAddr", key.address),
		zap.String("newState", string(newState)),
		zap.String("oldState", string(http3TransportDraining)))
}

func (manager *http3ConnectManager) registerHTTP3Tunnel(
	stats *http3TunnelStats,
) *http3TunnelStats {
	if manager == nil || stats == nil || stats.slot == nil {
		return nil
	}
	slot := stats.slot
	now := manager.timeNow()
	manager.mu.Lock()
	binding := http3RuleProbationBinding{}
	if slot.connection != nil && slot.generationID != 0 {
		binding = http3RuleProbationBinding{
			generationID: slot.generationID,
			remoteIP:     slot.remoteIP,
			stats:        slot.connection.ConnectionStats(),
			payloadBytes: saturatingAdd(slot.payloadRead.Load(), slot.payloadWritten.Load()),
		}
	}
	stats.probation = binding
	stats.lastPayloadProgress.Store(now.UnixNano())
	if slot.tunnels == nil {
		slot.tunnels = make(map[*http3TunnelStats]struct{})
	}
	slot.tunnels[stats] = struct{}{}
	manager.mu.Unlock()
	return stats
}

func (manager *http3ConnectManager) unregisterHTTP3Tunnel(slot *http3ConnectTransportSlot, stats *http3TunnelStats) {
	if manager == nil || slot == nil || stats == nil {
		return
	}
	stats.closed.Store(true)
	manager.mu.Lock()
	delete(slot.tunnels, stats)
	manager.mu.Unlock()
}

func (stats *http3TunnelStats) recordRead(bytes int) {
	if stats == nil || stats.slot == nil || bytes <= 0 {
		return
	}
	stats.payloadRead.Add(uint64(bytes))
	stats.slot.payloadRead.Add(uint64(bytes))
	now := time.Now().UnixNano()
	stats.lastReadProgress.Store(now)
	stats.lastPayloadProgress.Store(now)
}

func (stats *http3TunnelStats) beginRead() {
	if stats == nil || stats.slot == nil {
		return
	}
	now := time.Now().UnixNano()
	if stats.pendingReads.Add(1) == 1 {
		stats.readStarted.Store(now)
	}
}

func (stats *http3TunnelStats) finishRead(bytes int) {
	if stats == nil || stats.slot == nil {
		return
	}
	stats.recordRead(bytes)
	started := stats.readStarted.Load()
	if stats.pendingReads.Add(-1) == 0 {
		stats.readStarted.CompareAndSwap(started, 0)
	}
}

func (stats *http3TunnelStats) beginWrite() {
	if stats == nil || stats.slot == nil {
		return
	}
	now := time.Now().UnixNano()
	if stats.pending.Add(1) == 1 {
		stats.writeStarted.Store(now)
	}
	pending := stats.slot.pendingWrites.Add(1)
	if pending == 1 {
		stats.slot.demandStarted.Store(now)
	}
	for {
		maximum := stats.slot.maxBlockedWrites.Load()
		if pending <= maximum || stats.slot.maxBlockedWrites.CompareAndSwap(maximum, pending) {
			break
		}
	}
}

func (stats *http3TunnelStats) finishWrite(bytes int) {
	if stats == nil || stats.slot == nil {
		return
	}
	if bytes > 0 {
		stats.payloadWritten.Add(uint64(bytes))
		stats.slot.payloadWritten.Add(uint64(bytes))
		stats.lastPayloadProgress.Store(time.Now().UnixNano())
	}
	started := stats.writeStarted.Load()
	if stats.pending.Add(-1) == 0 {
		stats.writeStarted.CompareAndSwap(started, 0)
	}
	// beginWrite and finishWrite are strictly paired. A trailing Store(0) here
	// would be wrong: another tunnel may have incremented the shared counter
	// after this Add returned zero. demandStarted is overwritten whenever the
	// next 0->1 transition begins, so it needs no racy clearing operation.
	stats.slot.pendingWrites.Add(-1)
}

func (stats *http3TunnelStats) payloadBytes() uint64 {
	if stats == nil {
		return 0
	}
	return saturatingAdd(stats.payloadRead.Load(), stats.payloadWritten.Load())
}

// selectFastFail reserves the one stream-scoped cancellation. The hook is
// intentionally invoked by the drain monitor only after manager.mu is
// released; context cancellation and response-body closing may synchronously
// enter quic-go and must never run while the transport registry is locked.
func (stats *http3TunnelStats) selectFastFail() (func() bool, bool) {
	if stats == nil || stats.fastFail == nil || stats.closed.Load() ||
		!stats.fastFailSelected.CompareAndSwap(false, true) {
		return nil, false
	}
	return stats.fastFail, true
}

func (manager *http3ConnectManager) containsSlotLocked(key http3ConnectTransportKey, slot *http3ConnectTransportSlot) bool {
	for _, candidate := range manager.transports[key] {
		if candidate == slot {
			return true
		}
	}
	return false
}

func (manager *http3ConnectManager) removeSlotLocked(key http3ConnectTransportKey, slot *http3ConnectTransportSlot) bool {
	slots := manager.transports[key]
	for index, candidate := range slots {
		if candidate != slot {
			continue
		}
		last := len(slots) - 1
		slots[index] = slots[last]
		slots[last] = nil
		slots = slots[:last]
		if len(slots) == 0 {
			delete(manager.transports, key)
		} else {
			manager.transports[key] = slots
		}
		return true
	}
	return false
}

func (manager *http3ConnectManager) recordHTTP3RotationEventLocked(key http3ConnectTransportKey, reason, outcome string) {
	if reason == "" {
		reason = "unknown"
	}
	manager.rotationEvents[http3RotationMetricKey{target: key.address, reason: reason, outcome: outcome}]++
}

type http3DegradationLogEvent struct {
	key              http3ConnectTransportKey
	decision         http3DegradationDecision
	generation       uint64
	candidateCreated bool
	err              error
}

func (manager *http3ConnectManager) logHTTP3DegradationTransition(event http3DegradationLogEvent) {
	signals := event.decision.Signals
	fields := []zap.Field{
		zap.String("targetAddr", event.key.address),
		zap.Uint64("generation", event.generation),
		zap.String("reason", string(event.decision.Reason)),
		zap.Duration("baselineRTT", signals.BaselineRTT),
		zap.Duration("smoothedRTT", signals.SmoothedRTT),
		zap.Float64("lossRate", signals.LossRate),
		zap.Int("blockedWrites", signals.BlockedWrites),
		zap.Int("blockedReads", signals.BlockedReads),
		zap.Duration("oldestBlockedFor", signals.OldestBlockedFor),
		zap.Bool("recentReadDemand", signals.ReadDemand),
		zap.Duration("oldestReadBlockedFor", signals.OldestReadBlockedFor),
		zap.Float64("payloadBytesPerSecond", signals.PayloadBytesPerSecond),
		zap.Bool("sentWithoutReceive", signals.SentNoReceive),
		zap.Duration("noReceiveFor", signals.NoReceiveFor),
		zap.Int("blackholeWindows", signals.BlackholeWindows),
	}
	if event.err != nil {
		fields = append(fields, zap.Error(event.err))
	}
	if event.decision.Reason == http3DegradationReasonConnectionError && event.err == nil {
		// The once-per-physical-connection event carries the actual close cause.
		// Replacing an ended session is not another independent path failure.
		manager.logger.Debug("HTTP/3 已结束连接的替换候选状态",
			append(fields, zap.Bool("candidateCreated", event.candidateCreated))...)
		return
	}
	if event.err != nil {
		manager.logger.Warn("检测到 HTTP/3 连接持续退化，但轮换候选创建失败", fields...)
		return
	}
	if event.candidateCreated {
		manager.logger.Warn("检测到 HTTP/3 连接持续退化，已创建单个轮换候选", fields...)
		return
	}
	manager.logger.Warn("检测到 HTTP/3 连接持续退化，轮换候选暂缓创建", fields...)
}

func (manager *http3ConnectManager) validateHTTP3RotationState() error {
	if manager == nil {
		return nil
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for key, slots := range manager.transports {
		warming := 0
		for _, slot := range slots {
			if slot != nil && slot.lifecycle == http3TransportWarming {
				warming++
			}
		}
		if warming > 1 {
			return fmt.Errorf("HTTP/3 target %s has %d warming candidates", key.address, warming)
		}
	}
	return nil
}
