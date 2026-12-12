package server

import (
	"context"
	"math"
	"sync"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/realtime"
)

const (
	voiceStatsWindow      = 10 * time.Second
	voiceStatsMaxSessions = 4096
	voiceStatsBucketCount = 10
	// voiceStatsTalkspurtGap bounds inter-arrival jitter calculation to frames
	// within the same active talkspurt so silence pauses do not inflate jitter.
	voiceStatsTalkspurtGap = 250 * time.Millisecond
)

// voiceDiagnostics keeps a bounded ten-second sample window per active UDP
// session. It tracks sequence-gap network loss, relay overload/soft-limit
// drops, active-duration bitrate, uplink packet delay variation (jitter), and
// path-validation RTT without retaining media payloads or user labels.
type voiceDiagnostics struct {
	mu       sync.Mutex
	sessions map[[16]byte]*voiceDiagnosticWindow
}

// runVoiceStats emits one latest-only, user-scoped diagnostic frame at the
// current LoadController cadence. It exits with the process supervisor context
// and never enters the replay ring or allocates a state geid.
func (v *voiceRuntime) runVoiceStats(ctx context.Context) error {
	if v == nil || ctx == nil || v.diagnostics == nil || v.connections == nil {
		return nil
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastEmit := make(map[[16]byte]time.Time, voiceStatsMaxSessions)
	var lastPrune time.Time
	for {
		select {
		case now := <-ticker.C:
			if lastPrune.IsZero() || now.Sub(lastPrune) >= voiceStatsWindow {
				v.diagnostics.prune(now)
				lastPrune = now
			}
			interval := 5 * time.Second
			congestion := "normal"
			if v.load != nil {
				load := v.load.Snapshot()
				interval = load.Soft.VoiceStatsInterval
				if load.Overloaded {
					congestion = "overloaded"
				}
			}
			active := make(map[[16]byte]struct{})
			for _, authority := range v.connections.VoiceAuthorities() {
				active[authority.VoiceSessionID] = struct{}{}
				if last, ok := lastEmit[authority.VoiceSessionID]; ok && now.Sub(last) < interval {
					continue
				}
				data := v.diagnostics.snapshot(authority.VoiceSessionID, now, congestion)
				frame, err := realtime.NewVoiceStatsFrame(authority.VoiceSessionID, data)
				if err != nil {
					return err
				}
				v.connections.PublishVoiceStats(authority.UserID, authority.VoiceSessionID, frame)
				lastEmit[authority.VoiceSessionID] = now
			}
			for sessionID := range lastEmit {
				if _, ok := active[sessionID]; !ok {
					delete(lastEmit, sessionID)
				}
			}
		case <-ctx.Done():
			return nil
		}
	}
}

type voiceDiagnosticWindow struct {
	buckets          [voiceStatsBucketCount]voiceDiagnosticBucket
	firstSeen        time.Time
	seqInitialized   bool
	lastMaxSeq       uint64
	lastMediaAt      time.Time
	lastInterArrival time.Duration
	jitterMS         float64
	hasJitter        bool
	rtt              time.Duration
	hasRTT           bool
}

type voiceDiagnosticBucket struct {
	start           time.Time
	packetsReceived uint64
	packetsExpected uint64
	relayDropped    uint64
	bytes           uint64
}

// newVoiceDiagnostics creates bounded transport diagnostics storage.
func newVoiceDiagnostics() *voiceDiagnostics {
	return &voiceDiagnostics{sessions: make(map[[16]byte]*voiceDiagnosticWindow, voiceStatsMaxSessions)}
}

// observe records one authenticated c2s session-scoped protocol sample and
// returns immediately for unauthenticated samples, outbound send telemetry,
// lock contention, or a full diagnostics table. Sequence-gap tracking computes
// true uplink network + UDP-stage loss while out-of-order arrivals within the
// window automatically cancel prior gap counts.
func (d *voiceDiagnostics) observe(sample protocol.StatsSample) {
	if d == nil || sample.SessionID == [16]byte{} || sample.UserID <= 0 {
		return
	}
	switch sample.Kind {
	case protocol.StatsFrameDelivered,
		protocol.StatsHeartbeatReceived,
		protocol.StatsPathValidated:
	default:
		// Ignore unauthenticated drops, pre-accept drops (already captured by
		// TransportSeq gaps once a subsequent packet arrives), and outbound
		// fanout samples before touching the clock or d.mu.
		return
	}
	now := time.Now()
	if !d.mu.TryLock() {
		return
	}
	defer d.mu.Unlock()
	window := d.getOrCreateLocked(sample.SessionID, now)
	if window == nil {
		return
	}
	bucket := window.bucketFor(now)
	if sample.TransportSeq > 0 {
		bucket.packetsReceived++
		if !window.seqInitialized {
			window.seqInitialized = true
			window.lastMaxSeq = sample.TransportSeq
			bucket.packetsExpected++
		} else if sample.TransportSeq > window.lastMaxSeq {
			bucket.packetsExpected += sample.TransportSeq - window.lastMaxSeq
			window.lastMaxSeq = sample.TransportSeq
		}
	}
	switch sample.Kind {
	case protocol.StatsFrameDelivered:
		if sample.Bytes > 0 {
			bucket.bytes += uint64(sample.Bytes)
		}
		if !window.lastMediaAt.IsZero() {
			delta := now.Sub(window.lastMediaAt)
			if delta > 0 && delta < voiceStatsTalkspurtGap {
				if window.lastInterArrival > 0 {
					variationMS := math.Abs(float64(delta-window.lastInterArrival)) / float64(time.Millisecond)
					if !window.hasJitter {
						window.jitterMS = variationMS
						window.hasJitter = true
					} else {
						window.jitterMS += (variationMS - window.jitterMS) / 16.0
					}
				}
				window.lastInterArrival = delta
			} else {
				window.lastInterArrival = 0
			}
		}
		window.lastMediaAt = now
	case protocol.StatsPathValidated:
		if sample.RTT > 0 {
			if !window.hasRTT {
				window.rtt = sample.RTT
				window.hasRTT = true
			} else {
				window.rtt = (window.rtt*3 + sample.RTT) / 4
			}
		}
	}
}

// observeRelayDrop records one validated c2s media frame that passed UDP
// acceptance (and was therefore counted as received) but was subsequently
// dropped by relay queue overload or soft-limit admission.
func (d *voiceDiagnostics) observeRelayDrop(sessionID [16]byte, userID int64) {
	if d == nil || sessionID == [16]byte{} || userID <= 0 {
		return
	}
	now := time.Now()
	if !d.mu.TryLock() {
		return
	}
	defer d.mu.Unlock()
	window := d.getOrCreateLocked(sessionID, now)
	if window == nil {
		return
	}
	bucket := window.bucketFor(now)
	bucket.relayDropped++
}

// getOrCreateLocked returns the session window while d.mu is held, pruning
// expired entries before refusing admission at voiceStatsMaxSessions.
func (d *voiceDiagnostics) getOrCreateLocked(sessionID [16]byte, now time.Time) *voiceDiagnosticWindow {
	window := d.sessions[sessionID]
	if window != nil {
		return window
	}
	if len(d.sessions) >= voiceStatsMaxSessions {
		d.pruneLocked(now)
		if len(d.sessions) >= voiceStatsMaxSessions {
			return nil
		}
	}
	window = &voiceDiagnosticWindow{firstSeen: now}
	d.sessions[sessionID] = window
	return window
}

// bucketFor returns the active one-second ring slot for now, resetting it when
// time advances into a new second.
func (w *voiceDiagnosticWindow) bucketFor(now time.Time) *voiceDiagnosticBucket {
	bucketStart := now.Truncate(time.Second)
	index := int(bucketStart.Unix() % voiceStatsBucketCount)
	if index < 0 {
		index += voiceStatsBucketCount
	}
	bucket := &w.buckets[index]
	if bucket.start != bucketStart {
		*bucket = voiceDiagnosticBucket{start: bucketStart}
	}
	return bucket
}

// snapshot calculates latest-only voice diagnostics for one session.
func (d *voiceDiagnostics) snapshot(sessionID [16]byte, now time.Time, congestion string) realtime.VoiceStatsData {
	var congestionPtr *string
	if congestion != "" {
		c := congestion
		congestionPtr = &c
	}
	base := realtime.VoiceStatsData{
		ServerTime:      now.UnixMilli(),
		CongestionLevel: congestionPtr,
	}
	if d == nil || sessionID == [16]byte{} {
		return base
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	window := d.sessions[sessionID]
	if window == nil {
		return base
	}
	var received, expected, relayDropped, bytes uint64
	cutoff := now.Add(-voiceStatsWindow)
	for _, bucket := range window.buckets {
		if bucket.start.IsZero() || bucket.start.Before(cutoff) || bucket.start.After(now.Add(time.Second)) {
			continue
		}
		received += bucket.packetsReceived
		expected += bucket.packetsExpected
		relayDropped += bucket.relayDropped
		bytes += bucket.bytes
	}
	var networkLost uint64
	if expected > received {
		networkLost = expected - received
	}
	dropped := networkLost + relayDropped
	total := expected
	if received > total {
		total = received
	}
	data := base
	data.PacketsReceived = received
	data.PacketsDropped = dropped
	if window.hasJitter {
		j := int64(math.Round(window.jitterMS))
		data.JitterMS = &j
	}
	if window.hasRTT {
		l := window.rtt.Milliseconds()
		data.LatencyMS = &l
	}
	if total != 0 {
		loss := float64(dropped) * 100 / float64(total)
		if loss > 100 {
			loss = 100
		}
		data.PacketLossPct = loss
	}
	if bytes != 0 {
		elapsed := now.Sub(window.firstSeen)
		if elapsed < time.Second {
			elapsed = time.Second
		} else if elapsed > voiceStatsWindow {
			elapsed = voiceStatsWindow
		}
		data.BitrateBPS = uint64(float64(bytes*8) / elapsed.Seconds())
	}
	return data
}

// prune removes expired session windows from the diagnostics table.
func (d *voiceDiagnostics) prune(now time.Time) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.pruneLocked(now)
	d.mu.Unlock()
}

// pruneLocked removes expired session windows from the fixed table.
func (d *voiceDiagnostics) pruneLocked(now time.Time) {
	for id, window := range d.sessions {
		if !window.hasRecent(now) {
			delete(d.sessions, id)
		}
	}
}

// hasRecent reports whether one fixed bucket still overlaps the diagnostics
// window and therefore keeps this session eligible for future samples.
func (w *voiceDiagnosticWindow) hasRecent(now time.Time) bool {
	if w == nil {
		return false
	}
	cutoff := now.Add(-voiceStatsWindow)
	for _, bucket := range w.buckets {
		if !bucket.start.IsZero() && !bucket.start.Before(cutoff) {
			return true
		}
	}
	return false
}
