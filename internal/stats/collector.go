package stats

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"zephyr.vox/server/ce/internal/store"
)

const (
	// DefaultFlushInterval is the default cadence for persisting incremental
	// checkpoints of active online and voice sessions.
	DefaultFlushInterval = 60 * time.Second
	// DefaultQueueSize is the default capacity of the non-blocking stats event
	// channel feeding the collector worker.
	DefaultQueueSize = 4096
	// DefaultFlushTimeout bounds background periodic persistence transactions.
	DefaultFlushTimeout = 5 * time.Second
	// maxPendingLogsBeforeFlush triggers an eager flush under heavy churn so
	// completed session logs stay bounded in memory.
	maxPendingLogsBeforeFlush = 64

	// ReasonServerShutdown is persisted on voice session logs settled during
	// graceful collector shutdown.
	ReasonServerShutdown = "server_shutdown"
)

var (
	// ErrInvalidCollector reports missing required collector dependencies.
	ErrInvalidCollector = errors.New("stats: stats store is required")
	// ErrQueueFull reports that an inbound stats event was dropped because the
	// collector buffer was full.
	ErrQueueFull = errors.New("stats: event queue full")
)

// Config tunes Collector's periodic flushing, queue capacity, clock, and error
// reporting hook. Zero values select sensible production defaults.
type Config struct {
	// FlushInterval controls periodic active-session checkpointing. Zero selects
	// DefaultFlushInterval; negative values disable periodic ticks.
	FlushInterval time.Duration
	// QueueSize sets the inbound buffered event channel size. Zero or negative
	// selects DefaultQueueSize.
	QueueSize int
	// FlushTimeout bounds background periodic ApplyBatch calls. Zero or negative
	// selects DefaultFlushTimeout.
	FlushTimeout time.Duration
	// Now supplies Unix-millisecond timestamps for periodic checkpoints and
	// shutdown settlement. Nil selects time.Now().UnixMilli().
	Now func() int64
	// OnError receives asynchronous persistence and queue-overflow errors so
	// boundary layers can log them without coupling this package to slog.
	OnError func(error)
}

type eventKind uint8

const (
	eventOnlineStart eventKind = iota + 1
	eventOnlineEnd
	eventVoiceJoin
	eventVoiceLeave
	eventChannelRenamed
)

type statsEvent struct {
	kind        eventKind
	userID      int64
	channelID   int64
	channelName string
	sessionID   [16]byte
	reason      string
	ts          int64
}

type flushRequest struct {
	ctx  context.Context
	done chan error
}

type activeOnlineSession struct {
	userID    int64
	startedAt int64
	flushedAt int64
}

type activeVoiceSession struct {
	userID      int64
	channelID   int64
	channelName string
	sessionID   [16]byte
	joinedAt    int64
	flushedAt   int64
}

type onlineDailyKey struct {
	dayUTC string
	userID int64
}

type voiceDailyKey struct {
	dayUTC    string
	userID    int64
	channelID int64
}

// Collector asynchronously tracks active user online sessions and per-channel
// voice stays on a single background worker goroutine, periodically flushing
// UTC-day-split deltas and completed voice session logs to StatsStore in
// batched SQLite transactions.
type Collector struct {
	store         *store.StatsStore
	flushInterval time.Duration
	flushTimeout  time.Duration
	now           func() int64
	onError       func(error)

	events  chan statsEvent
	flushCh chan flushRequest
	closeCh chan flushRequest
	done    chan struct{}

	started   atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error

	// Worker-owned state: accessed solely by run() once started.
	activeOnline  map[int64]*activeOnlineSession
	activeVoice   map[int64]*activeVoiceSession
	pendingOnline map[onlineDailyKey]*store.OnlineStatsDailyDelta
	pendingVoice  map[voiceDailyKey]*store.VoiceStatsDailyDelta
	pendingLogs   []store.VoiceSessionLogInput
}

// NewCollector builds a Collector bound to statsStore. Call Start to launch
// its background worker and Close during shutdown to settle active sessions.
func NewCollector(statsStore *store.StatsStore, cfg Config) (*Collector, error) {
	if statsStore == nil {
		return nil, ErrInvalidCollector
	}
	flushInterval := cfg.FlushInterval
	if flushInterval == 0 {
		flushInterval = DefaultFlushInterval
	}
	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = DefaultQueueSize
	}
	flushTimeout := cfg.FlushTimeout
	if flushTimeout <= 0 {
		flushTimeout = DefaultFlushTimeout
	}
	now := cfg.Now
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &Collector{
		store:         statsStore,
		flushInterval: flushInterval,
		flushTimeout:  flushTimeout,
		now:           now,
		onError:       cfg.OnError,
		events:        make(chan statsEvent, queueSize),
		flushCh:       make(chan flushRequest),
		closeCh:       make(chan flushRequest, 1),
		done:          make(chan struct{}),
		activeOnline:  make(map[int64]*activeOnlineSession),
		activeVoice:   make(map[int64]*activeVoiceSession),
		pendingOnline: make(map[onlineDailyKey]*store.OnlineStatsDailyDelta),
		pendingVoice:  make(map[voiceDailyKey]*store.VoiceStatsDailyDelta),
	}, nil
}

// Start launches the collector's background worker goroutine. It is safe to
// call multiple times; subsequent calls or calls after Close are no-ops.
func (c *Collector) Start() {
	if c == nil || c.closed.Load() {
		return
	}
	if !c.started.CompareAndSwap(false, true) {
		return
	}
	go c.run()
}

// RecordOnlineStart enqueues the start of an online presence span for userID.
// Calling it when the collector queue is full drops the event without blocking.
func (c *Collector) RecordOnlineStart(userID, ts int64) {
	if userID <= 0 {
		return
	}
	c.enqueue(statsEvent{kind: eventOnlineStart, userID: userID, ts: c.normalizeTimestamp(ts)})
}

// RecordOnlineEnd enqueues the end of an online presence span for userID.
// Calling it when the collector queue is full drops the event without blocking.
func (c *Collector) RecordOnlineEnd(userID, ts int64) {
	if userID <= 0 {
		return
	}
	c.enqueue(statsEvent{kind: eventOnlineEnd, userID: userID, ts: c.normalizeTimestamp(ts)})
}

// RecordVoiceJoin enqueues a user joining a voice channel. If the user already
// holds an active voice session in the collector, the previous session is
// closed automatically before opening the new one.
func (c *Collector) RecordVoiceJoin(userID, channelID int64, channelName string, sessionID [16]byte, ts int64) {
	if userID <= 0 || channelID <= 0 {
		return
	}
	c.enqueue(statsEvent{
		kind:        eventVoiceJoin,
		userID:      userID,
		channelID:   channelID,
		channelName: channelName,
		sessionID:   sessionID,
		ts:          c.normalizeTimestamp(ts),
	})
}

// RecordVoiceLeave enqueues a user leaving a voice channel with leave reason.
func (c *Collector) RecordVoiceLeave(userID, channelID int64, sessionID [16]byte, reason string, ts int64) {
	if userID <= 0 {
		return
	}
	c.enqueue(statsEvent{
		kind:      eventVoiceLeave,
		userID:    userID,
		channelID: channelID,
		sessionID: sessionID,
		reason:    reason,
		ts:        c.normalizeTimestamp(ts),
	})
}

// RecordChannelRenamed updates the cached channel name for any active voice
// sessions or pending rollups referencing channelID.
func (c *Collector) RecordChannelRenamed(channelID int64, name string) {
	if channelID <= 0 || name == "" {
		return
	}
	c.enqueue(statsEvent{
		kind:        eventChannelRenamed,
		channelID:   channelID,
		channelName: name,
	})
}

// Flush drains all previously queued events, checkpoints all currently active
// sessions up to the collector's clock, and persists the resulting batch to
// SQLite before returning.
func (c *Collector) Flush(ctx context.Context) error {
	if c == nil || !c.started.Load() || c.closed.Load() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req := flushRequest{ctx: ctx, done: make(chan error, 1)}
	select {
	case c.flushCh <- req:
	case <-c.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-req.done:
		return err
	case <-c.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops accepting new events, drains any already-queued transitions,
// settles all remaining active online and voice sessions with
// ReasonServerShutdown, flushes the final batch to SQLite, and waits for the
// worker goroutine to exit. Close is idempotent.
func (c *Collector) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if !c.started.Load() {
			return
		}
		req := flushRequest{ctx: ctx, done: make(chan error, 1)}
		c.closeCh <- req
		select {
		case c.closeErr = <-req.done:
			<-c.done
		case <-ctx.Done():
			c.closeErr = ctx.Err()
		}
	})
	return c.closeErr
}

// enqueue performs a non-blocking send to the worker queue so publishers never
// block on statistics persistence.
func (c *Collector) enqueue(ev statsEvent) {
	if c == nil || !c.started.Load() || c.closed.Load() {
		return
	}
	select {
	case c.events <- ev:
	default:
		c.reportError(ErrQueueFull)
	}
}

// normalizeTimestamp substitutes the collector clock when a caller omits ts.
func (c *Collector) normalizeTimestamp(ts int64) int64 {
	if ts <= 0 {
		return max(c.now(), 0)
	}
	return ts
}

// reportError forwards asynchronous errors to the configured boundary hook.
func (c *Collector) reportError(err error) {
	if err != nil && c.onError != nil {
		c.onError(err)
	}
}

// run is the collector's sole worker goroutine. It serializes all session
// state updates, periodic active-session checkpoints, manual flushes, and
// shutdown settlement without requiring mutexes around session maps.
func (c *Collector) run() {
	defer close(c.done)

	var ticker *time.Ticker
	var tickCh <-chan time.Time
	if c.flushInterval > 0 {
		ticker = time.NewTicker(c.flushInterval)
		tickCh = ticker.C
		defer ticker.Stop()
	}

	for {
		select {
		case req := <-c.closeCh:
			// Shutdown drains every buffered transition first so normal leave
			// reasons take precedence over server_shutdown settlement.
			c.drainEvents()
			nowMS := max(c.now(), 0)
			c.settleAllForShutdown(nowMS)
			err := c.flush(req.ctx, nowMS, false)
			req.done <- err
			return

		case req := <-c.flushCh:
			c.drainEvents()
			req.done <- c.flush(req.ctx, max(c.now(), 0), true)

		case ev := <-c.events:
			c.handleEvent(ev)
			if len(c.pendingLogs) >= maxPendingLogsBeforeFlush {
				c.backgroundFlush()
			}

		case <-tickCh:
			c.drainEvents()
			c.backgroundFlush()
		}
	}
}

// drainEvents processes every event currently buffered in c.events before a
// flush or shutdown checkpoint runs.
func (c *Collector) drainEvents() {
	for {
		select {
		case ev := <-c.events:
			c.handleEvent(ev)
		default:
			return
		}
	}
}

// backgroundFlush executes one bounded persistence flush and reports any error
// through Config.OnError without aborting the worker loop.
func (c *Collector) backgroundFlush() {
	ctx, cancel := context.WithTimeout(context.Background(), c.flushTimeout)
	defer cancel()
	if err := c.flush(ctx, max(c.now(), 0), true); err != nil {
		c.reportError(err)
	}
}

// handleEvent applies one state transition to worker-owned active session maps
// and pending batch accumulators.
func (c *Collector) handleEvent(ev statsEvent) {
	switch ev.kind {
	case eventOnlineStart:
		if _, active := c.activeOnline[ev.userID]; active {
			return
		}
		c.activeOnline[ev.userID] = &activeOnlineSession{
			userID:    ev.userID,
			startedAt: ev.ts,
			flushedAt: ev.ts,
		}
		c.addOnlineDelta(utcDayString(ev.ts), ev.userID, 0, 1, ev.ts)

	case eventOnlineEnd:
		sess, active := c.activeOnline[ev.userID]
		if !active {
			return
		}
		endMS := max(ev.ts, sess.flushedAt)
		for _, slice := range splitDurationByUTCDay(sess.flushedAt, endMS) {
			c.addOnlineDelta(slice.dayUTC, sess.userID, slice.durationMS, 0, endMS)
		}
		delete(c.activeOnline, ev.userID)

	case eventVoiceJoin:
		if prev, active := c.activeVoice[ev.userID]; active {
			// Ignore duplicate joins for the exact same channel and voice session.
			if prev.channelID == ev.channelID && ev.sessionID != [16]byte{} && prev.sessionID == ev.sessionID {
				if ev.channelName != "" {
					prev.channelName = ev.channelName
				}
				return
			}
			reason := "replaced"
			if prev.channelID != ev.channelID {
				reason = "moved"
			}
			c.closeVoiceSession(prev, reason, ev.ts)
		}
		c.activeVoice[ev.userID] = &activeVoiceSession{
			userID:      ev.userID,
			channelID:   ev.channelID,
			channelName: ev.channelName,
			sessionID:   ev.sessionID,
			joinedAt:    ev.ts,
			flushedAt:   ev.ts,
		}
		c.addVoiceDelta(utcDayString(ev.ts), ev.userID, ev.channelID, ev.channelName, 0, 1, ev.ts)

	case eventVoiceLeave:
		sess, active := c.activeVoice[ev.userID]
		if !active {
			return
		}
		if ev.channelID > 0 && sess.channelID != ev.channelID {
			return
		}
		if ev.sessionID != [16]byte{} && sess.sessionID != [16]byte{} && sess.sessionID != ev.sessionID {
			return
		}
		c.closeVoiceSession(sess, ev.reason, ev.ts)

	case eventChannelRenamed:
		for _, sess := range c.activeVoice {
			if sess.channelID == ev.channelID {
				sess.channelName = ev.channelName
			}
		}
		for key, delta := range c.pendingVoice {
			if key.channelID == ev.channelID {
				delta.ChannelName = ev.channelName
			}
		}
	}
}

// closeVoiceSession moves sess's remaining unflushed duration into pending
// daily deltas, appends one completed voice_session_logs entry, and removes
// sess from activeVoice.
func (c *Collector) closeVoiceSession(sess *activeVoiceSession, reason string, ts int64) {
	endMS := max(ts, sess.flushedAt)
	leftAt := max(endMS, sess.joinedAt)
	for _, slice := range splitDurationByUTCDay(sess.flushedAt, endMS) {
		c.addVoiceDelta(slice.dayUTC, sess.userID, sess.channelID, sess.channelName, slice.durationMS, 0, endMS)
	}
	if reason == "" {
		reason = "left"
	}
	c.pendingLogs = append(c.pendingLogs, store.VoiceSessionLogInput{
		UserID:      sess.userID,
		ChannelID:   sess.channelID,
		ChannelName: sess.channelName,
		JoinedAt:    sess.joinedAt,
		LeftAt:      leftAt,
		LeaveReason: reason,
	})
	delete(c.activeVoice, sess.userID)
}

// settleAllForShutdown closes every remaining active online and voice session
// at nowMS so graceful server restarts leave no unrecorded active stays.
func (c *Collector) settleAllForShutdown(nowMS int64) {
	for _, sess := range c.activeVoice {
		c.closeVoiceSession(sess, ReasonServerShutdown, nowMS)
	}
	for userID, sess := range c.activeOnline {
		endMS := max(nowMS, sess.flushedAt)
		for _, slice := range splitDurationByUTCDay(sess.flushedAt, endMS) {
			c.addOnlineDelta(slice.dayUTC, sess.userID, slice.durationMS, 0, endMS)
		}
		delete(c.activeOnline, userID)
	}
}

// flush snapshots all pending deltas, completed voice session logs, and
// optional active-session checkpoint deltas up to nowMS into one atomic
// StatsStore.ApplyBatch call. Pending buffers and active flushedAt cursors
// advance only when ApplyBatch succeeds so transient database errors never
// drop or double-count statistics.
func (c *Collector) flush(ctx context.Context, nowMS int64, checkpointActive bool) error {
	onlineMap := make(map[onlineDailyKey]store.OnlineStatsDailyDelta, len(c.pendingOnline)+len(c.activeOnline))
	for k, v := range c.pendingOnline {
		onlineMap[k] = *v
	}
	voiceMap := make(map[voiceDailyKey]store.VoiceStatsDailyDelta, len(c.pendingVoice)+len(c.activeVoice))
	for k, v := range c.pendingVoice {
		voiceMap[k] = *v
	}

	var onlineCheckpoints map[int64]int64
	var voiceCheckpoints map[int64]int64
	if checkpointActive {
		onlineCheckpoints = make(map[int64]int64, len(c.activeOnline))
		for userID, sess := range c.activeOnline {
			if nowMS <= sess.flushedAt {
				continue
			}
			for _, slice := range splitDurationByUTCDay(sess.flushedAt, nowMS) {
				mergeOnlineDelta(onlineMap, slice.dayUTC, sess.userID, slice.durationMS, 0, nowMS)
			}
			onlineCheckpoints[userID] = nowMS
		}
		voiceCheckpoints = make(map[int64]int64, len(c.activeVoice))
		for userID, sess := range c.activeVoice {
			if nowMS <= sess.flushedAt {
				continue
			}
			for _, slice := range splitDurationByUTCDay(sess.flushedAt, nowMS) {
				mergeVoiceDelta(voiceMap, slice.dayUTC, sess.userID, sess.channelID, sess.channelName, slice.durationMS, 0, nowMS)
			}
			voiceCheckpoints[userID] = nowMS
		}
	}

	batch := store.StatsBatch{
		OnlineDaily:   make([]store.OnlineStatsDailyDelta, 0, len(onlineMap)),
		VoiceDaily:    make([]store.VoiceStatsDailyDelta, 0, len(voiceMap)),
		VoiceSessions: append([]store.VoiceSessionLogInput(nil), c.pendingLogs...),
	}
	for _, delta := range onlineMap {
		batch.OnlineDaily = append(batch.OnlineDaily, delta)
	}
	for _, delta := range voiceMap {
		batch.VoiceDaily = append(batch.VoiceDaily, delta)
	}
	if batch.Empty() {
		return nil
	}
	if err := c.store.ApplyBatch(ctx, batch); err != nil {
		return err
	}

	clear(c.pendingOnline)
	clear(c.pendingVoice)
	c.pendingLogs = c.pendingLogs[:0]
	for userID, cp := range onlineCheckpoints {
		if sess, ok := c.activeOnline[userID]; ok && cp > sess.flushedAt {
			sess.flushedAt = cp
		}
	}
	for userID, cp := range voiceCheckpoints {
		if sess, ok := c.activeVoice[userID]; ok && cp > sess.flushedAt {
			sess.flushedAt = cp
		}
	}
	return nil
}

// addOnlineDelta accumulates an online presence delta into pendingOnline.
func (c *Collector) addOnlineDelta(dayUTC string, userID, onlineMS, sessionCount, updatedAt int64) {
	key := onlineDailyKey{dayUTC: dayUTC, userID: userID}
	delta := c.pendingOnline[key]
	if delta == nil {
		delta = &store.OnlineStatsDailyDelta{
			DayUTC:    dayUTC,
			UserID:    userID,
			UpdatedAt: updatedAt,
		}
		c.pendingOnline[key] = delta
	}
	delta.OnlineMS += onlineMS
	delta.SessionCount += sessionCount
	if updatedAt > delta.UpdatedAt {
		delta.UpdatedAt = updatedAt
	}
}

// addVoiceDelta accumulates a channel voice delta into pendingVoice.
func (c *Collector) addVoiceDelta(dayUTC string, userID, channelID int64, channelName string, voiceMS, joinCount, updatedAt int64) {
	key := voiceDailyKey{dayUTC: dayUTC, userID: userID, channelID: channelID}
	delta := c.pendingVoice[key]
	if delta == nil {
		delta = &store.VoiceStatsDailyDelta{
			DayUTC:      dayUTC,
			UserID:      userID,
			ChannelID:   channelID,
			ChannelName: channelName,
			UpdatedAt:   updatedAt,
		}
		c.pendingVoice[key] = delta
	}
	if channelName != "" {
		delta.ChannelName = channelName
	}
	delta.VoiceMS += voiceMS
	delta.JoinCount += joinCount
	if updatedAt > delta.UpdatedAt {
		delta.UpdatedAt = updatedAt
	}
}

// mergeOnlineDelta folds one checkpoint slice into an outgoing batch map.
func mergeOnlineDelta(dst map[onlineDailyKey]store.OnlineStatsDailyDelta, dayUTC string, userID, onlineMS, sessionCount, updatedAt int64) {
	key := onlineDailyKey{dayUTC: dayUTC, userID: userID}
	delta := dst[key]
	delta.DayUTC = dayUTC
	delta.UserID = userID
	delta.OnlineMS += onlineMS
	delta.SessionCount += sessionCount
	if updatedAt > delta.UpdatedAt {
		delta.UpdatedAt = updatedAt
	}
	dst[key] = delta
}

// mergeVoiceDelta folds one checkpoint slice into an outgoing batch map.
func mergeVoiceDelta(dst map[voiceDailyKey]store.VoiceStatsDailyDelta, dayUTC string, userID, channelID int64, channelName string, voiceMS, joinCount, updatedAt int64) {
	key := voiceDailyKey{dayUTC: dayUTC, userID: userID, channelID: channelID}
	delta := dst[key]
	delta.DayUTC = dayUTC
	delta.UserID = userID
	delta.ChannelID = channelID
	if channelName != "" {
		delta.ChannelName = channelName
	}
	delta.VoiceMS += voiceMS
	delta.JoinCount += joinCount
	if updatedAt > delta.UpdatedAt {
		delta.UpdatedAt = updatedAt
	}
	dst[key] = delta
}
