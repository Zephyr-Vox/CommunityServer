package realtime

import (
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// syncDeadline manages the hello/resync timeout timer cleanly across multiple
// Live <-> ResyncRequired cycles. Cancel disarms the active timer without
// closing the object so subsequent RequireResync cycles always arm fresh timers;
// Close permanently disables it when the connection exits.
type syncDeadline struct {
	mu          sync.Mutex
	coordinator *ConnectionCoordinator
	ref         ControlConnectionRef
	timer       *time.Timer
	closed      bool
	revision    uint64
}

func newSyncDeadline(coordinator *ConnectionCoordinator, ref ControlConnectionRef) *syncDeadline {
	return &syncDeadline{coordinator: coordinator, ref: ref}
}

func (d *syncDeadline) Schedule(after time.Duration) {
	if d == nil || after <= 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	d.revision++
	revision := d.revision
	d.timer = time.AfterFunc(after, func() {
		d.expire(revision)
	})
}

func (d *syncDeadline) expire(revision uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed && d.revision == revision {
		d.coordinator.BeginDisconnect(d.ref, websocketCloseSync, "sync timeout")
	}
}

// Cancel disarms any pending sync timer without permanently disabling Schedule.
func (d *syncDeadline) Cancel() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.revision++
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.mu.Unlock()
}

// Close permanently stops the sync timer during connection teardown.
func (d *syncDeadline) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.closed = true
	d.revision++
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.mu.Unlock()
}

type authLeaseTimer struct {
	mu          sync.Mutex
	coordinator *ConnectionCoordinator
	ref         ControlConnectionRef
	timer       *time.Timer
	stopped     bool
}

func newAuthLeaseTimer(coordinator *ConnectionCoordinator, ref ControlConnectionRef) *authLeaseTimer {
	return &authLeaseTimer{coordinator: coordinator, ref: ref}
}

func (t *authLeaseTimer) Schedule(lease AuthLease) {
	if t == nil || lease.Revision == 0 || lease.ExpiresAt <= 0 {
		return
	}
	nowMS := time.Now().UnixMilli()
	delay := time.Duration(lease.ExpiresAt-nowMS) * time.Millisecond
	if delay < 0 {
		delay = 0
	}
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	t.timer = time.AfterFunc(delay, func() {
		now := time.Now().UnixMilli()
		if now < lease.ExpiresAt {
			t.rescheduleAfter(lease, max(time.Duration(lease.ExpiresAt-now)*time.Millisecond, time.Millisecond))
			return
		}
		t.coordinator.ExpireAuthLease(t.ref, lease, now)
	})
	t.mu.Unlock()
}

func (t *authLeaseTimer) rescheduleAfter(lease AuthLease, delay time.Duration) {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	t.timer = time.AfterFunc(delay, func() {
		now := time.Now().UnixMilli()
		if now < lease.ExpiresAt {
			t.rescheduleAfter(lease, max(time.Duration(lease.ExpiresAt-now)*time.Millisecond, time.Millisecond))
			return
		}
		t.coordinator.ExpireAuthLease(t.ref, lease, now)
	})
	t.mu.Unlock()
}

func (t *authLeaseTimer) Stop() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.stopped = true
	if t.timer != nil {
		t.timer.Stop()
	}
	t.mu.Unlock()
}

func runWebSocketPings(pump *webSocketWritePump, stop <-chan struct{}) {
	ticker := time.NewTicker(websocketPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			pump.RequestPing()
		case <-stop:
			return
		case <-pump.Done():
			return
		}
	}
}

func webSocketReadyFrame(ref ControlConnectionRef, accessExpiresAt, serverTime int64) []byte {
	expiresIn := max(accessExpiresAt-serverTime, int64(0))
	encoded, _ := encodeWSFrame("event", "", "connection.ready", &WSFrameMeta{
		TS: serverTime,
	}, struct {
		ControlConnectionID string `json:"control_connection_id"`
		AccessExpiresInMS   int64  `json:"access_expires_in_ms"`
		AccessExpiresAt     int64  `json:"access_expires_at"`
		ServerTime          int64  `json:"server_time"`
	}{
		ControlConnectionID: ref.IDHex(),
		AccessExpiresInMS:   expiresIn,
		AccessExpiresAt:     accessExpiresAt,
		ServerTime:          serverTime,
	})
	return encoded
}

func webSocketSyncRequiredFrame(serverID, streamEpoch, reason string, jitterMS int, ts int64) []byte {
	encoded, _ := encodeWSFrame("event", "", "sync.required", &WSFrameMeta{
		ServerID:    serverID,
		StreamEpoch: streamEpoch,
		TS:          ts,
	}, struct {
		Reason   string `json:"reason"`
		JitterMS int    `json:"jitter_ms"`
	}{
		Reason:   reason,
		JitterMS: jitterMS,
	})
	return encoded
}

func webSocketAuthRevokedFrame(reason string) []byte {
	encoded, _ := encodeWSFrame("event", "", "auth.revoked", &WSFrameMeta{
		TS: time.Now().UnixMilli(),
	}, struct {
		Reason string `json:"reason"`
	}{Reason: reason})
	return encoded
}

func enqueueWSOK(pump *webSocketWritePump, response *webSocketResponseSlot, id, name string, meta *WSFrameMeta, body any) bool {
	encoded, err := encodeWSFrame("ok", id, name, meta, body)
	if err != nil {
		response.release()
		return false
	}
	return pump.EnqueueResponse(response, encoded)
}

func enqueueWSError(pump *webSocketWritePump, response *webSocketResponseSlot, id, name, serverID, code, message string, retryable bool, retryAfterMS int64, details any) bool {
	encoded := mustEncodeWSError(id, name, serverID, code, message, retryable, retryAfterMS, details)
	return pump.EnqueueResponse(response, encoded)
}

func mustEncodeWSError(id, name, serverID, code, message string, retryable bool, retryAfterMS int64, details any) []byte {
	var meta *WSFrameMeta
	if serverID != "" {
		meta = &WSFrameMeta{ServerID: serverID, TS: time.Now().UnixMilli()}
	} else {
		meta = &WSFrameMeta{TS: time.Now().UnixMilli()}
	}
	encoded, _ := encodeWSFrame("err", id, name, meta, WSErrorBody{
		Code:         code,
		Message:      message,
		Retryable:    retryable,
		RetryAfterMS: retryAfterMS,
		Details:      details,
	})
	return encoded
}

type webSocketSyncConnection struct {
	ref          ControlConnectionRef
	serverID     string
	pump         *webSocketWritePump
	coordinator  *ConnectionCoordinator
	syncState    *wsSyncState
	syncDeadline *syncDeadline
}

func (c *webSocketSyncConnection) ControlRef() ControlConnectionRef {
	if c == nil {
		return ControlConnectionRef{}
	}
	return c.ref
}

func (c *webSocketSyncConnection) ApplyStateBatch(revoked []Scope, items []StateQueueItem) bool {
	return c != nil && c.pump != nil && c.pump.ApplyStateBatch(revoked, items)
}

func (c *webSocketSyncConnection) ClearStateLane() {
	if c != nil && c.pump != nil {
		c.pump.ClearStateLane()
	}
}

// RequireResync downgrades a Live connection into ResyncRequired for subGen,
// resetting resyncRounds symmetrically to 0, re-arming the reusable syncDeadline
// timer, clearing stale state-lane frames (while preserving queued command
// replies), and enqueuing op:"event" name:"sync.required".
func (c *webSocketSyncConnection) RequireResync(subGen uint64, reason string, jitterMS int, streamEpoch string) {
	if c == nil || c.pump == nil || c.syncState == nil {
		return
	}
	c.syncState.mu.Lock()
	if subGen != c.syncState.currentSubGen {
		c.syncState.mu.Unlock()
		return
	}
	c.syncState.phase = syncPhaseResyncRequired
	c.syncState.resyncTriggeredForSubGen = subGen
	c.syncState.resyncRounds = 0
	if c.syncDeadline != nil {
		c.syncDeadline.Schedule(websocketResyncTimeout)
	}
	c.pump.ClearStateLane()
	enqueued := c.pump.Enqueue(webSocketSyncRequiredFrame(c.serverID, streamEpoch, reason, jitterMS, time.Now().UnixMilli()))
	c.syncState.mu.Unlock()
	if !enqueued {
		c.DisconnectSlowConsumer()
	}
}

func (c *webSocketSyncConnection) DisconnectSlowConsumer() {
	if c == nil || c.coordinator == nil {
		return
	}
	c.coordinator.BeginDisconnect(c.ref, websocketCloseBackpressure, "slow consumer")
}

// webSocketWritePump owns all writes to one WebSocket connection.
// State events AND correlated command replies share a single FIFO ordered lane
// so any state event published by a command is guaranteed to be written to TCP
// strictly before that command's op:"ok" reply (eliminating priority inversion).
type webSocketWritePump struct {
	conn *websocket.Conn

	ordered       *webSocketOrderedLane
	telemetry     *webSocketTelemetryLane
	pings         chan struct{}
	pongs         chan []byte
	terminal      chan webSocketTerminal
	terminalMu    sync.Mutex
	terminalItems int
	terminalBytes int
	done          chan struct{}
	force         sync.Once
}

type webSocketTerminal struct {
	status int
	reason string
	frame  []byte
	close  bool
}

type webSocketResponseSlot struct {
	lane      *webSocketOrderedLane
	tracker   *webSocketRequestTracker
	requestID string
	once      sync.Once
}

func (s *webSocketResponseSlot) release() {
	if s == nil || s.lane == nil {
		return
	}
	s.once.Do(func() {
		s.lane.releaseReservedResponse()
		s.tracker.Release(s.requestID)
	})
}

// webSocketOrderedLane is a single FIFO queue carrying both state/control
// events and command replies with separate capacity budgets.
type webSocketOrderedLane struct {
	mu              sync.Mutex
	stateItems      int
	stateBytes      int
	respReserved    int
	overflowPending int
	queue           []webSocketOrderedFrame
	head            int
	ready           chan struct{}
	closed          bool
}

type webSocketOrderedFrame struct {
	item     StateQueueItem
	bytes    int
	overflow bool
}

func newWebSocketOrderedLane() *webSocketOrderedLane {
	return &webSocketOrderedLane{ready: make(chan struct{}, 1)}
}

func (l *webSocketOrderedLane) reserveResponse() *webSocketResponseSlot {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.respReserved >= MaxWebSocketResponseItems {
		return nil
	}
	l.respReserved++
	return &webSocketResponseSlot{lane: l}
}

func (l *webSocketOrderedLane) releaseReservedResponse() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.respReserved > 0 {
		l.respReserved--
	}
	l.mu.Unlock()
}

func (l *webSocketOrderedLane) enqueueResponse(slot *webSocketResponseSlot, frame []byte) bool {
	if l == nil || slot == nil || slot.lane != l || len(frame) == 0 || len(frame) > maxWebSocketResponseFrameSize {
		slot.release()
		return false
	}
	copyFrame := append([]byte(nil), frame...)
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		slot.release()
		return false
	}
	l.queue = append(l.queue, webSocketOrderedFrame{
		item: StateQueueItem{
			Frame:     copyFrame,
			Policy:    StateDeliveryResponse,
			OnWritten: slot.release,
		},
		bytes: len(copyFrame),
	})
	l.signalLocked()
	l.mu.Unlock()
	return true
}

func (l *webSocketOrderedLane) enqueueOverflowError(frame []byte) bool {
	if l == nil || len(frame) == 0 || len(frame) > maxWebSocketResponseFrameSize {
		return false
	}
	copyFrame := append([]byte(nil), frame...)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.overflowPending >= maxWebSocketInflightOverflow {
		return false
	}
	l.overflowPending++
	l.queue = append(l.queue, webSocketOrderedFrame{
		item: StateQueueItem{
			Frame:  copyFrame,
			Policy: StateDeliveryResponse,
		},
		bytes:    len(copyFrame),
		overflow: true,
	})
	l.signalLocked()
	return true
}

func (l *webSocketOrderedLane) enqueueControl(frame []byte) bool {
	return l.applyBatch(nil, []StateQueueItem{{Frame: frame, Policy: StateDeliveryControl}})
}

// clearState discards every unclaimed non-response frame currently queued in
// the ordered lane without removing queued command replies.
func (l *webSocketOrderedLane) clearState() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if !l.closed && l.head < len(l.queue) {
		kept := l.queue[:0]
		for _, frame := range l.queue[l.head:] {
			if frame.item.Policy == StateDeliveryResponse {
				kept = append(kept, frame)
				continue
			}
			l.stateItems--
			l.stateBytes -= frame.bytes
		}
		clear(l.queue[len(kept):])
		l.queue = kept
		l.head = 0
	}
	l.mu.Unlock()
}

func (l *webSocketOrderedLane) applyBatch(revoked []Scope, items []StateQueueItem) bool {
	if l == nil || (len(items) != 0 && !stateItemBatchWithinLimits(items)) {
		return false
	}
	batch := make([]webSocketOrderedFrame, len(items))
	stateCount := 0
	stateBytes := 0
	for index, item := range cloneStateQueueItems(items) {
		batch[index] = webSocketOrderedFrame{item: item, bytes: len(item.Frame)}
		if item.Policy != StateDeliveryResponse {
			stateCount++
			stateBytes += len(item.Frame)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.pruneLocked(revoked)
	if l.stateItems+stateCount > MaxWebSocketStateItems || l.stateBytes+stateBytes > MaxWebSocketStateBytes {
		return false
	}
	l.queue = append(l.queue, batch...)
	l.stateItems += stateCount
	l.stateBytes += stateBytes
	if len(batch) > 0 {
		l.signalLocked()
	}
	return true
}

func (l *webSocketOrderedLane) pruneLocked(revoked []Scope) {
	if len(revoked) == 0 || l.head >= len(l.queue) {
		return
	}
	revokedSet := scopesToSet(revoked)
	kept := l.queue[:0]
	for _, frame := range l.queue[l.head:] {
		if frame.item.Policy == StateDeliveryVisibleAfter {
			if _, remove := revokedSet[frame.item.Scope]; remove {
				l.stateItems--
				l.stateBytes -= frame.bytes
				continue
			}
		}
		kept = append(kept, frame)
	}
	clear(l.queue[len(kept):])
	l.queue = kept
	l.head = 0
}

func (l *webSocketOrderedLane) claim() (webSocketOrderedFrame, bool) {
	if l == nil {
		return webSocketOrderedFrame{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.head >= len(l.queue) {
		return webSocketOrderedFrame{}, false
	}
	frame := l.queue[l.head]
	l.queue[l.head] = webSocketOrderedFrame{}
	l.head++
	if l.head == len(l.queue) {
		l.queue = l.queue[:0]
		l.head = 0
	} else if l.head >= MaxWebSocketStateItems/2 {
		remaining := copy(l.queue, l.queue[l.head:])
		clear(l.queue[remaining:])
		l.queue = l.queue[:remaining]
		l.head = 0
	}
	if l.head < len(l.queue) {
		l.signalLocked()
	}
	return frame, true
}

func (l *webSocketOrderedLane) finish(frame webSocketOrderedFrame) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if frame.overflow {
		if l.overflowPending > 0 {
			l.overflowPending--
		}
	} else if frame.item.Policy != StateDeliveryResponse {
		l.stateItems--
		l.stateBytes -= frame.bytes
	}
	l.mu.Unlock()
	if frame.item.OnWritten != nil {
		frame.item.OnWritten()
	}
}

func (l *webSocketOrderedLane) stop() {
	if l == nil {
		return
	}
	var callbacks []func()
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		for _, frame := range l.queue[l.head:] {
			if frame.item.OnWritten != nil {
				callbacks = append(callbacks, frame.item.OnWritten)
			}
		}
		clear(l.queue[l.head:])
		l.queue = nil
		l.head = 0
		l.stateItems = 0
		l.stateBytes = 0
		l.overflowPending = 0
	}
	l.mu.Unlock()
	for _, fn := range callbacks {
		fn()
	}
}

func (l *webSocketOrderedLane) signalLocked() {
	select {
	case l.ready <- struct{}{}:
	default:
	}
}

type webSocketTelemetryLane struct {
	mu     sync.Mutex
	frame  []byte
	ready  chan struct{}
	closed bool
}

func newWebSocketTelemetryLane() *webSocketTelemetryLane {
	return &webSocketTelemetryLane{ready: make(chan struct{}, 1)}
}

func (l *webSocketTelemetryLane) store(frame []byte) bool {
	if l == nil || len(frame) == 0 || len(frame) > MaxWebSocketTelemetryBytes {
		return false
	}
	copyFrame := append([]byte(nil), frame...)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.frame = copyFrame
	select {
	case l.ready <- struct{}{}:
	default:
	}
	return true
}

func (l *webSocketTelemetryLane) claim() ([]byte, bool) {
	if l == nil {
		return nil, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || len(l.frame) == 0 {
		return nil, false
	}
	frame := l.frame
	l.frame = nil
	return frame, true
}

func (l *webSocketTelemetryLane) close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.closed = true
	l.frame = nil
	l.mu.Unlock()
}

func newWebSocketWritePump(conn *websocket.Conn) *webSocketWritePump {
	pump := &webSocketWritePump{
		conn:      conn,
		ordered:   newWebSocketOrderedLane(),
		telemetry: newWebSocketTelemetryLane(),
		pings:     make(chan struct{}, 1),
		pongs:     make(chan []byte, 2),
		terminal:  make(chan webSocketTerminal, MaxWebSocketTerminalItems),
		done:      make(chan struct{}),
	}
	go pump.run()
	return pump
}

func (p *webSocketWritePump) ReserveResponse(tracker *webSocketRequestTracker, requestID string) *webSocketResponseSlot {
	if p == nil {
		tracker.Release(requestID)
		return nil
	}
	select {
	case <-p.done:
		tracker.Release(requestID)
		return nil
	default:
		slot := p.ordered.reserveResponse()
		if slot == nil {
			tracker.Release(requestID)
			return nil
		}
		slot.tracker = tracker
		slot.requestID = requestID
		return slot
	}
}

func (p *webSocketWritePump) EnqueueResponse(response *webSocketResponseSlot, frame []byte) bool {
	if p == nil || response == nil {
		if response != nil {
			response.release()
		}
		return false
	}
	select {
	case <-p.done:
		response.release()
		return false
	default:
		return p.ordered.enqueueResponse(response, frame)
	}
}

func (p *webSocketWritePump) EnqueueOverflowError(frame []byte) bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return p.ordered.enqueueOverflowError(frame)
	}
}

func (p *webSocketWritePump) Enqueue(frame []byte) bool {
	if p == nil || len(frame) == 0 {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
	}
	return p.ordered.enqueueControl(frame)
}

func (p *webSocketWritePump) ClearStateLane() {
	if p == nil {
		return
	}
	p.ordered.clearState()
}

func (p *webSocketWritePump) EnqueueVoiceStats(frame []byte) bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
	}
	return p.telemetry.store(frame)
}

func (p *webSocketWritePump) ApplyStateBatch(revoked []Scope, items []StateQueueItem) bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
	}
	return p.ordered.applyBatch(revoked, items)
}

func (p *webSocketWritePump) RequestPing() {
	if p == nil {
		return
	}
	select {
	case p.pings <- struct{}{}:
	case <-p.done:
	default:
	}
}

func (p *webSocketWritePump) RequestPong(payload []byte) {
	if p == nil {
		return
	}
	copyPayload := append([]byte(nil), payload...)
	select {
	case p.pongs <- copyPayload:
	case <-p.done:
	default:
	}
}

func (p *webSocketWritePump) RequestClose(statusCode int, reason string) {
	if p == nil {
		return
	}
	p.ordered.stop()
	p.enqueueTerminal(webSocketTerminal{status: statusCode, reason: reason, close: true})
}

func (p *webSocketWritePump) RequestAuthRevoked(reason string, statusCode int) {
	if p == nil {
		return
	}
	p.ordered.stop()
	p.enqueueTerminal(webSocketTerminal{frame: webSocketAuthRevokedFrame(reason)})
	p.enqueueTerminal(webSocketTerminal{status: statusCode, reason: reason, close: true})
}

// RequestTerminalErrorAndClose writes errFrame before the WebSocket close frame.
func (p *webSocketWritePump) RequestTerminalErrorAndClose(errFrame []byte, statusCode int, reason string) {
	if p == nil {
		return
	}
	p.ordered.stop()
	p.enqueueTerminal(webSocketTerminal{frame: append([]byte(nil), errFrame...)})
	p.enqueueTerminal(webSocketTerminal{status: statusCode, reason: reason, close: true})
}

func (p *webSocketWritePump) enqueueTerminal(terminal webSocketTerminal) {
	if p == nil || (!terminal.close && (len(terminal.frame) == 0 || len(terminal.frame) > MaxWebSocketTerminalBytes)) {
		return
	}
	select {
	case <-p.done:
		return
	default:
	}
	p.terminalMu.Lock()
	bytes := len(terminal.frame)
	if p.terminalItems >= MaxWebSocketTerminalItems || p.terminalBytes+bytes > MaxWebSocketTerminalBytes {
		p.terminalMu.Unlock()
		return
	}
	p.terminalItems++
	p.terminalBytes += bytes
	p.terminalMu.Unlock()
	select {
	case p.terminal <- terminal:
	case <-p.done:
		p.releaseTerminal(terminal)
	default:
		p.releaseTerminal(terminal)
	}
}

func (p *webSocketWritePump) releaseTerminal(terminal webSocketTerminal) {
	p.terminalMu.Lock()
	p.terminalItems--
	p.terminalBytes -= len(terminal.frame)
	p.terminalMu.Unlock()
}

func (p *webSocketWritePump) ForceClose() {
	if p == nil {
		return
	}
	p.force.Do(func() { _ = p.conn.Close() })
}

func (p *webSocketWritePump) Done() <-chan struct{} {
	if p == nil {
		return nil
	}
	return p.done
}

func (p *webSocketWritePump) run() {
	defer func() {
		p.ordered.stop()
		p.telemetry.close()
		p.releaseQueuedTerminal()
		close(p.done)
	}()
	pingTurn := 0
	for {
		select {
		case terminal := <-p.terminal:
			p.runTerminal(terminal)
			return
		default:
		}
		// Service RFC 6455 control frames (Pong/Ping) without preempting state
		// events vs command replies (both live together in p.ordered).
		controlSent := false
		for offset := 0; offset < 2 && !controlSent; offset++ {
			lane := (pingTurn + offset) % 2
			switch lane {
			case 0:
				select {
				case payload := <-p.pongs:
					if !p.writeControl(websocket.PongMessage, payload) {
						return
					}
					pingTurn = 1
					controlSent = true
				default:
				}
			case 1:
				select {
				case <-p.pings:
					if !p.writeControl(websocket.PingMessage, nil) {
						return
					}
					pingTurn = 0
					controlSent = true
				default:
				}
			}
		}
		if frame, ok := p.ordered.claim(); ok {
			if !p.writeFrame(frame.item.Frame) {
				p.ordered.finish(frame)
				return
			}
			p.ordered.finish(frame)
			continue
		}
		select {
		case terminal := <-p.terminal:
			p.runTerminal(terminal)
			return
		case <-p.pings:
			if !p.writeControl(websocket.PingMessage, nil) {
				return
			}
		case payload := <-p.pongs:
			if !p.writeControl(websocket.PongMessage, payload) {
				return
			}
		case <-p.ordered.ready:
			frame, ok := p.ordered.claim()
			if !ok {
				continue
			}
			if !p.writeFrame(frame.item.Frame) {
				p.ordered.finish(frame)
				return
			}
			p.ordered.finish(frame)
		case <-p.telemetry.ready:
			frame, ok := p.telemetry.claim()
			if !ok {
				continue
			}
			if !p.writeFrame(frame) {
				return
			}
		}
	}
}

func (p *webSocketWritePump) runTerminal(terminal webSocketTerminal) {
	for {
		p.releaseTerminal(terminal)
		if terminal.close {
			p.closeTerminal(terminal)
			return
		}
		if !p.writeFrame(terminal.frame) {
			return
		}
		terminal = <-p.terminal
	}
}

func (p *webSocketWritePump) releaseQueuedTerminal() {
	for {
		select {
		case terminal := <-p.terminal:
			p.releaseTerminal(terminal)
		default:
			return
		}
	}
}

func (p *webSocketWritePump) writeFrame(frame []byte) bool {
	deadline := time.Now().Add(websocketWriteDeadline)
	if err := p.conn.SetWriteDeadline(deadline); err != nil || p.conn.WriteMessage(websocket.TextMessage, frame) != nil {
		p.ForceClose()
		return false
	}
	return true
}

func (p *webSocketWritePump) writeControl(messageType int, payload []byte) bool {
	if err := p.conn.WriteControl(messageType, payload, time.Now().Add(websocketWriteDeadline)); err != nil {
		p.ForceClose()
		return false
	}
	return true
}

func (p *webSocketWritePump) closeTerminal(terminal webSocketTerminal) {
	_ = p.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(terminal.status, terminal.reason), time.Now().Add(websocketWriteDeadline))
	p.ForceClose()
}
