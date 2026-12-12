package realtime

import (
	"bytes"
	"errors"
	"sort"
	"sync"
)

var (
	// ErrInvalidEventBus is returned when an EventBus or sync connection lacks
	// the process-local dependencies required for ordered state delivery.
	ErrInvalidEventBus = errors.New("realtime: invalid event bus")
	// ErrEventBusClosed is returned after EventBus shutdown has removed every
	// live subscription and rejected later sync attempts.
	ErrEventBusClosed = errors.New("realtime: event bus closed")
	// ErrSyncConnectionExists is returned when one exact connection generation
	// already has an in-progress or live state subscription.
	ErrSyncConnectionExists = errors.New("realtime: sync connection already registered")
	// ErrSyncAttemptClosed is returned when disconnect or shutdown invalidated a
	// sync attempt before its replay batch reached the connection queue.
	ErrSyncAttemptClosed = errors.New("realtime: sync attempt closed")
	// ErrEventConsumerSlow is returned after a dead or completely unavailable
	// connection cannot admit its bounded handoff.
	ErrEventConsumerSlow = errors.New("realtime: event consumer slow")
	// ErrReplayTooLarge signals that a replay/live handoff exceeded the bounded
	// state-lane budget and should soft-downgrade to sync.required rather than
	// killing the WebSocket connection.
	ErrReplayTooLarge = errors.New("realtime: replay too large")
	// ErrVisibilityChangedDuringSync signals that the user's visible scope set
	// changed while replay was being encoded and requires a fresh snapshot.
	ErrVisibilityChangedDuringSync = errors.New("realtime: visibility changed during sync")
)

// StateDeliveryPolicy controls final queue handling for one state item.
type StateDeliveryPolicy uint8

const (
	// StateDeliveryControl identifies replay and sync control frames that are not
	// tied to one scope and must not be removed by a later visibility revoke.
	StateDeliveryControl StateDeliveryPolicy = iota + 1
	// StateDeliveryVisibleAfter identifies ordinary state events selected from
	// the publication's after-version visibility projection.
	StateDeliveryVisibleAfter
	// StateDeliveryVisibleBefore identifies sanitized delete tombstones selected
	// from the resource's pre-mutation visible recipient set.
	StateDeliveryVisibleBefore
	// StateDeliveryUserTargeted identifies an event addressed to exactly one
	// user (such as self.updated or voice.authority.updated).
	StateDeliveryUserTargeted
)

// StateQueueItem is one immutable connection-local delivery unit.
type StateQueueItem struct {
	Frame                 []byte
	Scope                 Scope
	GEID                  uint64
	Policy                StateDeliveryPolicy
	RecipientUserID       int64
	ConnectionGeneration  uint64
	CursorVisibilityEpoch uint64
}

// StateSyncConnection is one exact control-connection generation's bounded
// state delivery sink. Implementations must never block or perform socket I/O
// inside EventBus callbacks.
type StateSyncConnection interface {
	// ControlRef returns the immutable connection identity for this sink.
	ControlRef() ControlConnectionRef
	// ApplyStateBatch prunes unclaimed visible-after items for revoked scopes,
	// then atomically admits items in slice order.
	ApplyStateBatch(revoked []Scope, items []StateQueueItem) bool
	// ClearStateLane empties unclaimed frames in the state lane without touching
	// response, ping/pong, or terminal lanes (TCP FIFO barrier for resync).
	ClearStateLane()
	// RequireResync transitions a Live connection into ResyncRequired and
	// enqueues sync.required { sync_id, reason, jitter_ms? }.
	RequireResync(syncID uint64, reason string, jitterMS int)
	// DisconnectSlowConsumer requests this connection's terminal 4006 close when
	// the write pump itself is unavailable.
	DisconnectSlowConsumer()
}

type eventSubscriptionPhase uint8

const (
	eventSubscriptionSyncing eventSubscriptionPhase = iota + 1
	eventSubscriptionLive
)

type eventResyncTarget struct {
	connection StateSyncConnection
	syncID     uint64
	reason     string
	jitterMS   int
}

// EventBus owns process-local state subscriptions and their replay-to-live
// delivery gates. StatePublication calls fanout while holding its publication
// lock; EventBus never blocks waiting for queue capacity or socket I/O.
type EventBus struct {
	signer     *CursorSigner
	visibility *VisibilityResolver

	mu            sync.Mutex
	closed        bool
	subscriptions map[ControlConnectionRef]*eventSubscription
}

type eventSubscription struct {
	connection StateSyncConnection
	ref        ControlConnectionRef
	syncID     uint64

	gate              sync.Mutex
	active            bool
	phase             eventSubscriptionPhase
	pending           []StateQueueItem
	pendingBytes      int
	visibilityEpoch   uint64
	softOverflow      bool
	visibilityChanged bool
}

type eventSyncAttempt struct {
	bus          *EventBus
	subscription *eventSubscription
}

// NewEventBus creates an empty process-local state delivery registry. signer
// and visibility must belong to the same stream epoch and immutable projection
// used by the StatePublication that later binds this bus.
func NewEventBus(signer *CursorSigner, visibility *VisibilityResolver) (*EventBus, error) {
	if signer == nil || visibility == nil {
		return nil, ErrInvalidEventBus
	}
	return &EventBus{
		signer:        signer,
		visibility:    visibility,
		subscriptions: make(map[ControlConnectionRef]*eventSubscription),
	}, nil
}

// Close rejects later sync attempts and invalidates every current subscription.
// It is idempotent and performs no socket I/O; process shutdown closes control
// connections through ConnectionCoordinator before stopping the EventBus.
func (b *EventBus) Close() {
	if b == nil {
		return
	}
	subscriptions := b.snapshotAndClose()
	for _, subscription := range subscriptions {
		subscription.gate.Lock()
		subscription.active = false
		subscription.pending = nil
		subscription.pendingBytes = 0
		subscription.gate.Unlock()
	}
}

// beginSync registers connection in syncing state for syncID before
// StatePublication releases the capture lock. Any previous subscription on the
// same ControlConnectionRef is atomically replaced to support Live in-place
// resync without dropping the WebSocket or voice session.
func (b *EventBus) beginSync(connection StateSyncConnection, syncID uint64, version *StateVersion) (*eventSyncAttempt, error) {
	if b == nil || connection == nil || version == nil || syncID == 0 {
		return nil, ErrInvalidEventBus
	}
	ref := connection.ControlRef()
	if !validConnectionRef(ref) {
		return nil, ErrInvalidConnection
	}
	subscription := &eventSubscription{
		connection:      connection,
		ref:             ref,
		syncID:          syncID,
		active:          true,
		phase:           eventSubscriptionSyncing,
		visibilityEpoch: version.VisibilityEpoch(ref.UserID),
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, ErrEventBusClosed
	}
	previous := b.subscriptions[ref]
	b.subscriptions[ref] = subscription
	b.mu.Unlock()
	if previous != nil {
		previous.gate.Lock()
		previous.active = false
		previous.pending = nil
		previous.pendingBytes = 0
		previous.gate.Unlock()
	}
	return &eventSyncAttempt{bus: b, subscription: subscription}, nil
}

// completeSync atomically places replay frames and sync.complete before every
// state event published after the captured high-water mark, then transitions
// the subscription to live. Budget overflow returns ErrReplayTooLarge so the
// connection can soft-downgrade to sync.required instead of closing with 4006.
func (b *EventBus) completeSync(attempt *eventSyncAttempt, handoff [][]byte) error {
	if b == nil || attempt == nil || attempt.bus != b || attempt.subscription == nil {
		return ErrInvalidEventBus
	}
	subscription := attempt.subscription
	subscription.gate.Lock()
	if subscription.visibilityChanged {
		subscription.active = false
		subscription.pending = nil
		subscription.pendingBytes = 0
		subscription.gate.Unlock()
		b.remove(subscription)
		return ErrVisibilityChangedDuringSync
	}
	if subscription.softOverflow {
		subscription.active = false
		subscription.pending = nil
		subscription.pendingBytes = 0
		subscription.gate.Unlock()
		b.remove(subscription)
		return ErrReplayTooLarge
	}
	if !subscription.active || subscription.phase != eventSubscriptionSyncing {
		subscription.gate.Unlock()
		return ErrSyncAttemptClosed
	}
	combined := controlQueueItems(handoff, subscription.ref, subscription.visibilityEpoch)
	combined = append(combined, cloneStateQueueItems(subscription.pending)...)
	if !stateItemBatchWithinLimits(combined) {
		subscription.active = false
		subscription.pending = nil
		subscription.pendingBytes = 0
		subscription.gate.Unlock()
		b.remove(subscription)
		return ErrReplayTooLarge
	}
	// TCP FIFO barrier: clear any leftover unclaimed state-lane frames from a
	// previous sync generation right before inserting the new handoff batch.
	subscription.connection.ClearStateLane()
	if !subscription.connection.ApplyStateBatch(nil, combined) {
		subscription.active = false
		subscription.pending = nil
		subscription.pendingBytes = 0
		subscription.gate.Unlock()
		b.remove(subscription)
		subscription.connection.DisconnectSlowConsumer()
		return ErrEventConsumerSlow
	}
	subscription.phase = eventSubscriptionLive
	subscription.pending = nil
	subscription.pendingBytes = 0
	subscription.gate.Unlock()
	return nil
}

// abortSync removes an unfinished attempt. It cannot remove a later connection
// generation or a subscription that already completed its live handoff.
func (b *EventBus) abortSync(attempt *eventSyncAttempt) {
	if b == nil || attempt == nil || attempt.bus != b || attempt.subscription == nil {
		return
	}
	subscription := attempt.subscription
	subscription.gate.Lock()
	if subscription.phase == eventSubscriptionSyncing {
		subscription.active = false
		subscription.pending = nil
		subscription.pendingBytes = 0
	}
	subscription.gate.Unlock()
	b.remove(subscription)
}

// unsubscribe removes exactly ref's syncing or live subscription. Frames
// already claimed by the sole writer remain ordered before terminal close;
// later publications cannot enqueue more work for this generation.
func (b *EventBus) unsubscribe(ref ControlConnectionRef) {
	if b == nil || !validConnectionRef(ref) {
		return
	}
	b.mu.Lock()
	subscription := b.subscriptions[ref]
	if subscription != nil {
		delete(b.subscriptions, ref)
	}
	b.mu.Unlock()
	if subscription == nil {
		return
	}
	subscription.gate.Lock()
	subscription.active = false
	subscription.pending = nil
	subscription.pendingBytes = 0
	subscription.gate.Unlock()
}

// userFanoutBatch caches pre-encoded frames per recipient userID within one
// publication so multi-device users only sign cursors and marshal frames once,
// outside any per-subscription gate lock.
type userFanoutBatch struct {
	items     []StateQueueItem
	oversized bool
}

// fanout materializes one committed publication for every registered
// connection. The caller holds StatePublication's write lock. Connections whose
// visibility epoch changed or whose live state lane overflowed are removed from
// the bus and returned for non-blocking sync.required downgrade after the
// publication lock releases.
func (b *EventBus) fanout(version *StateVersion, events []StateEvent, visibilityChanges map[int64]VisibilityChange) ([]eventResyncTarget, error) {
	if b == nil || version == nil {
		return nil, ErrInvalidEventBus
	}
	subscriptions := b.snapshotSubscriptions()
	userBatches := make(map[int64]userFanoutBatch, len(subscriptions))
	var resyncSubs []*eventSubscription
	var resyncTargets []eventResyncTarget
	visSpread := len(visibilityChanges) > 10
	visIndex := 0
	for _, subscription := range subscriptions {
		userID := subscription.ref.UserID
		visibilityChange := visibilityChanges[userID]
		if visibilityChange.Changed() {
			jitterMS := 0
			if visSpread {
				jitterMS = (visIndex * 15) % 2000
				visIndex++
			}
			subscription.gate.Lock()
			if !subscription.active {
				subscription.gate.Unlock()
				continue
			}
			subscription.active = false
			subscription.pending = nil
			subscription.pendingBytes = 0
			wasLive := subscription.phase == eventSubscriptionLive
			if !wasLive {
				subscription.visibilityChanged = true
			}
			subscription.gate.Unlock()
			resyncSubs = append(resyncSubs, subscription)
			if wasLive {
				resyncTargets = append(resyncTargets, eventResyncTarget{
					connection: subscription.connection,
					syncID:     subscription.syncID,
					reason:     "visibility_changed",
					jitterMS:   jitterMS,
				})
			}
			continue
		}

		batch, cached := userBatches[userID]
		if !cached {
			items, oversized, err := b.liveItems(subscription.ref, version, events)
			if err != nil {
				return nil, err
			}
			batch = userFanoutBatch{items: items, oversized: oversized}
			userBatches[userID] = batch
		}
		subscription.gate.Lock()
		if !subscription.active {
			subscription.gate.Unlock()
			continue
		}
		if batch.oversized {
			subscription.active = false
			subscription.pending = nil
			subscription.pendingBytes = 0
			wasLive := subscription.phase == eventSubscriptionLive
			if !wasLive {
				subscription.softOverflow = true
			}
			subscription.gate.Unlock()
			resyncSubs = append(resyncSubs, subscription)
			if wasLive {
				resyncTargets = append(resyncTargets, eventResyncTarget{
					connection: subscription.connection,
					syncID:     subscription.syncID,
					reason:     "slow_consumer",
				})
			}
			continue
		}
		if len(batch.items) == 0 {
			subscription.gate.Unlock()
			continue
		}
		items := itemsForConnection(batch.items, subscription.ref.Generation)
		var deliveryErr error
		switch subscription.phase {
		case eventSubscriptionSyncing:
			if !subscription.appendPending(nil, items) {
				subscription.active = false
				subscription.pending = nil
				subscription.pendingBytes = 0
				subscription.softOverflow = true
				resyncSubs = append(resyncSubs, subscription)
			}
		case eventSubscriptionLive:
			if !subscription.connection.ApplyStateBatch(nil, items) {
				subscription.active = false
				resyncSubs = append(resyncSubs, subscription)
				resyncTargets = append(resyncTargets, eventResyncTarget{
					connection: subscription.connection,
					syncID:     subscription.syncID,
					reason:     "slow_consumer",
				})
			}
		default:
			deliveryErr = ErrInvalidEventBus
		}
		subscription.gate.Unlock()
		if deliveryErr != nil {
			return nil, deliveryErr
		}
	}

	for _, subscription := range resyncSubs {
		b.remove(subscription)
	}
	return resyncTargets, nil
}

// itemsForConnection returns a slice carrying generation for each pre-encoded
// item while sharing the immutable frame byte buffers across a user's devices.
func itemsForConnection(template []StateQueueItem, generation uint64) []StateQueueItem {
	if len(template) == 0 {
		return nil
	}
	items := make([]StateQueueItem, len(template))
	copy(items, template)
	for i := range items {
		items[i].ConnectionGeneration = generation
	}
	return items
}

// liveItems creates bounded recipient queue items and filters normal state
// events against the same immutable visibility resolver used by snapshots and
// replay. oversized reports connection backpressure without allocating beyond
// the fixed state queue budget.
func (b *EventBus) liveItems(ref ControlConnectionRef, version *StateVersion, events []StateEvent) ([]StateQueueItem, bool, error) {
	items := make([]StateQueueItem, 0, min(len(events), MaxWebSocketStateItems))
	totalBytes := 0
	checkpoint := version.Checkpoint()
	for _, event := range events {
		if !eventVisibleTo(ref.UserID, event, version, b.visibility) {
			continue
		}
		cursorEpoch := cursorEpochForEvent(event, ref.UserID, version)
		cursor, err := b.signer.Issue(ref.UserID, Checkpoint{StreamEpoch: checkpoint.StreamEpoch, GEID: event.GEID}, cursorEpoch)
		if err != nil {
			return nil, false, err
		}
		frame, err := encodeEventForRecipient(event, ref.UserID, version, cursor)
		if err != nil {
			return nil, false, err
		}
		if len(items)+1 > MaxWebSocketStateItems || totalBytes+len(frame) > MaxWebSocketStateBytes {
			return nil, true, nil
		}
		policy := StateDeliveryVisibleAfter
		switch event.DeliveryPolicy {
		case StateDeliveryVisibleBefore:
			policy = StateDeliveryVisibleBefore
		case StateDeliveryUserTargeted:
			policy = StateDeliveryUserTargeted
		}
		items = append(items, StateQueueItem{
			Frame:                 frame,
			Scope:                 event.Scope,
			GEID:                  event.GEID,
			Policy:                policy,
			RecipientUserID:       ref.UserID,
			ConnectionGeneration:  ref.Generation,
			CursorVisibilityEpoch: cursorEpoch,
		})
		totalBytes += len(frame)
	}
	return items, false, nil
}

// cursorEpochForEvent returns the persisted proof epoch for one recipient.
func cursorEpochForEvent(event StateEvent, userID int64, version *StateVersion) uint64 {
	if event.HasCursorVisibilityEpoch {
		return event.CursorVisibilityEpoch
	}
	index := sort.Search(len(event.cursorVisibilityEpochs), func(index int) bool {
		return event.cursorVisibilityEpochs[index].userID >= userID
	})
	if index < len(event.cursorVisibilityEpochs) && event.cursorVisibilityEpochs[index].userID == userID {
		return event.cursorVisibilityEpochs[index].epoch
	}
	return version.VisibilityEpoch(userID)
}

// appendPending prunes revoked private scopes and retains live items published
// while replay is being encoded.
func (s *eventSubscription) appendPending(revoked []Scope, items []StateQueueItem) bool {
	if s == nil || !s.active || s.phase != eventSubscriptionSyncing {
		return false
	}
	s.pending = pruneStateQueueItems(s.pending, revoked)
	s.pendingBytes = stateQueueItemBytes(s.pending)
	itemCount := len(s.pending)
	totalBytes := s.pendingBytes
	for _, item := range items {
		if len(item.Frame) == 0 {
			return false
		}
		itemCount++
		totalBytes += len(item.Frame)
		if itemCount > MaxWebSocketStateItems || totalBytes > MaxWebSocketStateBytes {
			return false
		}
	}
	s.pending = append(s.pending, cloneStateQueueItems(items)...)
	s.pendingBytes = totalBytes
	return true
}

// snapshotSubscriptions returns a stable, byte-sorted set without retaining
// the registry mutex while publication acquires connection delivery gates.
func (b *EventBus) snapshotSubscriptions() []*eventSubscription {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	subscriptions := make([]*eventSubscription, 0, len(b.subscriptions))
	for _, subscription := range b.subscriptions {
		subscriptions = append(subscriptions, subscription)
	}
	sortSubscriptions(subscriptions)
	return subscriptions
}

// snapshotAndClose atomically closes admission and detaches the registry.
func (b *EventBus) snapshotAndClose() []*eventSubscription {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	subscriptions := make([]*eventSubscription, 0, len(b.subscriptions))
	for _, subscription := range b.subscriptions {
		subscriptions = append(subscriptions, subscription)
	}
	b.subscriptions = make(map[ControlConnectionRef]*eventSubscription)
	sortSubscriptions(subscriptions)
	return subscriptions
}

// remove deletes subscription only when the registry still holds that exact
// attempt, so stale abort and resync work cannot remove a replacement.
func (b *EventBus) remove(subscription *eventSubscription) {
	if b == nil || subscription == nil {
		return
	}
	b.mu.Lock()
	if b.subscriptions[subscription.ref] == subscription {
		delete(b.subscriptions, subscription.ref)
	}
	b.mu.Unlock()
}

// sortSubscriptions establishes the global connection-gate acquisition order.
func sortSubscriptions(subscriptions []*eventSubscription) {
	sort.Slice(subscriptions, func(i, j int) bool {
		left := subscriptions[i].ref
		right := subscriptions[j].ref
		if order := bytes.Compare(left.ControlConnectionID[:], right.ControlConnectionID[:]); order != 0 {
			return order < 0
		}
		if left.Generation != right.Generation {
			return left.Generation < right.Generation
		}
		return left.UserID < right.UserID
	})
}

// stateItemBatchWithinLimits validates one all-or-nothing state queue append.
func stateItemBatchWithinLimits(items []StateQueueItem) bool {
	if len(items) == 0 || len(items) > MaxWebSocketStateItems {
		return false
	}
	totalBytes := 0
	for _, item := range items {
		if len(item.Frame) == 0 || len(item.Frame) > MaxWebSocketStateBytes {
			return false
		}
		totalBytes += len(item.Frame)
		if totalBytes > MaxWebSocketStateBytes {
			return false
		}
	}
	return true
}

// controlQueueItems converts replay and sync.complete frames into unscoped
// control items that a later scope revoke must not prune.
func controlQueueItems(frames [][]byte, ref ControlConnectionRef, visibilityEpoch uint64) []StateQueueItem {
	items := make([]StateQueueItem, len(frames))
	for index, frame := range frames {
		items[index] = StateQueueItem{
			Frame:                 frame,
			Policy:                StateDeliveryControl,
			RecipientUserID:       ref.UserID,
			ConnectionGeneration:  ref.Generation,
			CursorVisibilityEpoch: visibilityEpoch,
		}
	}
	return items
}

// cloneStateQueueItems gives queue owners independent frame storage.
func cloneStateQueueItems(items []StateQueueItem) []StateQueueItem {
	cloned := make([]StateQueueItem, len(items))
	for index, item := range items {
		cloned[index] = item
		cloned[index].Frame = append([]byte(nil), item.Frame...)
	}
	return cloned
}

// pruneStateQueueItems removes unclaimed ordinary payload for revoked scopes.
func pruneStateQueueItems(items []StateQueueItem, revoked []Scope) []StateQueueItem {
	if len(items) == 0 || len(revoked) == 0 {
		return items
	}
	revokedSet := scopesToSet(revoked)
	kept := items[:0]
	for _, item := range items {
		if item.Policy == StateDeliveryVisibleAfter {
			if _, remove := revokedSet[item.Scope]; remove {
				continue
			}
		}
		kept = append(kept, item)
	}
	return kept
}

// stateQueueItemBytes totals the retained wire bytes in items.
func stateQueueItemBytes(items []StateQueueItem) int {
	total := 0
	for _, item := range items {
		total += len(item.Frame)
	}
	return total
}
