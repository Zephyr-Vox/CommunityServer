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
	// state-lane budget and should soft-downgrade to sync.resync_required.
	ErrReplayTooLarge = errors.New("realtime: replay too large")
	// ErrVisibilityChangedDuringSync signals that the user's visible scope set
	// changed while replay was being encoded and requires a fresh snapshot.
	ErrVisibilityChangedDuringSync = errors.New("realtime: visibility changed during sync")
)

// StateDeliveryPolicy controls final queue handling for one ordered WS frame.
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
	// StateDeliveryResponse identifies a correlated command reply (op:"ok" or
	// op:"err") sharing the same FIFO lane as state events for strict causal
	// ordering while using reserved response budget and never being pruned by
	// resync ClearStateLane.
	StateDeliveryResponse
)

// StateQueueItem is one immutable connection-local delivery unit on the
// connection's ordered FIFO write lane.
type StateQueueItem struct {
	Frame                 []byte
	Scope                 Scope
	GEID                  uint64
	Policy                StateDeliveryPolicy
	RecipientUserID       int64
	ConnectionGeneration  uint64
	CursorVisibilityEpoch uint64
	OnWritten             func()
}

// StateSyncConnection is one exact control-connection generation's bounded
// ordered delivery sink. Implementations must never block or perform socket I/O
// inside EventBus callbacks.
type StateSyncConnection interface {
	// ControlRef returns the immutable connection identity for this sink.
	ControlRef() ControlConnectionRef
	// ApplyStateBatch prunes unclaimed visible-after items for revoked scopes,
	// then atomically admits items in slice order.
	ApplyStateBatch(revoked []Scope, items []StateQueueItem) bool
	// ClearStateLane empties unclaimed state/control frames without touching
	// reserved command replies, ping/pong, or terminal close lanes.
	ClearStateLane()
	// RequireResync transitions a Live connection into ResyncRequired for subGen
	// and enqueues op:"event" name:"sync.required".
	RequireResync(subGen uint64, reason string, jitterMS int, streamEpoch string)
	// DisconnectSlowConsumer requests this connection's terminal 4003 close when
	// the write pump itself is unavailable.
	DisconnectSlowConsumer()
}

type eventSubscriptionPhase uint8

const (
	eventSubscriptionSyncing eventSubscriptionPhase = iota + 1
	eventSubscriptionLive
)

type eventResyncTarget struct {
	connection  StateSyncConnection
	subGen      uint64
	reason      string
	jitterMS    int
	streamEpoch string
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
	subGen     uint64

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

// NewEventBus creates an empty process-local state delivery registry.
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

// beginSync registers connection in syncing state for subGen before
// StatePublication releases the capture lock.
func (b *EventBus) beginSync(connection StateSyncConnection, subGen uint64, version *StateVersion) (*eventSyncAttempt, error) {
	if b == nil || connection == nil || version == nil || subGen == 0 {
		return nil, ErrInvalidEventBus
	}
	ref := connection.ControlRef()
	if !validConnectionRef(ref) {
		return nil, ErrInvalidConnection
	}
	subscription := &eventSubscription{
		connection:      connection,
		ref:             ref,
		subGen:          subGen,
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

// completeSync atomically places replay frames, the sync.subscribe op:"ok"
// reply frame, and any post-capture live events in strict FIFO order on the
// connection's ordered write lane, then transitions the subscription to live.
func (b *EventBus) completeSync(attempt *eventSyncAttempt, replayFrames [][]byte, okReplyFrame []byte, onReplyWritten func()) error {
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
	statePart := controlQueueItems(replayFrames, subscription.ref, subscription.visibilityEpoch)
	if !stateItemBatchWithinLimits(append(append([]StateQueueItem(nil), statePart...), subscription.pending...)) {
		subscription.active = false
		subscription.pending = nil
		subscription.pendingBytes = 0
		subscription.gate.Unlock()
		b.remove(subscription)
		return ErrReplayTooLarge
	}
	combined := make([]StateQueueItem, 0, len(statePart)+1+len(subscription.pending))
	combined = append(combined, statePart...)
	if len(okReplyFrame) > 0 {
		combined = append(combined, StateQueueItem{
			Frame:                 append([]byte(nil), okReplyFrame...),
			Policy:                StateDeliveryResponse,
			RecipientUserID:       subscription.ref.UserID,
			ConnectionGeneration:  subscription.ref.Generation,
			CursorVisibilityEpoch: subscription.visibilityEpoch,
			OnWritten:             onReplyWritten,
		})
	}
	combined = append(combined, cloneStateQueueItems(subscription.pending)...)

	// Clear any leftover unclaimed state-lane frames from a previous sync
	// generation right before inserting the new handoff batch.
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

// abortSync removes an unfinished attempt.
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

// unsubscribe removes exactly ref's syncing or live subscription.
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

type userFanoutBatch struct {
	items     []StateQueueItem
	oversized bool
}

// fanout materializes one committed publication for every registered connection.
func (b *EventBus) fanout(version *StateVersion, events []StateEvent, visibilityChanges map[int64]VisibilityChange) ([]eventResyncTarget, error) {
	if b == nil || version == nil {
		return nil, ErrInvalidEventBus
	}
	streamEpoch := version.Checkpoint().StreamEpoch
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
					connection:  subscription.connection,
					subGen:      subscription.subGen,
					reason:      "visibility_changed",
					jitterMS:    jitterMS,
					streamEpoch: streamEpoch,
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
					connection:  subscription.connection,
					subGen:      subscription.subGen,
					reason:      "slow_consumer",
					streamEpoch: streamEpoch,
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
					connection:  subscription.connection,
					subGen:      subscription.subGen,
					reason:      "slow_consumer",
					streamEpoch: streamEpoch,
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

func (b *EventBus) liveItems(ref ControlConnectionRef, version *StateVersion, events []StateEvent) ([]StateQueueItem, bool, error) {
	items := make([]StateQueueItem, 0, min(len(events), MaxWebSocketStateItems))
	totalBytes := 0
	checkpoint := version.Checkpoint()
	serverID := b.signer.ServerID()
	for _, event := range events {
		if !eventVisibleTo(ref.UserID, event, version, b.visibility) {
			continue
		}
		cursorEpoch := cursorEpochForEvent(event, ref.UserID, version)
		cursor, err := b.signer.Issue(ref.UserID, Checkpoint{StreamEpoch: checkpoint.StreamEpoch, GEID: event.GEID}, cursorEpoch)
		if err != nil {
			return nil, false, err
		}
		frame, err := encodeEventForRecipient(serverID, event, ref.UserID, version, cursor)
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

func stateItemBatchWithinLimits(items []StateQueueItem) bool {
	if len(items) == 0 {
		return true
	}
	stateCount := 0
	stateBytes := 0
	for _, item := range items {
		if len(item.Frame) == 0 {
			return false
		}
		if item.Policy == StateDeliveryResponse {
			continue
		}
		if len(item.Frame) > MaxWebSocketStateBytes {
			return false
		}
		stateCount++
		stateBytes += len(item.Frame)
		if stateCount > MaxWebSocketStateItems || stateBytes > MaxWebSocketStateBytes {
			return false
		}
	}
	return true
}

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

func cloneStateQueueItems(items []StateQueueItem) []StateQueueItem {
	cloned := make([]StateQueueItem, len(items))
	for index, item := range items {
		cloned[index] = item
		cloned[index].Frame = append([]byte(nil), item.Frame...)
	}
	return cloned
}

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

func stateQueueItemBytes(items []StateQueueItem) int {
	total := 0
	for _, item := range items {
		total += len(item.Frame)
	}
	return total
}
