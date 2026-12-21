package realtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
)

const (
	// MaxStateRingEntries is the fixed maximum number of replayable state events
	// retained by one process.
	MaxStateRingEntries = 1024
	// MaxStateRingBytes is the fixed total encoded size of retained state events.
	MaxStateRingBytes = 16 << 20
	// MaxStateEventBytes is the fixed encoded size limit for one state event.
	MaxStateEventBytes = 192 << 10
	// MaxStateEventCursorBytes bounds an opaque cursor issued by CursorSigner.
	// Ring entries omit that recipient-specific field, so this space is reserved
	// before an event enters the ring.
	MaxStateEventCursorBytes      = 320
	stateEventCursorEnvelopeBytes = len(`,"server_id":"","cursor":""`) + 64
	maxStateEventRingBytes        = MaxStateEventBytes - MaxStateEventCursorBytes - stateEventCursorEnvelopeBytes
)

var (
	// ErrInvalidStateRingLimits is returned when a ring has no usable entry or
	// byte capacity.
	ErrInvalidStateRingLimits = errors.New("realtime: invalid state ring limits")
	// ErrInvalidStateEvent is returned when an event lacks a valid replayable
	// envelope shape.
	ErrInvalidStateEvent = errors.New("realtime: invalid state event")
	// ErrStateEventTooLarge is returned when an event exceeds the protocol's
	// fixed hard limit or cannot fit in the configured ring byte capacity.
	ErrStateEventTooLarge = errors.New("realtime: state event too large")
	// ErrStateRingSequence is returned when an append does not continue the
	// ring's strictly increasing GEID sequence.
	ErrStateRingSequence = errors.New("realtime: invalid state ring sequence")
)

// StateEventTemplate is the recipient-independent data from which
// StatePublication creates one replayable event. Data must be a valid JSON
// value; it intentionally excludes the per-recipient cursor.
type StateEventTemplate struct {
	EventType      string
	Scope          Scope
	CausationID    int64
	Data           json.RawMessage
	DeliveryPolicy StateDeliveryPolicy
	// VisibleBeforeUserIDs limits a visible-before tombstone to the users who
	// could access its scope in the publication's prior StateVersion.
	VisibleBeforeUserIDs     []int64
	RecipientUserID          int64
	SubjectUserID            int64
	CursorVisibilityEpoch    uint64
	HasCursorVisibilityEpoch bool
}

// NewUserStateEventTemplate builds a privacy-projected server-scoped user event
// template (`user.created` or `user.updated`) for `userID`.
func NewUserStateEventTemplate(eventType string, userID int64) (StateEventTemplate, error) {
	data, err := json.Marshal(struct {
		UserID string `json:"user_id"`
	}{UserID: strconv.FormatInt(userID, 10)})
	if err != nil {
		return StateEventTemplate{}, err
	}
	return StateEventTemplate{
		EventType:     eventType,
		Scope:         Scope{Type: "server"},
		Data:          data,
		SubjectUserID: userID,
	}, nil
}

// StateEvent is one immutable replayable event retained in the process-local
// state ring. Accessors return copies so callers cannot alter retained data.
type StateEvent struct {
	GEID                     uint64
	EventType                string
	Scope                    Scope
	CausationID              int64
	ServerTime               int64
	Data                     json.RawMessage
	DeliveryPolicy           StateDeliveryPolicy
	VisibleBeforeUserIDs     []int64
	RecipientUserID          int64
	SubjectUserID            int64
	CursorVisibilityEpoch    uint64
	HasCursorVisibilityEpoch bool
	cursorVisibilityEpochs   []cursorVisibilityEpoch
	subjectState             *eventSubjectState
	encoded                  []byte
}

type cursorVisibilityEpoch struct {
	userID int64
	epoch  uint64
}

type eventSubjectState struct {
	user           User
	presence       Presence
	serverRoleKeys []string
}

// Encoded returns the canonical recipient-independent replay item JSON bytes.
func (e StateEvent) Encoded() []byte {
	return append([]byte(nil), e.encoded...)
}

// EncodedWithCursor returns the final Protocol v2 live op:"event" 5-key frame
// carrying serverID and cursor.
func (e StateEvent) EncodedWithCursor(serverID, cursor string) ([]byte, error) {
	if !validServerID(serverID) || !validStateEventCursor(cursor) {
		return nil, ErrInvalidStateEvent
	}
	return e.EncodedWithDataAndCursor(serverID, e.Data, cursor)
}

// EncodedWithDataAndCursor serializes e for one live recipient using a
// privacy-projected payload, serverID, and cursor under the Protocol v2 5-key
// WSFrame envelope.
func (e StateEvent) EncodedWithDataAndCursor(serverID string, data json.RawMessage, cursor string) ([]byte, error) {
	if !validServerID(serverID) || !validStateEventCursor(cursor) || !json.Valid(data) {
		return nil, ErrInvalidStateEvent
	}
	scope := ScopeToDTO(e.Scope)
	encoded, err := encodeWSFrame("event", "", e.EventType, &WSFrameMeta{
		ServerID:    serverID,
		GEID:        strconv.FormatUint(e.GEID, 10),
		Cursor:      cursor,
		Scope:       &scope,
		CausationID: commandIDText(e.CausationID),
		TS:          e.ServerTime,
	}, data)
	if err != nil {
		return nil, fmt.Errorf("realtime: encode state event: %w", err)
	}
	if len(encoded) > MaxStateEventBytes {
		return nil, ErrStateEventTooLarge
	}
	return encoded, nil
}

// EncodedReplayItem serializes e as one cursor-free element inside
// sync.replay.body.events[] using a privacy-projected payload.
func (e StateEvent) EncodedReplayItem(data json.RawMessage) ([]byte, error) {
	if !json.Valid(data) {
		return nil, ErrInvalidStateEvent
	}
	scope := ScopeToDTO(e.Scope)
	encoded, err := json.Marshal(ReplayEventItem{
		Name: e.EventType,
		Meta: WSFrameMeta{
			GEID:        strconv.FormatUint(e.GEID, 10),
			Scope:       &scope,
			CausationID: commandIDText(e.CausationID),
			TS:          e.ServerTime,
		},
		Body: data,
	})
	if err != nil {
		return nil, fmt.Errorf("realtime: encode replay event: %w", err)
	}
	if len(encoded) > MaxStateEventBytes {
		return nil, ErrStateEventTooLarge
	}
	return encoded, nil
}

// Size returns the byte count used by e in the state ring.
func (e StateEvent) Size() int {
	return len(e.encoded)
}

// retainedSize returns the complete bounded ring footprint attributable to e.
func (e StateEvent) retainedSize() int {
	size := len(e.encoded) + len(e.cursorVisibilityEpochs)*16 + len(e.VisibleBeforeUserIDs)*8
	if e.subjectState != nil {
		size += 64 + len(e.subjectState.user.Username) + len(e.subjectState.user.Nickname)
		if e.subjectState.user.Avatar != nil {
			size += len(*e.subjectState.user.Avatar)
		}
		if e.subjectState.user.AvatarHash != nil {
			size += len(*e.subjectState.user.AvatarHash)
		}
		if activity := e.subjectState.presence.Activity; activity != nil {
			size += len(activity.Type) + len(activity.Name) + len(activity.Privacy)
		}
		size += len(e.subjectState.serverRoleKeys) * 16
		for _, key := range e.subjectState.serverRoleKeys {
			size += len(key)
		}
	}
	return size
}

// StateRing retains the newest contiguous replayable events within fixed entry
// and byte limits.
type StateRing struct {
	mu sync.RWMutex

	events    []StateEvent
	bytes     int
	highWater uint64
	maxEvents int
	maxBytes  int
}

// NewStateRing creates a state ring with the fixed limits.
func NewStateRing() *StateRing {
	ring, err := NewStateRingWithLimits(MaxStateRingEntries, MaxStateRingBytes)
	if err != nil {
		panic(err)
	}
	return ring
}

// NewStateRingWithLimits creates a ring with explicit limits for deterministic tests.
func NewStateRingWithLimits(maxEvents, maxBytes int) (*StateRing, error) {
	if maxEvents <= 0 || maxBytes <= 0 {
		return nil, ErrInvalidStateRingLimits
	}
	return &StateRing{maxEvents: maxEvents, maxBytes: maxBytes}, nil
}

// Append validates and atomically appends one contiguous event batch.
func (r *StateRing) Append(events []StateEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.appendLocked(events)
}

// ValidateAppend reports whether events could be appended to r at its current
// high-water mark without changing retention.
func (r *StateRing) ValidateAppend(events []StateEvent) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, err := r.validateAppendLocked(events)
	return err
}

// EventsAfter returns every retained event with GEID greater than geid and
// whether the complete interval from geid is still replayable.
func (r *StateRing) EventsAfter(geid uint64) ([]StateEvent, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if geid > r.highWater {
		return nil, false
	}
	if len(r.events) == 0 {
		return nil, geid == r.highWater
	}
	oldest := r.events[0].GEID
	if geid < oldest-1 {
		return nil, false
	}
	start := len(r.events)
	for i := range r.events {
		if r.events[i].GEID > geid {
			start = i
			break
		}
	}
	return cloneStateEvents(r.events[start:]), true
}

// Snapshot returns an immutable-copy view of all retained events and high-water.
func (r *StateRing) Snapshot() ([]StateEvent, uint64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return cloneStateEvents(r.events), r.highWater
}

// snapshotRefs returns shallow immutable event references for StatePublication.
func (r *StateRing) snapshotRefs() ([]StateEvent, uint64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]StateEvent(nil), r.events...), r.highWater
}

// HighWater returns the greatest GEID ever appended to r.
func (r *StateRing) HighWater() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.highWater
}

// Len returns the number of retained replayable events.
func (r *StateRing) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.events)
}

// Bytes returns the total retained encoded event size.
func (r *StateRing) Bytes() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.bytes
}

func (r *StateRing) appendLocked(events []StateEvent) error {
	prepared, err := r.validateAppendLocked(events)
	if err != nil {
		return err
	}
	for _, event := range prepared {
		r.events = append(r.events, event)
		r.bytes += event.retainedSize()
		r.highWater = event.GEID
		for len(r.events) > r.maxEvents || r.bytes > r.maxBytes {
			r.bytes -= r.events[0].retainedSize()
			r.events[0] = StateEvent{}
			r.events = r.events[1:]
		}
	}
	if len(r.events) == 0 {
		r.events = nil
	} else if cap(r.events) > r.maxEvents && cap(r.events)-len(r.events) >= r.maxEvents {
		r.events = append([]StateEvent(nil), r.events...)
	}
	return nil
}

func (r *StateRing) validateAppendLocked(events []StateEvent) ([]StateEvent, error) {
	prepared := make([]StateEvent, len(events))
	expected := r.highWater + 1
	for i, event := range events {
		if event.GEID != expected {
			return nil, ErrStateRingSequence
		}
		normalized, err := normalizeStateEvent(event)
		if err != nil {
			return nil, err
		}
		if len(normalized.encoded) > maxStateEventRingBytes || len(normalized.encoded) > r.maxBytes {
			return nil, ErrStateEventTooLarge
		}
		if normalized.retainedSize() > r.maxBytes {
			return nil, ErrStateEventTooLarge
		}
		prepared[i] = normalized
		expected++
	}
	return prepared, nil
}

func stateEventFromTemplate(template StateEventTemplate, geid uint64, serverTime int64) (StateEvent, error) {
	return normalizeStateEvent(StateEvent{
		GEID:                     geid,
		EventType:                template.EventType,
		Scope:                    template.Scope,
		CausationID:              template.CausationID,
		ServerTime:               serverTime,
		Data:                     append(json.RawMessage(nil), template.Data...),
		DeliveryPolicy:           template.DeliveryPolicy,
		VisibleBeforeUserIDs:     append([]int64(nil), template.VisibleBeforeUserIDs...),
		RecipientUserID:          template.RecipientUserID,
		SubjectUserID:            template.SubjectUserID,
		CursorVisibilityEpoch:    template.CursorVisibilityEpoch,
		HasCursorVisibilityEpoch: template.HasCursorVisibilityEpoch,
	})
}

func normalizeStateEvent(event StateEvent) (StateEvent, error) {
	if event.GEID == 0 || event.EventType == "" || !event.Scope.Valid() || event.CausationID < 0 {
		return StateEvent{}, ErrInvalidStateEvent
	}
	if event.DeliveryPolicy != 0 && event.DeliveryPolicy != StateDeliveryVisibleAfter && event.DeliveryPolicy != StateDeliveryVisibleBefore && event.DeliveryPolicy != StateDeliveryUserTargeted {
		return StateEvent{}, ErrInvalidStateEvent
	}
	if event.DeliveryPolicy == StateDeliveryVisibleBefore {
		if event.EventType != "group.deleted" && event.EventType != "channel.deleted" && event.EventType != "channel.member.left" && event.EventType != "moderation.updated" {
			return StateEvent{}, ErrInvalidStateEvent
		}
		for index, userID := range event.VisibleBeforeUserIDs {
			if userID <= 0 || (index != 0 && event.VisibleBeforeUserIDs[index-1] >= userID) {
				return StateEvent{}, ErrInvalidStateEvent
			}
		}
	} else if len(event.VisibleBeforeUserIDs) != 0 {
		return StateEvent{}, ErrInvalidStateEvent
	}
	if event.DeliveryPolicy == StateDeliveryUserTargeted && event.RecipientUserID <= 0 {
		return StateEvent{}, ErrInvalidStateEvent
	}
	if event.SubjectUserID < 0 {
		return StateEvent{}, ErrInvalidStateEvent
	}
	if event.Data == nil {
		event.Data = json.RawMessage("null")
	}
	if !json.Valid(event.Data) {
		return StateEvent{}, ErrInvalidStateEvent
	}
	event.Data = append(json.RawMessage(nil), event.Data...)
	encoded, err := event.EncodedReplayItem(event.Data)
	if err != nil {
		return StateEvent{}, err
	}
	event.encoded = encoded
	return event, nil
}

// validStateEventCursor accepts the base64url cursor grammar whose bounded
// encoded length was reserved when the cursor-free event entered the ring.
func validStateEventCursor(cursor string) bool {
	if cursor == "" || len(cursor) > MaxStateEventCursorBytes {
		return false
	}
	for _, character := range cursor {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || character == '-' || character == '_' {
			continue
		}
		return false
	}
	return true
}

// commandIDText omits causation for non-command runtime events.
func commandIDText(commandID int64) string {
	if commandID == 0 {
		return ""
	}
	return strconv.FormatInt(commandID, 10)
}

// cloneStateEvents copies event slices and their mutable JSON payloads.
func cloneStateEvents(events []StateEvent) []StateEvent {
	cloned := make([]StateEvent, len(events))
	for i, event := range events {
		cloned[i] = event
		cloned[i].Data = append(json.RawMessage(nil), event.Data...)
		cloned[i].VisibleBeforeUserIDs = append([]int64(nil), event.VisibleBeforeUserIDs...)
		cloned[i].cursorVisibilityEpochs = append([]cursorVisibilityEpoch(nil), event.cursorVisibilityEpochs...)
		if event.subjectState != nil {
			state := *event.subjectState
			state.user = cloneUser(state.user)
			state.presence = clonePresence(state.presence)
			state.serverRoleKeys = append([]string(nil), state.serverRoleKeys...)
			cloned[i].subjectState = &state
		}
		cloned[i].encoded = append([]byte(nil), event.encoded...)
	}
	return cloned
}
