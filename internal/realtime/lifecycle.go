package realtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	// ErrInvalidConnectionPublisher is returned when runtime state publication
	// cannot be coordinated with a control connection lifecycle operation.
	ErrInvalidConnectionPublisher = errors.New("realtime: invalid connection state publisher")
	// ErrInvalidPresence is returned when presence.set uses an unsupported
	// client-settable status or activity shape.
	ErrInvalidPresence = errors.New("realtime: invalid presence")
	// ErrPresenceRateLimited is returned when the fixed user-global presence.set
	// budget is exhausted.
	ErrPresenceRateLimited = errors.New("realtime: presence rate limited")
	// ErrConnectionUnauthorized is returned when dequeue-time principal or
	// login-session revalidation rejects a previously admitted WS command.
	ErrConnectionUnauthorized = errors.New("realtime: connection unauthorized")
)

const (
	presenceSetRate  = 2.0
	presenceSetBurst = 4.0
)

// ControlConnectionPublisher couples ConnectionCoordinator transitions to the
// ordered StatePublication boundary. WebSocket handlers use this interface so
// connection.ready is never written before first-active presence is replayable.
type ControlConnectionPublisher interface {
	Activate(context.Context, *ConnectionReservation, ConnectionTransport, int64) (ControlConnectionRef, AuthLease, error)
	Disconnect(ControlConnectionRef, int, string) bool
	SetPresence(context.Context, ControlConnectionRef, string, *PresenceActivity) (PresenceSetResult, error)
}

// PresenceSetResult identifies one accepted presence command. Changed reports
// whether it allocated a state event; identical values are successful no-ops.
type PresenceSetResult struct {
	CommandID int64
	Changed   bool
}

// ConnectionLeaseValidator reauthorizes a queued command against the current
// account and login-session state while its principal barrier is held. It is
// optional only for focused transport tests; application assembly installs one
// before the WebSocket route becomes reachable.
type ConnectionLeaseValidator func(context.Context, ControlConnectionRef) (release func(), err error)

// RuntimeMutationAdmission serializes runtime-only publications with the
// persistent mutation bridge. Runtime commands acquire it before entering the
// sequencer so they never block the single writer behind a persistent command
// that already owns the admission.
type RuntimeMutationAdmission interface {
	Acquire(context.Context) (func(), error)
}

// ConnectionStatePublisher is the application-owned implementation that keeps
// runtime control-connection presence and the EventBus ring in one sequenced
// command stream.
type ConnectionStatePublisher struct {
	state           *StateStore
	sequencer       *PostCommitSequencer
	coordinator     *ConnectionCoordinator
	validateLease   ConnectionLeaseValidator
	mutationGate    RuntimeMutationAdmission
	voiceProjection VoiceAuthorityProjection

	rateMu        sync.Mutex
	rates         map[int64]presenceRateState
	offlineDirty  map[int64]struct{}
	offlineSignal chan struct{}
	voicePending  map[int64][]voiceAuthorityTransition
	voiceOrder    []int64
	voiceSignal   chan struct{}
	offlineStop   chan struct{}
	offlineDone   chan struct{}
	voiceDone     chan struct{}
	offlineOnce   sync.Once
	workerCtx     context.Context
	workerCancel  context.CancelFunc
}

type voiceAuthorityTransition struct {
	previous *VoiceAuthority
	current  *VoiceAuthority
	reason   string
}

// VoiceAuthorityProjection enriches coordinator-owned terminal teardown with
// application membership events and runtime timer bookkeeping. It runs while
// the voice command is building its candidate; the returned callback runs only
// after StatePublication has made that candidate visible.
type VoiceAuthorityProjection func(candidate *StateCandidate, previous, current *VoiceAuthority, reason string) ([]StateEventTemplate, func(), error)

// SetConnectionLeaseValidator installs the application auth revalidation hook.
// It must be configured before websocket admission; replacing it concurrently
// with command execution is unsupported.
func (p *ConnectionStatePublisher) SetConnectionLeaseValidator(validator ConnectionLeaseValidator) {
	if p != nil {
		p.validateLease = validator
	}
}

// SetRuntimeMutationAdmission installs the process-wide runtime publication
// admission. It must be configured before the WebSocket route is reachable.
func (p *ConnectionStatePublisher) SetRuntimeMutationAdmission(admission RuntimeMutationAdmission) {
	if p != nil {
		p.mutationGate = admission
	}
}

// SetVoiceAuthorityProjection installs the application hook that extends the
// generic authority projection with channel membership lifecycle work. It must
// be configured before the WebSocket route is reachable.
func (p *ConnectionStatePublisher) SetVoiceAuthorityProjection(projection VoiceAuthorityProjection) {
	if p != nil {
		p.voiceProjection = projection
		p.coordinator.SetVoiceAuthorityProjection(projection)
	}
}

// acquireRuntimeMutation returns a no-op release for focused transport tests.
func (p *ConnectionStatePublisher) acquireRuntimeMutation(ctx context.Context) (func(), error) {
	if p == nil || p.mutationGate == nil {
		return func() {}, nil
	}
	return p.mutationGate.Acquire(ctx)
}

type presenceRateState struct {
	tokens float64
	last   time.Time
}

// NewConnectionStatePublisher creates a lifecycle publisher over one live
// StateStore, sequencer and coordinator. All dependencies must belong to the
// same process epoch.
func NewConnectionStatePublisher(state *StateStore, sequencer *PostCommitSequencer, coordinator *ConnectionCoordinator) (*ConnectionStatePublisher, error) {
	if state == nil || sequencer == nil || coordinator == nil {
		return nil, ErrInvalidConnectionPublisher
	}
	workerCtx, workerCancel := context.WithCancel(context.Background())
	publisher := &ConnectionStatePublisher{
		state:         state,
		sequencer:     sequencer,
		coordinator:   coordinator,
		rates:         make(map[int64]presenceRateState),
		offlineDirty:  make(map[int64]struct{}),
		offlineSignal: make(chan struct{}, 1),
		voicePending:  make(map[int64][]voiceAuthorityTransition),
		voiceSignal:   make(chan struct{}, 1),
		offlineStop:   make(chan struct{}),
		offlineDone:   make(chan struct{}),
		voiceDone:     make(chan struct{}),
		workerCtx:     workerCtx,
		workerCancel:  workerCancel,
	}
	coordinator.SetCloseObserver(publisher.connectionClosed)
	coordinator.SetVoiceAuthorityObserver(publisher.voiceAuthorityChanged)
	go publisher.runOfflineBatches()
	go publisher.runVoiceBatches()
	return publisher, nil
}

// Close stops the offline batch producer and waits for it to finish its
// current bounded submission. It does not close the sequencer; the application
// owns that later shutdown stage.
func (p *ConnectionStatePublisher) Close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		return ErrInvalidConnectionPublisher
	}
	p.offlineOnce.Do(func() {
		close(p.offlineStop)
		p.workerCancel()
	})
	for _, done := range []<-chan struct{}{p.offlineDone, p.voiceDone} {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// voiceAuthorityChanged records one coordinator voice transition into a
// per-user coalescing pending set and wakes runVoiceBatches. Because memory is
// bounded by active users rather than a fixed-capacity channel, simultaneous
// teardowns across all 4,096 connections can never overflow and fail the server.
func (p *ConnectionStatePublisher) voiceAuthorityChanged(previous, current *VoiceAuthority, reason string) {
	if p == nil {
		return
	}
	userID := currentUserID(previous, current)
	if userID <= 0 {
		return
	}
	transition := voiceAuthorityTransition{previous: cloneVoiceAuthority(previous), current: cloneVoiceAuthority(current), reason: reason}
	p.rateMu.Lock()
	queue := p.voicePending[userID]
	if len(queue) == 0 {
		p.voiceOrder = append(p.voiceOrder, userID)
	}
	// Deduplicate identical back-to-back transitions and keep intermediate
	// per-user transitions bounded while preserving ordered nil->A->nil flows.
	if len(queue) == 0 || !sameVoiceTransition(queue[len(queue)-1], transition) {
		if len(queue) >= 4 {
			queue = append(queue[:1], queue[2:]...)
		}
		p.voicePending[userID] = append(queue, transition)
	}
	p.rateMu.Unlock()
	select {
	case p.voiceSignal <- struct{}{}:
	default:
	}
}

// sameVoiceTransition reports whether two queued voice authority transitions
// represent the exact same coordinator transition.
func sameVoiceTransition(left, right voiceAuthorityTransition) bool {
	if left.reason != right.reason {
		return false
	}
	sameAuthority := func(a, b *VoiceAuthority) bool {
		if a == nil || b == nil {
			return a == nil && b == nil
		}
		return *a == *b
	}
	return sameAuthority(left.previous, right.previous) && sameAuthority(left.current, right.current)
}

// voiceCommand builds one no-op-safe ordered voice projection command. It
// acquires runtime mutation admission inside Acquire (at sequencer dequeue) to
// preserve the process-wide sequencer -> MutationGate lock order.
func (p *ConnectionStatePublisher) voiceCommand(transition voiceAuthorityTransition) PostCommitCommand {
	previous, current, reason := transition.previous, transition.current, transition.reason
	return PostCommitCommand{
		QueueBytes: 1,
		Acquire:    p.acquireRuntimeMutation,
		Execute: func(_ context.Context, _ int64, execution *CommandExecution) (CommandOutput, error) {
			candidate, err := p.state.BuildRuntimeCandidate()
			if err != nil {
				return CommandOutput{}, err
			}
			changed, err := candidate.TransitionVoiceAuthority(previous, current)
			if err != nil {
				return CommandOutput{}, err
			}
			if !changed {
				if _, err := execution.Reserve(PublicationRequest{Candidate: candidate}); err != nil {
					return CommandOutput{}, err
				}
				if err := execution.MarkRuntimeReady(); err != nil {
					return CommandOutput{}, err
				}
				return CommandOutput{Value: false, AfterPublish: func(context.Context) error {
					p.coordinator.clearPendingVoiceAuthorityTombstone(previous)
					return nil
				}}, nil
			}
			var applicationEvents []StateEventTemplate
			var afterPublish func()
			if p.voiceProjection != nil {
				applicationEvents, afterPublish, err = p.voiceProjection(candidate, previous, current, reason)
				if err != nil {
					return CommandOutput{}, err
				}
			}
			authorityEvents, err := voiceAuthorityEventTemplates(previous, current, reason)
			if err != nil {
				return CommandOutput{}, err
			}
			events := append(authorityEvents, applicationEvents...)
			if _, err := execution.Reserve(PublicationRequest{Candidate: candidate, Events: events}); err != nil {
				return CommandOutput{}, err
			}
			if err := execution.MarkRuntimeReady(); err != nil {
				return CommandOutput{}, err
			}
			return CommandOutput{Value: true, AfterPublish: func(context.Context) error {
				if afterPublish != nil {
					afterPublish()
				}
				p.coordinator.clearPendingVoiceAuthorityTombstone(previous)
				return nil
			}}, nil
		},
	}
}

// voiceAuthorityEventTemplates creates the ordered lifecycle events for one
// authority transition. Account-wide teardown reuses this builder so its
// authority revoke is published before user.updated/user.deleted.
func voiceAuthorityEventTemplates(previous, current *VoiceAuthority, reason string) ([]StateEventTemplate, error) {
	if previous == nil && current == nil {
		return nil, nil
	}
	userID := currentUserID(previous, current)
	authority := snapshotVoiceAuthorityValue(current)
	authorityData, err := json.Marshal(struct {
		Authority              *SnapshotVoiceAuthority `json:"authority"`
		PreviousVoiceSessionID string                  `json:"previous_voice_session_id,omitempty"`
		Reason                 string                  `json:"reason,omitempty"`
	}{
		Authority:              authority,
		PreviousVoiceSessionID: previousVoiceSessionID(previous),
		Reason:                 authorityReason(previous, current, reason),
	})
	if err != nil {
		return nil, err
	}
	events := make([]StateEventTemplate, 0, 2)
	if previous != nil && current == nil {
		// Voluntary leave is represented solely by authority.updated(null). It
		// must not look like a transport revoke or UDP timeout to clients.
		if reason != "left" {
			lifecycleType := "voice.revoked"
			wireReason := voiceRevocationReason(reason)
			if wireReason == "udp_timeout" {
				lifecycleType = "voice.disconnected"
			}
			data, err := json.Marshal(struct {
				VoiceSessionID string `json:"voice_session_id"`
				ChannelID      string `json:"channel_id"`
				Reason         string `json:"reason"`
			}{VoiceSessionID: fmt.Sprintf("%x", previous.VoiceSessionID), ChannelID: fmt.Sprint(previous.ChannelID), Reason: wireReason})
			if err != nil {
				return nil, err
			}
			events = append(events, StateEventTemplate{EventType: lifecycleType, Scope: Scope{Type: "server"}, Data: data, DeliveryPolicy: StateDeliveryUserTargeted, RecipientUserID: userID})
		}
	} else if previous != nil && current != nil && previous.VoiceSessionID != current.VoiceSessionID {
		data, err := json.Marshal(struct {
			VoiceSessionID string `json:"voice_session_id"`
			ChannelID      string `json:"channel_id"`
			Reason         string `json:"reason"`
		}{VoiceSessionID: fmt.Sprintf("%x", previous.VoiceSessionID), ChannelID: fmt.Sprint(previous.ChannelID), Reason: "session_replaced"})
		if err != nil {
			return nil, err
		}
		events = append(events, StateEventTemplate{EventType: "voice.revoked", Scope: Scope{Type: "server"}, Data: data, DeliveryPolicy: StateDeliveryUserTargeted, RecipientUserID: userID})
	}
	events = append(events, StateEventTemplate{EventType: "voice.authority.updated", Scope: Scope{Type: "server"}, Data: authorityData, DeliveryPolicy: StateDeliveryUserTargeted, RecipientUserID: userID})
	return events, nil
}

// VoiceAuthorityEventTemplates exposes the canonical authority event builder
// to channel and other application adapters that commit the coordinator and
// immutable runtime projection in one StatePublication.
func VoiceAuthorityEventTemplates(previous, current *VoiceAuthority, reason string) ([]StateEventTemplate, error) {
	return voiceAuthorityEventTemplates(previous, current, reason)
}

// previousVoiceSessionID returns the prior session ID only for a real
// authority transition. The empty string keeps initial bind payloads compact.
func previousVoiceSessionID(previous *VoiceAuthority) string {
	if previous == nil {
		return ""
	}
	return fmt.Sprintf("%x", previous.VoiceSessionID)
}

// authorityReason normalizes the reason carried by voice.authority.updated.
func authorityReason(previous, current *VoiceAuthority, reason string) string {
	if reason != "" {
		if reason == "left" || reason == "channel_moved" || reason == "joined" || reason == "session_replaced" {
			return reason
		}
		return voiceRevocationReason(reason)
	}
	if previous != nil && current != nil && previous.VoiceSessionID != current.VoiceSessionID {
		return "session_replaced"
	}
	return ""
}

// voiceRevocationReason maps internal close reasons to the fixed wire vocabulary.
func voiceRevocationReason(reason string) string {
	switch reason {
	case "udp_timeout":
		return "udp_timeout"
	case "eof", "closed", "token expired":
		return "owner_ws_closed"
	case "logged_out", "refresh_reused", "password_changed", "password_reset":
		return "logged_out"
	case "kicked":
		return "kicked"
	case "banned":
		return "banned"
	case "account_deleted":
		return "account_deleted"
	case "channel_access_lost":
		return "channel_access_lost"
	case "channel_deleted":
		return "channel_deleted"
	default:
		return "owner_ws_closed"
	}
}

// currentUserID returns the shared user ID of a valid authority transition.
func currentUserID(previous, current *VoiceAuthority) int64 {
	if current != nil {
		return current.UserID
	}
	return previous.UserID
}

// Activate transitions an opening reservation to active within a runtime
// publication. The ready frame may be enqueued only after this returns, which
// makes the initial online presence visible in snapshots and the state ring.
func (p *ConnectionStatePublisher) Activate(ctx context.Context, reservation *ConnectionReservation, transport ConnectionTransport, accessExpiresAt int64) (ControlConnectionRef, AuthLease, error) {
	if p == nil || reservation == nil || transport == nil || accessExpiresAt <= 0 {
		return ControlConnectionRef{}, AuthLease{}, ErrInvalidConnectionPublisher
	}
	ref := reservation.Ref()
	if !validConnectionRef(ref) {
		return ControlConnectionRef{}, AuthLease{}, ErrInvalidConnection
	}
	var activatedRef ControlConnectionRef
	var activatedLease AuthLease
	_, err := p.sequencer.Submit(ctx, PostCommitCommand{
		QueueBytes: 1,
		Acquire:    p.acquireRuntimeMutation,
		Execute: func(_ context.Context, _ int64, execution *CommandExecution) (CommandOutput, error) {
			candidate, err := p.state.BuildRuntimeCandidate()
			if err != nil {
				return CommandOutput{}, err
			}
			firstActive := p.coordinator.UserActiveCount(ref.UserID) == 0
			previous := candidate.Version().Presence(ref.UserID)
			next := previous
			if firstActive {
				next = Presence{Status: "online"}
				if err := candidate.SetPresence(ref.UserID, next); err != nil {
					return CommandOutput{}, err
				}
			}
			events, err := presenceEventTemplates(ref.UserID, previous, next)
			if err != nil {
				return CommandOutput{}, err
			}
			if _, err := execution.Reserve(PublicationRequest{
				Candidate: candidate,
				Events:    events,
				CommitRuntime: func() (func(), error) {
					var activateErr error
					activatedRef, activatedLease, activateErr = reservation.Activate(transport, accessExpiresAt)
					if errors.Is(activateErr, ErrConnectionNotOpening) {
						// A concurrent logout/kick/ban revoked the opening
						// reservation before publication; mark as a cancellable
						// runtime race rather than failing the sequencer.
						return nil, fmt.Errorf("%w: %w", context.Canceled, activateErr)
					}
					return nil, activateErr
				},
			}); err != nil {
				return CommandOutput{}, err
			}
			if err := execution.MarkRuntimeReady(); err != nil {
				return CommandOutput{}, err
			}
			return CommandOutput{}, nil
		},
	})
	if err != nil {
		return ControlConnectionRef{}, AuthLease{}, err
	}
	return activatedRef, activatedLease, nil
}

// Disconnect claims terminal close immediately, then asynchronously publishes
// offline only when the user no longer has an active control connection. Socket
// teardown therefore cannot be blocked behind a slow state queue.
func (p *ConnectionStatePublisher) Disconnect(ref ControlConnectionRef, statusCode int, reason string) bool {
	if p == nil {
		return false
	}
	return p.coordinator.BeginDisconnect(ref, statusCode, reason)
}

// DisconnectLoginSession removes every connection for one revoked login
// session, then converges presence in the ordered runtime projection.
func (p *ConnectionStatePublisher) DisconnectLoginSession(userID, loginSessionID int64, reason string) {
	if p == nil {
		return
	}
	p.coordinator.DisconnectLoginSession(userID, loginSessionID, reason)
}

// DisconnectUser removes every connection for one account-wide revocation,
// then converges presence in the ordered runtime projection.
func (p *ConnectionStatePublisher) DisconnectUser(userID int64, reason string) {
	if p == nil {
		return
	}
	p.coordinator.DisconnectUser(userID, reason)
}

// connectionClosed observes one successful coordinator transition after its
// terminal socket work was queued. It marks userID dirty in a coalescing set
// when the user has zero active control connections so massive disconnect
// bursts can never overflow a fixed channel or crash the sequencer.
func (p *ConnectionStatePublisher) connectionClosed(ref ControlConnectionRef) {
	if p == nil || p.coordinator.UserActiveCount(ref.UserID) != 0 {
		return
	}
	p.rateMu.Lock()
	p.offlineDirty[ref.UserID] = struct{}{}
	p.rateMu.Unlock()
	select {
	case p.offlineSignal <- struct{}{}:
	default:
	}
}

// SetPresence applies the user-global presence.set command for one active
// control connection. Calls from different devices serialize through the same
// sequencer and use a shared 2/s burst-4 user budget.
func (p *ConnectionStatePublisher) SetPresence(ctx context.Context, ref ControlConnectionRef, status string, activity *PresenceActivity) (PresenceSetResult, error) {
	if p == nil || !validConnectionRef(ref) {
		return PresenceSetResult{}, ErrInvalidConnectionPublisher
	}
	if !validClientPresence(status, activity) {
		return PresenceSetResult{}, ErrInvalidPresence
	}
	if state, ok := p.coordinator.State(ref); !ok || state != ConnectionActive {
		return PresenceSetResult{}, ErrConnectionNotActive
	}
	if !p.allowPresence(ref.UserID, time.Now()) {
		return PresenceSetResult{}, ErrPresenceRateLimited
	}
	completion, err := p.sequencer.Submit(ctx, PostCommitCommand{
		QueueBytes: 1,
		// Acquire principal read barrier and MutationGate at dequeue (never
		// before Submit) to match persistent commands' lock order and prevent
		// AB-BA deadlocks against the single sequencer worker.
		Acquire: func(commandCtx context.Context) (func(), error) {
			leaseRelease := func() {}
			if p.validateLease != nil {
				var err error
				leaseRelease, err = p.validateLease(commandCtx, ref)
				if err != nil {
					return nil, err
				}
			}
			mutationRelease, err := p.acquireRuntimeMutation(commandCtx)
			if err != nil {
				leaseRelease()
				return nil, err
			}
			return func() {
				mutationRelease()
				leaseRelease()
			}, nil
		},
		Execute: func(_ context.Context, _ int64, execution *CommandExecution) (CommandOutput, error) {
			expectedLease, ok := p.coordinator.AuthLease(ref)
			if !ok || !p.coordinator.LeaseMatches(ref, expectedLease, time.Now().UnixMilli()) {
				return CommandOutput{}, ErrConnectionNotActive
			}
			candidate, err := p.state.BuildRuntimeCandidate()
			if err != nil {
				return CommandOutput{}, err
			}
			previous := candidate.Version().Presence(ref.UserID)
			next := Presence{Status: status, Activity: clonePresenceActivity(activity)}
			changed := !samePresence(previous, next)
			if err := candidate.SetPresence(ref.UserID, next); err != nil {
				return CommandOutput{}, err
			}
			events, err := presenceEventTemplates(ref.UserID, previous, next)
			if err != nil {
				return CommandOutput{}, err
			}
			if _, err := execution.Reserve(PublicationRequest{
				Candidate: candidate,
				Events:    events,
				CommitRuntime: func() (func(), error) {
					if !p.coordinator.LeaseMatches(ref, expectedLease, time.Now().UnixMilli()) {
						// Connection closed, expired, or renewed after dequeue;
						// treat as a cancellable race instead of a fatal error.
						return nil, fmt.Errorf("%w: %w", context.Canceled, ErrConnectionNotActive)
					}
					return nil, nil
				},
			}); err != nil {
				return CommandOutput{}, err
			}
			if err := execution.MarkRuntimeReady(); err != nil {
				return CommandOutput{}, err
			}
			return CommandOutput{Value: changed}, nil
		},
	})
	if err != nil {
		return PresenceSetResult{}, err
	}
	changed, _ := completion.Value.(bool)
	return PresenceSetResult{CommandID: completion.CommandID, Changed: changed}, nil
}

// runOfflineBatches drains dirty offline user IDs in batches of at most
// MaxControlPlansPerItem. Entries are removed from offlineDirty before
// submission so a concurrent reconnect-and-disconnect marks the user dirty
// again without losing the wakeup.
func (p *ConnectionStatePublisher) runOfflineBatches() {
	defer close(p.offlineDone)
	for {
		select {
		case <-p.offlineSignal:
		case <-p.offlineStop:
			return
		}
		// Briefly coalesce bursts arriving in the same millisecond.
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-timer.C:
		case <-p.offlineStop:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		}
		for {
			batchIDs, hasMore := p.drainOfflineDirty(MaxControlPlansPerItem)
			if len(batchIDs) == 0 {
				break
			}
			commands := make([]PostCommitCommand, 0, len(batchIDs))
			for _, userID := range batchIDs {
				commands = append(commands, p.offlineCommand(userID))
			}
			_, err := p.sequencer.SubmitControlBatch(p.workerCtx, commands)
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrSequencerClosed) {
					return
				}
				p.sequencer.Fail(fmt.Errorf("control presence teardown: %w", err))
				return
			}
			if !hasMore {
				break
			}
		}
	}
}

// drainOfflineDirty removes up to limit pending offline user IDs from
// offlineDirty and reports whether additional users remain queued.
func (p *ConnectionStatePublisher) drainOfflineDirty(limit int) ([]int64, bool) {
	p.rateMu.Lock()
	defer p.rateMu.Unlock()
	if len(p.offlineDirty) == 0 {
		return nil, false
	}
	batch := make([]int64, 0, min(limit, len(p.offlineDirty)))
	for userID := range p.offlineDirty {
		delete(p.offlineDirty, userID)
		batch = append(batch, userID)
		if len(batch) >= limit {
			break
		}
	}
	return batch, len(p.offlineDirty) > 0
}

// runVoiceBatches drains per-user pending voice authority transitions in order
// and submits at most MaxControlPlansPerItem per control item without a fixed
// channel cap that could overflow during mass disconnects.
func (p *ConnectionStatePublisher) runVoiceBatches() {
	defer close(p.voiceDone)
	for {
		select {
		case <-p.voiceSignal:
		case <-p.offlineStop:
			return
		}
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-timer.C:
		case <-p.offlineStop:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		}
		for {
			transitions, hasMore := p.drainVoicePending(MaxControlPlansPerItem)
			if len(transitions) == 0 {
				break
			}
			commands := make([]PostCommitCommand, 0, len(transitions))
			for _, transition := range transitions {
				commands = append(commands, p.voiceCommand(transition))
			}
			_, err := p.sequencer.SubmitControlBatch(p.workerCtx, commands)
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrSequencerClosed) {
					return
				}
				p.sequencer.Fail(fmt.Errorf("voice authority projection: %w", err))
				return
			}
			if !hasMore {
				break
			}
		}
	}
}

// drainVoicePending pops up to limit pending voice transitions while preserving
// per-user FIFO order and reporting whether more transitions remain queued.
func (p *ConnectionStatePublisher) drainVoicePending(limit int) ([]voiceAuthorityTransition, bool) {
	p.rateMu.Lock()
	defer p.rateMu.Unlock()
	if len(p.voiceOrder) == 0 {
		return nil, false
	}
	batch := make([]voiceAuthorityTransition, 0, min(limit, len(p.voiceOrder)))
	for len(batch) < limit && len(p.voiceOrder) > 0 {
		userID := p.voiceOrder[0]
		queue := p.voicePending[userID]
		if len(queue) == 0 {
			delete(p.voicePending, userID)
			p.voiceOrder = p.voiceOrder[1:]
			continue
		}
		take := min(limit-len(batch), len(queue))
		batch = append(batch, queue[:take]...)
		if take == len(queue) {
			delete(p.voicePending, userID)
			p.voiceOrder = p.voiceOrder[1:]
		} else {
			p.voicePending[userID] = append([]voiceAuthorityTransition(nil), queue[take:]...)
		}
	}
	if len(p.voiceOrder) == 0 {
		p.voiceOrder = nil
	}
	return batch, len(p.voiceOrder) > 0
}

// offlineCommand builds one bounded no-op-safe offline projection command.
func (p *ConnectionStatePublisher) offlineCommand(userID int64) PostCommitCommand {
	return PostCommitCommand{
		QueueBytes: 1,
		Acquire:    p.acquireRuntimeMutation,
		Execute: func(_ context.Context, _ int64, execution *CommandExecution) (CommandOutput, error) {
			candidate, err := p.state.BuildRuntimeCandidate()
			if err != nil {
				return CommandOutput{}, err
			}
			if _, exists := candidate.Version().User(userID); exists {
				previous := candidate.Version().Presence(userID)
				next := previous
				if p.coordinator.UserActiveCount(userID) == 0 {
					next = Presence{Status: "offline"}
					if err := candidate.SetPresence(userID, next); err != nil {
						return CommandOutput{}, err
					}
				}
				events, err := presenceEventTemplates(userID, previous, next)
				if err != nil {
					return CommandOutput{}, err
				}
				if _, err := execution.Reserve(PublicationRequest{Candidate: candidate, Events: events}); err != nil {
					return CommandOutput{}, err
				}
				return CommandOutput{}, execution.MarkRuntimeReady()
			}
			if _, err := execution.Reserve(PublicationRequest{Candidate: candidate}); err != nil {
				return CommandOutput{}, err
			}
			return CommandOutput{}, execution.MarkRuntimeReady()
		},
	}
}

// presenceEventTemplates creates one presence.updated event when presence
// changed. When the public projection seen by other users is unchanged (for
// example updating a private activity, changing activity while invisible, or
// going offline from invisible), delivery is restricted to the subject's own
// connections so other users cannot observe a timing side-channel.
func presenceEventTemplates(userID int64, previous, next Presence) ([]StateEventTemplate, error) {
	if samePresence(previous, next) {
		return nil, nil
	}
	data, err := json.Marshal(struct {
		UserID string `json:"user_id"`
	}{UserID: fmt.Sprint(userID)})
	if err != nil {
		return nil, err
	}
	template := StateEventTemplate{
		EventType:     "presence.updated",
		Scope:         Scope{Type: "server"},
		Data:          data,
		SubjectUserID: userID,
	}
	if publicPresenceEqual(previous, next) {
		template.DeliveryPolicy = StateDeliveryUserTargeted
		template.RecipientUserID = userID
	}
	return []StateEventTemplate{template}, nil
}

// publicPresenceEqual reports whether two presence values project identically
// for recipients other than the subject user.
func publicPresenceEqual(before, after Presence) bool {
	pubBefore := snapshotPresenceValue(0, 1, before)
	pubAfter := snapshotPresenceValue(0, 1, after)
	if pubBefore.Status != pubAfter.Status {
		return false
	}
	if pubBefore.Activity == nil || pubAfter.Activity == nil {
		return pubBefore.Activity == pubAfter.Activity
	}
	return *pubBefore.Activity == *pubAfter.Activity
}

// validClientPresence accepts user-settable states while reserving offline for
// server lifecycle aggregation.
func validClientPresence(status string, activity *PresenceActivity) bool {
	if status != "online" && status != "dnd" && status != "afk" && status != "invisible" {
		return false
	}
	return validPresence(Presence{Status: status, Activity: activity})
}

// allowPresence consumes one user-global token from the fixed presence budget.
func (p *ConnectionStatePublisher) allowPresence(userID int64, now time.Time) bool {
	p.rateMu.Lock()
	defer p.rateMu.Unlock()
	state, exists := p.rates[userID]
	if !exists {
		state = presenceRateState{tokens: presenceSetBurst, last: now}
	}
	if elapsed := now.Sub(state.last).Seconds(); elapsed > 0 {
		state.tokens = min(presenceSetBurst, state.tokens+elapsed*presenceSetRate)
		state.last = now
	}
	if state.tokens < 1 {
		p.rates[userID] = state
		return false
	}
	state.tokens--
	p.rates[userID] = state
	return true
}

// samePresence compares optional activities by value for idempotent commands.
func samePresence(left, right Presence) bool {
	if left.Status != right.Status {
		return false
	}
	if left.Activity == nil || right.Activity == nil {
		return left.Activity == right.Activity
	}
	return *left.Activity == *right.Activity
}

// clonePresenceActivity copies the optional untrusted command payload before it
// becomes part of an immutable candidate.
func clonePresenceActivity(activity *PresenceActivity) *PresenceActivity {
	if activity == nil {
		return nil
	}
	copy := *activity
	return &copy
}

var _ ControlConnectionPublisher = (*ConnectionStatePublisher)(nil)
