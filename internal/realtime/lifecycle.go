package realtime

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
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

	// DefaultPresenceGrace is the v1 abnormal-disconnect presence grace period
	// that prevents presence flickering and preserves dnd/afk/activity across
	// brief network drops.
	DefaultPresenceGrace = 10 * time.Second
)

// ControlConnectionPublisher couples ConnectionCoordinator transitions to the
// ordered StatePublication boundary without blocking WebSocket upgrades on
// Sequencer queues.
type ControlConnectionPublisher interface {
	Activate(context.Context, *ConnectionReservation, ConnectionTransport, int64) (ControlConnectionRef, AuthLease, error)
	OnSyncLive(ControlConnectionRef, *Presence)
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
// account and login-session state while its principal barrier is held.
type ConnectionLeaseValidator func(context.Context, ControlConnectionRef) (release func(), err error)

// RuntimeMutationAdmission serializes runtime-only publications with the
// persistent mutation bridge.
type RuntimeMutationAdmission interface {
	Acquire(context.Context) (func(), error)
}

type onlineIntent struct {
	presence Presence
	explicit bool
	seq      uint64
}

type presenceGraceEntry struct {
	gen   uint64
	timer *time.Timer
}

// ConnectionStatePublisher keeps runtime control-connection presence (with 10s
// abnormal-disconnect grace and cold-start initial_presence batching) and voice
// authority projections in one sequenced command stream.
type ConnectionStatePublisher struct {
	state           *StateStore
	sequencer       *PostCommitSequencer
	coordinator     *ConnectionCoordinator
	validateLease   ConnectionLeaseValidator
	mutationGate    RuntimeMutationAdmission
	voiceProjection VoiceAuthorityProjection
	presenceGrace   atomic.Int64

	rateMu        sync.Mutex
	rates         map[int64]presenceRateState
	graceTimers   map[int64]*presenceGraceEntry
	graceGen      uint64
	presenceSeq   map[int64]uint64
	onlinePending map[int64]onlineIntent
	onlineSignal  chan struct{}
	offlineDirty  map[int64]struct{}
	offlineSignal chan struct{}
	voicePending  map[int64][]voiceAuthorityTransition
	voiceOrder    []int64
	voiceSignal   chan struct{}
	offlineStop   chan struct{}
	onlineDone    chan struct{}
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
// application membership events and runtime timer bookkeeping.
type VoiceAuthorityProjection func(candidate *StateCandidate, previous, current *VoiceAuthority, reason string) ([]StateEventTemplate, func(), error)

// SetPresenceGrace overrides the abnormal-disconnect presence grace period.
// Zero disables grace so abnormal disconnects publish offline immediately.
func (p *ConnectionStatePublisher) SetPresenceGrace(grace time.Duration) {
	if p == nil {
		return
	}
	if grace < 0 {
		grace = 0
	}
	p.presenceGrace.Store(grace.Nanoseconds())
}

// SetConnectionLeaseValidator installs the application auth revalidation hook.
func (p *ConnectionStatePublisher) SetConnectionLeaseValidator(validator ConnectionLeaseValidator) {
	if p != nil {
		p.validateLease = validator
	}
}

// SetRuntimeMutationAdmission installs the process-wide runtime publication
// admission.
func (p *ConnectionStatePublisher) SetRuntimeMutationAdmission(admission RuntimeMutationAdmission) {
	if p != nil {
		p.mutationGate = admission
	}
}

// SetVoiceAuthorityProjection installs the application hook that extends the
// generic authority projection with channel membership lifecycle work.
func (p *ConnectionStatePublisher) SetVoiceAuthorityProjection(projection VoiceAuthorityProjection) {
	if p != nil {
		p.voiceProjection = projection
		p.coordinator.SetVoiceAuthorityProjection(projection)
	}
}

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
// StateStore, sequencer and coordinator.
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
		graceTimers:   make(map[int64]*presenceGraceEntry),
		presenceSeq:   make(map[int64]uint64),
		onlinePending: make(map[int64]onlineIntent),
		onlineSignal:  make(chan struct{}, 1),
		offlineDirty:  make(map[int64]struct{}),
		offlineSignal: make(chan struct{}, 1),
		voicePending:  make(map[int64][]voiceAuthorityTransition),
		voiceSignal:   make(chan struct{}, 1),
		offlineStop:   make(chan struct{}),
		onlineDone:    make(chan struct{}),
		offlineDone:   make(chan struct{}),
		voiceDone:     make(chan struct{}),
		workerCtx:     workerCtx,
		workerCancel:  workerCancel,
	}
	publisher.presenceGrace.Store(DefaultPresenceGrace.Nanoseconds())
	coordinator.SetCloseObserver(publisher.connectionClosed)
	coordinator.SetVoiceAuthorityObserver(publisher.voiceAuthorityChanged)
	go publisher.runOnlineBatches()
	go publisher.runOfflineBatches()
	go publisher.runVoiceBatches()
	return publisher, nil
}

// Close stops all background presence/voice batch producers and cancels any
// pending presence grace timers.
func (p *ConnectionStatePublisher) Close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		return ErrInvalidConnectionPublisher
	}
	p.offlineOnce.Do(func() {
		p.rateMu.Lock()
		for userID, entry := range p.graceTimers {
			if entry.timer != nil {
				entry.timer.Stop()
			}
			delete(p.graceTimers, userID)
		}
		p.rateMu.Unlock()
		close(p.offlineStop)
		p.workerCancel()
	})
	for _, done := range []<-chan struct{}{p.onlineDone, p.offlineDone, p.voiceDone} {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// cancelPresenceGraceLocked cancels userID's active presence grace timer.
// Caller must hold p.rateMu.
func (p *ConnectionStatePublisher) cancelPresenceGraceLocked(userID int64) {
	if entry, exists := p.graceTimers[userID]; exists {
		if entry.timer != nil {
			entry.timer.Stop()
		}
		delete(p.graceTimers, userID)
	}
}

// voiceAuthorityChanged records one coordinator voice transition into a
// per-user coalescing pending set and wakes runVoiceBatches.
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

// voiceCommand builds one no-op-safe ordered voice projection command.
// Protocol v1 emits channel.member.* strictly BEFORE voice.authority.updated.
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
			events := append(applicationEvents, authorityEvents...)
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

// voiceAuthorityEventTemplates creates the single unified Protocol v1
// voice.authority.updated event for any authority transition (joined, moved,
// detached, attached, left, detach_timeout, udp_timeout, replaced, revoked).
func voiceAuthorityEventTemplates(previous, current *VoiceAuthority, reason string) ([]StateEventTemplate, error) {
	if previous == nil && current == nil {
		return nil, nil
	}
	userID := currentUserID(previous, current)
	authority := snapshotVoiceAuthorityValue(current)
	authorityData, err := json.Marshal(struct {
		Authority              *SnapshotVoiceAuthority `json:"authority"`
		PreviousVoiceSessionID *string                 `json:"previous_voice_session_id"`
		Reason                 string                  `json:"reason"`
	}{
		Authority:              authority,
		PreviousVoiceSessionID: previousVoiceSessionIDPtr(previous),
		Reason:                 authorityReason(previous, current, reason),
	})
	if err != nil {
		return nil, err
	}
	return []StateEventTemplate{{
		EventType:       "voice.authority.updated",
		Scope:           Scope{Type: "server"},
		Data:            authorityData,
		DeliveryPolicy:  StateDeliveryUserTargeted,
		RecipientUserID: userID,
	}}, nil
}

// VoiceAuthorityEventTemplates exposes the canonical v1 authority event builder
// to channel and other application adapters.
func VoiceAuthorityEventTemplates(previous, current *VoiceAuthority, reason string) ([]StateEventTemplate, error) {
	return voiceAuthorityEventTemplates(previous, current, reason)
}

func previousVoiceSessionIDPtr(previous *VoiceAuthority) *string {
	if previous == nil {
		return nil
	}
	v := hex.EncodeToString(previous.VoiceSessionID[:])
	return &v
}

// VoiceRevocationReason maps any Protocol v2 voice lifecycle reason string to
// its 1:1 UDP ZVX2 0x05 REVOCATION enum byte.
func VoiceRevocationReason(reason string) protocol.RevocationReason {
	switch authorityReason(nil, nil, reason) {
	case "replaced":
		return protocol.RevocationReplaced
	case "left":
		return protocol.RevocationLeft
	case "channel_deleted":
		return protocol.RevocationChannelDeleted
	case "access_lost":
		return protocol.RevocationAccessLost
	case "kicked":
		return protocol.RevocationKicked
	case "banned":
		return protocol.RevocationBanned
	case "auth_revoked":
		return protocol.RevocationAuthRevoked
	case "expired":
		return protocol.RevocationExpired
	case "server_shutdown":
		return protocol.RevocationServerShutdown
	default:
		return protocol.RevocationAuthRevoked
	}
}

// authorityReason normalizes the reason carried by voice.authority.updated to
// the unified Protocol v2 vocabulary shared 1:1 with UDP ZVX2 REVOCATION.
func authorityReason(previous, current *VoiceAuthority, reason string) string {
	switch reason {
	case "joined", "moved", "attached", "detached",
		"replaced", "left", "channel_deleted", "access_lost",
		"kicked", "banned", "auth_revoked", "expired", "server_shutdown":
		return reason
	case "remote_account_unavailable":
		return "banned"
	case "logged_out", "refresh_reused", "password_changed", "password_reset", "account_deleted", "method_disabled":
		return "auth_revoked"
	case "":
		if previous != nil && current != nil && previous.VoiceSessionID != current.VoiceSessionID {
			return "replaced"
		}
		if previous == nil && current != nil {
			return "joined"
		}
		return "left"
	default:
		return "left"
	}
}

func currentUserID(previous, current *VoiceAuthority) int64 {
	if current != nil {
		return current.UserID
	}
	return previous.UserID
}

// Activate transitions an opening reservation to active directly without
// contending on the Sequencer write queue during WebSocket upgrade. It also
// cancels any pending abnormal-disconnect presence grace timer for the user.
func (p *ConnectionStatePublisher) Activate(_ context.Context, reservation *ConnectionReservation, transport ConnectionTransport, accessExpiresAt int64) (ControlConnectionRef, AuthLease, error) {
	if p == nil || reservation == nil || transport == nil || accessExpiresAt <= 0 {
		return ControlConnectionRef{}, AuthLease{}, ErrInvalidConnectionPublisher
	}
	ref, lease, err := reservation.Activate(transport, accessExpiresAt)
	if err != nil {
		return ControlConnectionRef{}, AuthLease{}, err
	}
	p.rateMu.Lock()
	p.cancelPresenceGraceLocked(ref.UserID)
	delete(p.offlineDirty, ref.UserID)
	p.rateMu.Unlock()
	return ref, lease, nil
}

// OnSyncLive is called when a control connection finishes sync.hello and enters
// Live. It queues a coalesced online transition so cold-start users honor
// initial_presence (including invisible with 0ms green-dot leak), while users
// reconnecting within the 10s presence grace period retain their existing
// presence/activity unless initial_presence explicitly overrides it.
func (p *ConnectionStatePublisher) OnSyncLive(ref ControlConnectionRef, initialPresence *Presence) {
	if p == nil || !validConnectionRef(ref) {
		return
	}
	intent := onlineIntent{presence: Presence{Status: "online"}}
	if initialPresence != nil && validClientPresence(initialPresence.Status, initialPresence.Activity) {
		intent.presence = clonePresence(*initialPresence)
		intent.explicit = true
	}
	p.rateMu.Lock()
	p.cancelPresenceGraceLocked(ref.UserID)
	delete(p.offlineDirty, ref.UserID)
	intent.seq = p.presenceSeq[ref.UserID]
	existing, hasExisting := p.onlinePending[ref.UserID]
	if !hasExisting || intent.explicit || !existing.explicit {
		p.onlinePending[ref.UserID] = intent
	}
	p.rateMu.Unlock()
	select {
	case p.onlineSignal <- struct{}{}:
	default:
	}
}

// Disconnect claims terminal close immediately.
func (p *ConnectionStatePublisher) Disconnect(ref ControlConnectionRef, statusCode int, reason string) bool {
	if p == nil {
		return false
	}
	return p.coordinator.BeginDisconnect(ref, statusCode, reason)
}

// DisconnectLoginSession removes every connection for one revoked login session.
func (p *ConnectionStatePublisher) DisconnectLoginSession(userID, loginSessionID int64, reason string) {
	if p == nil {
		return
	}
	p.coordinator.DisconnectLoginSession(userID, loginSessionID, reason)
}

// DisconnectUser removes every connection for one account-wide revocation.
func (p *ConnectionStatePublisher) DisconnectUser(userID int64, reason string) {
	if p == nil {
		return
	}
	p.coordinator.DisconnectUser(userID, reason)
}

// connectionClosed handles last-WS disconnect presence teardown: voluntary
// 1000 / revoked 4002 / shutdown 4005 closures go offline at 0ms, while
// abnormal disconnects arm the 10s presence grace timer.
func (p *ConnectionStatePublisher) connectionClosed(ref ControlConnectionRef, immediateOffline bool) {
	if p == nil || p.coordinator.UserActiveCount(ref.UserID) != 0 {
		return
	}
	grace := time.Duration(p.presenceGrace.Load())
	if immediateOffline || grace <= 0 {
		p.rateMu.Lock()
		p.cancelPresenceGraceLocked(ref.UserID)
		delete(p.onlinePending, ref.UserID)
		p.offlineDirty[ref.UserID] = struct{}{}
		p.rateMu.Unlock()
		select {
		case p.offlineSignal <- struct{}{}:
		default:
		}
		return
	}

	p.rateMu.Lock()
	select {
	case <-p.offlineStop:
		p.rateMu.Unlock()
		return
	default:
	}
	p.cancelPresenceGraceLocked(ref.UserID)
	p.graceGen++
	gen := p.graceGen
	userID := ref.UserID
	entry := &presenceGraceEntry{gen: gen}
	entry.timer = time.AfterFunc(grace, func() {
		p.expirePresenceGrace(userID, gen)
	})
	p.graceTimers[userID] = entry
	p.rateMu.Unlock()
}

func (p *ConnectionStatePublisher) expirePresenceGrace(userID int64, gen uint64) {
	p.rateMu.Lock()
	entry, exists := p.graceTimers[userID]
	if !exists || entry.gen != gen {
		p.rateMu.Unlock()
		return
	}
	delete(p.graceTimers, userID)
	if p.coordinator.UserActiveCount(userID) != 0 {
		p.rateMu.Unlock()
		return
	}
	p.offlineDirty[userID] = struct{}{}
	p.rateMu.Unlock()
	select {
	case p.offlineSignal <- struct{}{}:
	default:
	}
}

// SetPresence applies the user-global presence.set command for one active
// control connection.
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
	// Advance per-user presence sequence and cancel any queued initial_presence
	// coalesce so a delayed onlineCommand can never overwrite this newer explicit
	// presence.set command.
	p.rateMu.Lock()
	p.presenceSeq[ref.UserID]++
	delete(p.onlinePending, ref.UserID)
	p.cancelPresenceGraceLocked(ref.UserID)
	delete(p.offlineDirty, ref.UserID)
	p.rateMu.Unlock()
	completion, err := p.sequencer.Submit(ctx, PostCommitCommand{
		QueueBytes: 1,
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

// runOnlineBatches coalesces cold-start/initial_presence activations across
// reconnect storms into bounded control batches.
func (p *ConnectionStatePublisher) runOnlineBatches() {
	defer close(p.onlineDone)
	for {
		select {
		case <-p.onlineSignal:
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
			batch, hasMore := p.drainOnlinePending(MaxControlPlansPerItem)
			if len(batch) == 0 {
				break
			}
			commands := make([]PostCommitCommand, 0, len(batch))
			for userID, intent := range batch {
				commands = append(commands, p.onlineCommand(userID, intent))
			}
			_, err := p.sequencer.SubmitControlBatch(p.workerCtx, commands)
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrSequencerClosed) {
					return
				}
				p.sequencer.Fail(fmt.Errorf("control presence activation: %w", err))
				return
			}
			if !hasMore {
				break
			}
		}
	}
}

func (p *ConnectionStatePublisher) drainOnlinePending(limit int) (map[int64]onlineIntent, bool) {
	p.rateMu.Lock()
	defer p.rateMu.Unlock()
	if len(p.onlinePending) == 0 {
		return nil, false
	}
	batch := make(map[int64]onlineIntent, min(limit, len(p.onlinePending)))
	for userID, intent := range p.onlinePending {
		delete(p.onlinePending, userID)
		batch[userID] = intent
		if len(batch) >= limit {
			break
		}
	}
	return batch, len(p.onlinePending) > 0
}

func (p *ConnectionStatePublisher) onlineCommand(userID int64, intent onlineIntent) PostCommitCommand {
	return PostCommitCommand{
		QueueBytes: 1,
		Acquire:    p.acquireRuntimeMutation,
		Execute: func(_ context.Context, _ int64, execution *CommandExecution) (CommandOutput, error) {
			candidate, err := p.state.BuildRuntimeCandidate()
			if err != nil {
				return CommandOutput{}, err
			}
			if _, exists := candidate.Version().User(userID); exists && p.coordinator.UserActiveCount(userID) > 0 {
				p.rateMu.Lock()
				staleIntent := p.presenceSeq[userID] != intent.seq
				p.rateMu.Unlock()
				if staleIntent {
					if _, err := execution.Reserve(PublicationRequest{Candidate: candidate}); err != nil {
						return CommandOutput{}, err
					}
					return CommandOutput{}, execution.MarkRuntimeReady()
				}
				previous := candidate.Version().Presence(userID)
				next := previous
				if previous.Status == "offline" {
					next = intent.presence
				} else if intent.explicit {
					next = intent.presence
				}
				if !samePresence(previous, next) {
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

// runOfflineBatches drains dirty offline user IDs in batches of at most
// MaxControlPlansPerItem.
func (p *ConnectionStatePublisher) runOfflineBatches() {
	defer close(p.offlineDone)
	for {
		select {
		case <-p.offlineSignal:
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

// runVoiceBatches drains per-user pending voice authority transitions in order.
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

func validClientPresence(status string, activity *PresenceActivity) bool {
	if status != "online" && status != "dnd" && status != "afk" && status != "invisible" {
		return false
	}
	return validPresence(Presence{Status: status, Activity: activity})
}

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

func samePresence(left, right Presence) bool {
	if left.Status != right.Status {
		return false
	}
	if left.Activity == nil || right.Activity == nil {
		return left.Activity == right.Activity
	}
	return *left.Activity == *right.Activity
}

func clonePresenceActivity(activity *PresenceActivity) *PresenceActivity {
	if activity == nil {
		return nil
	}
	copy := *activity
	return &copy
}

var _ ControlConnectionPublisher = (*ConnectionStatePublisher)(nil)
