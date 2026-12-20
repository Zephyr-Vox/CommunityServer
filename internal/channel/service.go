package channel

import (
	"context"
	"encoding/json"
	"errors"

	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/rbac"
	"zephyr.vox/server/ce/internal/rbac/scope"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

const (
	maxGroups                   = 256
	maxChannels                 = 2048
	maxTemporaryChannels        = 512
	maxTemporaryChannelsCreator = 5
	maxAccessEntries            = 1024
	defaultChannelCapacity      = 256
)

var (
	// ErrRealtimeUnavailable is returned before server assembly has installed
	// the state command dependencies needed to atomically mutate and publish.
	ErrRealtimeUnavailable = errors.New("channel: realtime command runtime unavailable")
	// ErrPermissionRequired is returned when the actor no longer has the
	// required scoped permission at command dequeue.
	ErrPermissionRequired = errors.New("channel: scoped permission required")
	// ErrParentNotFound is returned when a requested parent group does not
	// exist or is currently not visible to the actor.
	ErrParentNotFound = errors.New("channel: parent group not found")
	// ErrTemporaryMode is returned when a temporary create is not for a voice
	// channel.
	ErrTemporaryMode = errors.New("channel: temporary channel must use voice mode")
	// ErrResourceLimit is returned when a fixed v1 group or channel cap is
	// reached within the sequenced transaction.
	ErrResourceLimit = errors.New("channel: resource limit reached")
	// ErrTargetNotFound hides a missing or inaccessible group/channel from a
	// non-owner caller.
	ErrTargetNotFound = errors.New("channel: target not found")
	// ErrPreconditionFailed is returned when an exact entity ETag does not match
	// the version revalidated in the sequencer.
	ErrPreconditionFailed = errors.New("channel: precondition failed")
	// ErrGroupNotEmpty is returned when a group delete would violate its
	// restrict-on-children lifecycle rule.
	ErrGroupNotEmpty = errors.New("channel: group is not empty")
	// ErrInvalidChannelState is returned when a channel update violates a
	// runtime-sensitive resource invariant.
	ErrInvalidChannelState = errors.New("channel: invalid channel state")
	// ErrChannelActive is returned when deletion would orphan a runtime voice
	// authority before the channel teardown lifecycle is complete.
	ErrChannelActive = errors.New("channel: channel has active voice authority")
	// ErrParentAccessRequired is returned when a channel ACL grant into a
	// private parent would leave its principal unable to see that parent.
	ErrParentAccessRequired = errors.New("channel: private parent access required")
	// ErrAccessPrincipalNotFound is returned when an ACL request names a user or
	// role absent from the immutable command state.
	ErrAccessPrincipalNotFound = errors.New("channel: access principal not found")
	// ErrInvalidAccessPrincipal is returned when an ACL principal does not have
	// exactly one valid user or role identity.
	ErrInvalidAccessPrincipal = errors.New("channel: invalid access principal")
)

// PrincipalMutations supplies the authenticated principal write barrier. The
// service holds the actor's barrier from command dequeue through publication.
type PrincipalMutations interface {
	LockMutation(userIDs ...int64) func()
}

// MutationGate serializes persistent writes with their following StateStore
// publication across all application domains.
type MutationGate interface {
	Acquire(context.Context) (func(), error)
}

// Service owns the first channel control-plane slice. It is safe for concurrent
// use after server assembly installs its immutable state and sequencer runtime.
type Service struct {
	stores             *store.Stores
	principals         PrincipalMutations
	gate               MutationGate
	state              *realtime.StateStore
	sequencer          *realtime.PostCommitSequencer
	authorizer         *scope.Authorizer
	visibility         *realtime.VisibilityResolver
	scheduler          *realtime.DeadlineScheduler
	durable            *realtime.DurableIdempotency
	voiceManager       *protocol.Manager
	connections        *realtime.ConnectionCoordinator
	voiceEndpoint      realtime.VoiceEndpoint
	voiceEncrypted     bool
	voiceCreateLimiter *voiceCreateLimiter
	voiceNow           func() int64
}

// CreateGroupInput contains validated group fields for a creation command.
type CreateGroupInput struct {
	Name       string
	Position   int64
	Visibility string
}

// CreateChannelInput contains validated channel fields for a creation command.
type CreateChannelInput struct {
	GroupID    *int64
	Name       string
	Mode       string
	Temporary  bool
	Visibility string
	Capacity   int64
	Position   int64
	Pinned     bool
}

// UpdateGroupInput contains the optional mutable fields of a group PATCH.
type UpdateGroupInput struct {
	Name       *string
	Position   *int64
	Visibility *string
}

// UpdateChannelInput contains the optional mutable fields of a channel PATCH.
// GroupIDSet permits an explicit nil GroupID to remove the parent relationship.
type UpdateChannelInput struct {
	GroupIDSet bool
	GroupID    *int64
	Name       *string
	Visibility *string
	Capacity   *int64
	Position   *int64
	Pinned     *bool
}

// AccessPrincipalInput identifies exactly one user or role to receive an ACL
// entry. UserID and RoleKey are mutually exclusive according to Type.
type AccessPrincipalInput struct {
	Type    string
	UserID  *int64
	RoleKey *string
}

// ChannelAccessInput supplies one channel ACL principal and an optional atomic
// grant of that same principal to the channel's parent group.
type ChannelAccessInput struct {
	Principal   AccessPrincipalInput
	GrantParent bool
}

// AccessMutation is the completed response state for one ACL POST. Created is
// false only for a fully duplicate request.
type AccessMutation struct {
	Entry   realtime.AccessEntry
	ETag    string
	Created bool
	State   StateCommand
}

// NewService builds a channel service over the persistent stores and principal
// barriers. Call SetStateCommandRuntime and SetStateMutationGate before use.
func NewService(stores *store.Stores, principals PrincipalMutations) *Service {
	return &Service{
		stores:             stores,
		principals:         principals,
		authorizer:         scope.NewAuthorizer(),
		visibility:         realtime.NewVisibilityResolver(),
		voiceCreateLimiter: newVoiceCreateLimiter(),
	}
}

// SetStateCommandRuntime installs the process-owned immutable StateStore and
// sequencer. Server construction calls it before routes can accept requests.
func (s *Service) SetStateCommandRuntime(state *realtime.StateStore, sequencer *realtime.PostCommitSequencer) {
	s.state = state
	s.sequencer = sequencer
}

// SetStateMutationGate installs the shared persistent mutation gate.
func (s *Service) SetStateMutationGate(gate MutationGate) {
	s.gate = gate
}

// SetDurableIdempotency installs the restart-safe HTTP command store used by
// the assembled server. Direct service callers remain outside the HTTP retry
// contract unless they attach a validated HTTPMutationCommand to their context.
func (s *Service) SetDurableIdempotency(durable *realtime.DurableIdempotency) {
	s.durable = durable
}

// SetDeadlineScheduler installs the server-owned runtime deadline scheduler.
func (s *Service) SetDeadlineScheduler(scheduler *realtime.DeadlineScheduler) {
	s.scheduler = scheduler
}

// SetVoiceRuntime installs the process-owned voice manager, connection
// coordinator, and negotiated UDP voice endpoint used by voice signaling.
func (s *Service) SetVoiceRuntime(manager *protocol.Manager, connections *realtime.ConnectionCoordinator, endpoint realtime.VoiceEndpoint, encrypted bool) {
	s.voiceManager = manager
	s.connections = connections
	s.voiceEndpoint = endpoint
	s.voiceEncrypted = encrypted
}

// SetVoiceClock installs a millisecond clock for deterministic voice lifecycle
// tests. Production assembly leaves it unset and uses wall clock time.
func (s *Service) SetVoiceClock(now func() int64) {
	s.voiceNow = now
}

// StateCommand identifies the command metadata for one sequenced channel mutation.
type StateCommand struct {
	CommandID int64
	Replay    *realtime.DurableReplay
}

// PrepareHTTPMutation looks up a completed durable command before the caller
// enters this service's sequenced authorization and mutation path.
func (s *Service) PrepareHTTPMutation(ctx context.Context, command realtime.HTTPMutationCommand) (context.Context, realtime.DurableReplay, bool, error) {
	if s == nil || s.durable == nil {
		return nil, realtime.DurableReplay{}, false, ErrRealtimeUnavailable
	}
	replay, found, err := s.durable.Lookup(ctx, command.Identity, command.IdempotencyKey)
	if err != nil || found {
		return nil, replay, found, err
	}
	return realtime.WithHTTPMutationCommand(ctx, command), realtime.DurableReplay{}, false, nil
}

// mutationValue is the HTTP result retained while the sequencer publishes the
// exact candidate constructed in the transaction callback.
type mutationValue struct {
	group             realtime.SnapshotGroup
	channel           realtime.SnapshotChannel
	access            realtime.AccessEntry
	etag              string
	created           bool
	temporarySchedule *realtime.ExpirySchedule
	noop              bool
}

// mutationResult combines one command-owned API result with its final
// publication checkpoint after the sequencer has made that publication visible.
type mutationResult struct {
	value mutationValue
	state StateCommand
}

// mutationCallback performs one rollbackable domain mutation against
// transaction-bound stores.
type mutationCallback func(context.Context, *store.Stores, *realtime.CommandExecution) (mutationValue, error)

// mutationResponse builds the successful HTTP result stored alongside a
// completed durable command.
type mutationResponse func(mutationValue) (int, any, store.IdempotencyHeaders)

type voiceGateKind uint8

const (
	voiceGateNone voiceGateKind = iota
	voiceGateChannel
	voiceGateGroup
	voiceGateChannelAccess
	voiceGateGroupAccess
	voiceGateUser
)

// voiceGateTarget identifies the narrow set of voice authorities that a
// channel or group mutation can revoke, avoiding server-wide audio stalls on
// unrelated edits.
type voiceGateTarget struct {
	kind     voiceGateKind
	id       int64
	accessID int64
	userID   int64
}

// acquireVoiceRelayGates locks only the voice relay gates of users whose active
// voice authority could be revoked by target. Because it runs inside the single
// sequencer worker, no concurrent join can enter target while this command runs.
func (s *Service) acquireVoiceRelayGates(target voiceGateTarget) func() {
	if s == nil || s.connections == nil || target.kind == voiceGateNone {
		return func() {}
	}
	version, err := s.currentVersion()
	if err != nil {
		return s.connections.AcquireCurrentVoiceRelayGates()
	}
	switch target.kind {
	case voiceGateChannelAccess:
		if entry, ok := findAccessEntry(version.ChannelAccess(target.id), target.accessID); ok && entry.UserID != nil && *entry.UserID > 0 {
			return s.connections.AcquireVoiceRelayGate(*entry.UserID)
		}
		return s.acquireChannelVoiceRelayGates(target.id)
	case voiceGateChannel:
		return s.acquireChannelVoiceRelayGates(target.id)
	case voiceGateGroupAccess:
		if entry, ok := findAccessEntry(version.GroupAccess(target.id), target.accessID); ok && entry.UserID != nil && *entry.UserID > 0 {
			return s.connections.AcquireVoiceRelayGate(*entry.UserID)
		}
		return s.acquireGroupVoiceRelayGates(target.id, version)
	case voiceGateGroup:
		return s.acquireGroupVoiceRelayGates(target.id, version)
	case voiceGateUser:
		return s.connections.AcquireVoiceRelayGate(target.userID)
	default:
		return func() {}
	}
}

// acquireChannelVoiceRelayGates locks the relay gates only for users currently
// bound to channelID.
func (s *Service) acquireChannelVoiceRelayGates(channelID int64) func() {
	authorities := s.connections.VoiceAuthorities()
	userIDs := make([]int64, 0)
	for _, authority := range authorities {
		if authority.ChannelID == channelID {
			userIDs = append(userIDs, authority.UserID)
		}
	}
	return s.connections.AcquireVoiceRelayGates(userIDs)
}

// acquireGroupVoiceRelayGates locks the relay gates only for users currently
// bound to voice channels inside groupID.
func (s *Service) acquireGroupVoiceRelayGates(groupID int64, version *realtime.StateVersion) func() {
	channelsInGroup := make(map[int64]struct{})
	for _, ch := range version.Channels() {
		if ch.GroupID != nil && *ch.GroupID == groupID {
			channelsInGroup[ch.ID] = struct{}{}
		}
	}
	if len(channelsInGroup) == 0 {
		return func() {}
	}
	authorities := s.connections.VoiceAuthorities()
	userIDs := make([]int64, 0)
	for _, authority := range authorities {
		if _, ok := channelsInGroup[authority.ChannelID]; ok {
			userIDs = append(userIDs, authority.UserID)
		}
	}
	return s.connections.AcquireVoiceRelayGates(userIDs)
}

// runMutation acquires the actor write barrier and global gate at dequeue
// without stalling voice relay gates for mutations that cannot revoke voice
// access.
func (s *Service) runMutation(ctx context.Context, actorID int64, response mutationResponse, mutate mutationCallback) (mutationResult, error) {
	return s.runMutationWithVoiceGate(ctx, actorID, voiceGateTarget{}, response, mutate)
}

// runMutationWithVoiceGate acquires the actor write barrier, global gate, and
// only the voice relay gates that target can revoke, holding them through
// publication.
func (s *Service) runMutationWithVoiceGate(ctx context.Context, actorID int64, gateTarget voiceGateTarget, response mutationResponse, mutate mutationCallback) (mutationResult, error) {
	if s == nil || s.stores == nil || s.principals == nil || s.gate == nil || s.state == nil || s.sequencer == nil || mutate == nil || actorID <= 0 {
		return mutationResult{}, ErrRealtimeUnavailable
	}
	res, err := realtime.RunDurableHTTPMutation(ctx, realtime.DurableHTTPMutationParams[mutationValue]{
		Sequencer:      s.sequencer,
		Stores:         s.stores,
		Durable:        s.durable,
		ActorID:        actorID,
		UnavailableErr: ErrRealtimeUnavailable,
		Acquire: func(commandCtx context.Context) (func(), error) {
			var unlock func()
			if gateTarget.userID > 0 && gateTarget.userID != actorID {
				unlock = s.principals.LockMutation(actorID, gateTarget.userID)
			} else {
				unlock = s.principals.LockMutation(actorID)
			}
			release, err := s.gate.Acquire(commandCtx)
			if err != nil {
				unlock()
				return nil, err
			}
			releaseRelay := s.acquireVoiceRelayGates(gateTarget)
			return func() {
				releaseRelay()
				release()
				unlock()
			}, nil
		},
		Response: response,
		Mutate: func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (realtime.DurableHTTPMutationOutcome[mutationValue], error) {
			value, err := mutate(commandCtx, txStores, execution)
			if err != nil {
				return realtime.DurableHTTPMutationOutcome[mutationValue]{}, err
			}
			return realtime.DurableHTTPMutationOutcome[mutationValue]{
				Value: value,
				Noop:  value.noop,
			}, nil
		},
	})
	if err != nil {
		return mutationResult{}, err
	}
	return mutationResult{
		value: res.Value,
		state: StateCommand{CommandID: res.CommandID, Replay: res.Replay},
	}, nil
}

// authorize applies one scope-aware decision from the supplied immutable state
// and denies banned users that reached this point after stale AuthN admission.
func (s *Service) authorize(ctx context.Context, actorID int64, target realtime.Scope, permission rbac.Permission, version *realtime.StateVersion) (scope.Decision, error) {
	user, exists := version.User(actorID)
	if !exists || user.Banned {
		return scope.Decision{}, ErrPermissionRequired
	}
	return s.authorizer.Decide(actorID, target, permission, version)
}

// authorizeGroupTarget reauthorizes a group command at its exact resource
// scope. It returns target-not-found before permission denial when a non-owner
// cannot see the group.
func (s *Service) authorizeGroupTarget(ctx context.Context, actorID, groupID int64, permission rbac.Permission, version *realtime.StateVersion) (realtime.Group, scope.Decision, error) {
	group, exists := version.Group(groupID)
	if !exists {
		return realtime.Group{}, scope.Decision{}, ErrTargetNotFound
	}
	decision, err := s.authorize(ctx, actorID, realtime.Scope{Type: "group", ID: groupID}, permission, version)
	if err != nil {
		return realtime.Group{}, scope.Decision{}, err
	}
	if !decision.Visible {
		return realtime.Group{}, scope.Decision{}, ErrTargetNotFound
	}
	return group, decision, nil
}

// authorizeChannelTarget reauthorizes a channel command at its exact resource
// scope. It returns target-not-found before permission denial when a non-owner
// cannot access the channel.
func (s *Service) authorizeChannelTarget(ctx context.Context, actorID, channelID int64, permission rbac.Permission, version *realtime.StateVersion) (realtime.Channel, scope.Decision, error) {
	channel, exists := version.Channel(channelID)
	if !exists {
		return realtime.Channel{}, scope.Decision{}, ErrTargetNotFound
	}
	decision, err := s.authorize(ctx, actorID, realtime.Scope{Type: "channel", ID: channelID}, permission, version)
	if err != nil {
		return realtime.Channel{}, scope.Decision{}, err
	}
	if !decision.Visible {
		return realtime.Channel{}, scope.Decision{}, ErrTargetNotFound
	}
	return channel, decision, nil
}

// entityETagMatches compares an exact strong entity ETag reconstructed from
// the version revalidated in a sequenced command.
func entityETagMatches(kind string, id, version int64, expected string) error {
	etag, err := realtime.NumericEntityETag(kind, id, version)
	if err != nil {
		return err
	}
	if expected != etag {
		return ErrPreconditionFailed
	}
	return nil
}

// currentVersion returns the current immutable state version while rejecting
// partially assembled or stopped service runtimes.
func (s *Service) currentVersion() (*realtime.StateVersion, error) {
	if s == nil || s.state == nil || s.visibility == nil || s.authorizer == nil {
		return nil, ErrRealtimeUnavailable
	}
	version := s.state.Current()
	if version == nil {
		return nil, ErrRealtimeUnavailable
	}
	return version, nil
}

// executionReserve reserves the candidate, canonical mutation events, voice
// access-loss revocations, and only the requested visibility-diff user IDs
// before transaction commit. Its caller is always inside one CommandExecution
// callback.
func (s *Service) executionReserve(execution *realtime.CommandExecution, candidate *realtime.StateCandidate, events []realtime.StateEventTemplate, visibilityUserIDs []int64) (realtime.PublicationResult, error) {
	voiceEvents, voiceCommit, err := s.PrepareVoiceAccessLoss(candidate)
	if err != nil {
		return realtime.PublicationResult{}, err
	}
	timerCleanup := s.temporaryExpiryCleanup(candidate.Base(), candidate.Version())
	var commitRuntime func() (func(), error)
	if voiceCommit != nil || timerCleanup != nil {
		commitRuntime = func() (func(), error) {
			var voiceCleanup func()
			if voiceCommit != nil {
				voiceCleanup, err = voiceCommit()
				if err != nil {
					return nil, err
				}
			}
			return func() {
				if timerCleanup != nil {
					timerCleanup()
				}
				if voiceCleanup != nil {
					voiceCleanup()
				}
			}, nil
		}
	}
	orderedEvents := make([]realtime.StateEventTemplate, 0, len(voiceEvents)+len(events))
	orderedEvents = append(orderedEvents, voiceEvents...)
	orderedEvents = append(orderedEvents, events...)
	return execution.Reserve(realtime.PublicationRequest{
		Candidate:         candidate,
		Events:            orderedEvents,
		VisibilityUserIDs: visibilityUserIDs,
		CommitRuntime:     commitRuntime,
	})
}

// allVersionUserIDs returns every persisted user ID from version for mutations
// that can alter group/channel visibility for multiple principals.
func allVersionUserIDs(version *realtime.StateVersion) []int64 {
	if version == nil {
		return nil
	}
	users := version.Users()
	userIDs := make([]int64, 0, len(users))
	for _, user := range users {
		userIDs = append(userIDs, user.ID)
	}
	return userIDs
}

// appendModerationUpdatedEvent adds one visible-before Protocol v2
// moderation.updated invalidation and flat targeted self.updated events when
// deleting a resource cascades at least one mute.
func appendModerationUpdatedEvent(events []realtime.StateEventTemplate, scope realtime.Scope, before *realtime.StateVersion, candidate *realtime.StateCandidate, visibleBeforeUserIDs []int64) ([]realtime.StateEventTemplate, error) {
	if before == nil || candidate == nil || candidate.Version() == nil {
		return nil, realtime.ErrInvalidPublication
	}
	affectedUsers := make(map[int64]struct{})
	var affectedOrder []int64
	for _, mute := range before.Mutes() {
		if mute.Scope != scope {
			continue
		}
		if _, seen := affectedUsers[mute.UserID]; !seen {
			affectedUsers[mute.UserID] = struct{}{}
			affectedOrder = append(affectedOrder, mute.UserID)
		}
	}
	if len(affectedOrder) == 0 {
		return events, nil
	}
	if err := candidate.IncrementModerationEpoch(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(struct {
		Scope           realtime.ScopeDTO `json:"scope"`
		ModerationEpoch uint64            `json:"moderation_epoch"`
	}{
		Scope:           realtime.ScopeToDTO(scope),
		ModerationEpoch: candidate.Version().ModerationEpoch(),
	})
	if err != nil {
		return nil, err
	}
	events = append(events, realtime.StateEventTemplate{
		EventType:            "moderation.updated",
		Scope:                scope,
		Data:                 data,
		DeliveryPolicy:       realtime.StateDeliveryVisibleBefore,
		VisibleBeforeUserIDs: append([]int64(nil), visibleBeforeUserIDs...),
	})
	for _, userID := range affectedOrder {
		if _, exists := candidate.Version().User(userID); !exists {
			continue
		}
		selfData, err := json.Marshal(realtime.SnapshotSelfFor(userID, candidate.Version()))
		if err != nil {
			return nil, err
		}
		events = append(events, realtime.StateEventTemplate{
			EventType:       "self.updated",
			Scope:           realtime.Scope{Type: "server"},
			Data:            selfData,
			DeliveryPolicy:  realtime.StateDeliveryUserTargeted,
			RecipientUserID: userID,
		})
	}
	return events, nil
}

// afterPositionCursor reports whether (pos, id) sorts strictly after
// (cursorPos, cursorID) in ascending (position, id) order.
func afterPositionCursor(pos, id, cursorPos, cursorID int64) bool {
	if pos != cursorPos {
		return pos > cursorPos
	}
	return id > cursorID
}
