// Package moderation implements persistent, scope-aware moderation commands.
package moderation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/rbac"
	rbacscope "zephyr.vox/server/ce/internal/rbac/scope"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

const maxActiveMutes = 10_000

var (
	// ErrRealtimeUnavailable reports an incomplete process command runtime.
	ErrRealtimeUnavailable = errors.New("moderation: realtime command runtime unavailable")
	// ErrTargetNotFound hides a missing or inaccessible moderation scope.
	ErrTargetNotFound = errors.New("moderation: target not found")
	// ErrPermissionRequired reports a missing member.mute grant at the exact scope.
	ErrPermissionRequired = errors.New("moderation: member.mute permission required")
	// ErrRankProtected reports a self, owner, peer, or higher-rank mute target.
	ErrRankProtected = errors.New("moderation: mute target rank protected")
	// ErrPreconditionFailed reports a stale or absent strong mute ETag.
	ErrPreconditionFailed = errors.New("moderation: precondition failed")
	// ErrMuteExists reports an existing exact scope/user/kind mute.
	ErrMuteExists = errors.New("moderation: mute already exists")
	// ErrInvalidMute reports an invalid kind, scope, duration, or empty patch.
	ErrInvalidMute = errors.New("moderation: invalid mute")
	// ErrResourceLimit reports exhaustion of the fixed active mute hard cap.
	ErrResourceLimit = errors.New("moderation: active mute limit reached")
	// ErrStaleExpiry reports a timer that no longer matches runtime mute state.
	ErrStaleExpiry = errors.New("moderation: stale mute expiry")
)

// PrincipalMutations supplies the per-user mutation barrier used for actor and
// target identity changes while a moderation transaction publishes its state.
type PrincipalMutations interface {
	LockMutation(userIDs ...int64) func()
}

// MutationGate serializes persistent writes with their following publication.
type MutationGate interface {
	Acquire(context.Context) (func(), error)
}

// Scope identifies the exact server, group, or channel moderation target.
type Scope struct {
	Type string
	ID   *int64
}

// CreateInput contains one new mute's validated management fields. DurationMS
// is a relative positive duration in milliseconds (nil means permanent).
type CreateInput struct {
	Scope      Scope
	UserID     int64
	Kind       string
	DurationMS *int64
	Reason     string
}

// UpdateInput contains one mute PATCH. DurationMS and ClearExpiry are mutually
// exclusive: DurationMS sets expires_at = now + DurationMS, ClearExpiry
// converts a timed mute to permanent.
type UpdateInput struct {
	DurationMS  *int64
	ClearExpiry bool
	Reason      *string
}

// StateCommand identifies the command metadata for one sequenced mute mutation.
type StateCommand struct {
	CommandID int64
	Replay    *realtime.DurableReplay
}

// Service owns scope-aware moderation mutations and immutable read views.
type Service struct {
	stores     *store.Stores
	principals PrincipalMutations
	gate       MutationGate
	state      *realtime.StateStore
	sequencer  *realtime.PostCommitSequencer
	visibility *realtime.VisibilityResolver
	authorizer *rbacscope.Authorizer
	scheduler  *realtime.DeadlineScheduler
	durable    *realtime.DurableIdempotency
	voiceRelay *realtime.ConnectionCoordinator
}

// NewService creates a moderation service. Server assembly installs its command
// runtime and mutation gate before accepting requests.
func NewService(stores *store.Stores, principals PrincipalMutations) *Service {
	return &Service{
		stores:     stores,
		principals: principals,
		visibility: realtime.NewVisibilityResolver(),
		authorizer: rbacscope.NewAuthorizer(),
	}
}

// SetStateCommandRuntime installs the application-owned StateStore and writer.
func (s *Service) SetStateCommandRuntime(state *realtime.StateStore, sequencer *realtime.PostCommitSequencer) {
	s.state = state
	s.sequencer = sequencer
}

// SetStateMutationGate installs the shared persistent publication gate.
func (s *Service) SetStateMutationGate(gate MutationGate) { s.gate = gate }

// SetDurableIdempotency installs restart-safe completed HTTP command storage.
func (s *Service) SetDurableIdempotency(durable *realtime.DurableIdempotency) {
	s.durable = durable
}

// SetVoiceRelayCoordinator installs the per-user media gate used to serialize
// mute publication with the final relay worker validation and fanout.
func (s *Service) SetVoiceRelayCoordinator(coordinator *realtime.ConnectionCoordinator) {
	s.voiceRelay = coordinator
}

// PrepareHTTPMutation checks durable completion before sequenced scope and rank
// authorization begins for a new HTTP command.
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

// SetDeadlineScheduler installs the server-owned deadline scheduler.
func (s *Service) SetDeadlineScheduler(scheduler *realtime.DeadlineScheduler) {
	s.scheduler = scheduler
}

// List returns the actor-manageable active mutes at one exact scope from a
// single immutable StateVersion using keyset pagination ordered by ID ascending.
func (s *Service) List(actorID int64, scope Scope, userID *int64, kind string, cursorID, limit int64) (api.Page[MuteResponse], error) {
	version, err := s.currentState()
	if err != nil {
		return api.Page[MuteResponse]{}, err
	}
	target, err := scopeToRealtime(scope)
	if err != nil {
		return api.Page[MuteResponse]{}, ErrInvalidMute
	}
	if _, err := s.authorize(actorID, target, version); err != nil {
		return api.Page[MuteResponse]{}, err
	}
	now := s.stores.Mutes.Now()
	matching := make([]realtime.Mute, 0)
	for _, mute := range version.Mutes() {
		if mute.Scope != target || (userID != nil && mute.UserID != *userID) || (kind != "" && mute.Kind != kind) {
			continue
		}
		if mute.ExpiresAt != nil && *mute.ExpiresAt <= now {
			continue
		}
		matching = append(matching, mute)
	}
	total := int64(len(matching))
	items := make([]MuteResponse, 0)
	var nextCursor string
	for _, mute := range matching {
		if cursorID > 0 && mute.ID <= cursorID {
			continue
		}
		if int64(len(items)) == limit {
			lastID, _ := strconv.ParseInt(items[len(items)-1].ID, 10, 64)
			nextCursor = api.EncodeIDCursor(lastID)
			break
		}
		items = append(items, muteResponseFromState(mute))
	}
	return api.NewPage(items, nextCursor, total), nil
}

// Create persists one new exact scope/user/kind mute after scope permission and
// rank validation in the sequencer. Authoritative expires_at is computed from
// the server clock plus relative duration_ms.
func (s *Service) Create(ctx context.Context, actorID int64, input CreateInput) (MuteResponse, StateCommand, error) {
	target, err := scopeToRealtime(input.Scope)
	if err != nil || input.UserID <= 0 || !validKind(input.Kind) || (input.DurationMS != nil && *input.DurationMS <= 0) {
		return MuteResponse{}, StateCommand{}, ErrInvalidMute
	}
	result, err := s.runMutation(ctx, actorID, input.UserID, func(value mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusCreated, value.mute, store.IdempotencyHeaders{ETag: value.mute.ETag}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentState()
		if err != nil {
			return mutationValue{}, err
		}
		decision, err := s.authorize(actorID, target, version)
		if err != nil {
			return mutationValue{}, err
		}
		if err := s.protectTarget(actorID, input.UserID, target, decision.Authority, version); err != nil {
			return mutationValue{}, err
		}
		var expiresAt *int64
		if input.DurationMS != nil {
			exp := txStores.Mutes.Now() + *input.DurationMS
			expiresAt = &exp
		}
		if matchingMute(version, target, input.UserID, input.Kind) != nil {
			return mutationValue{}, ErrMuteExists
		}
		count, err := txStores.Mutes.CountActive(commandCtx)
		if err != nil {
			return mutationValue{}, err
		}
		if count >= maxActiveMutes {
			return mutationValue{}, ErrResourceLimit
		}
		mute, err := txStores.Mutes.Create(commandCtx, store.MuteInput{
			ScopeType: target.Type,
			GroupID:   scopeGroupID(target),
			ChannelID: scopeChannelID(target),
			UserID:    input.UserID,
			Kind:      input.Kind,
			ExpiresAt: expiresAt,
			CreatedBy: &actorID,
			Reason:    input.Reason,
		})
		if err != nil {
			return mutationValue{}, err
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		if err := candidate.IncrementModerationEpoch(); err != nil {
			return mutationValue{}, err
		}
		var schedule *realtime.ExpirySchedule
		if expiresAt != nil {
			created, err := candidate.ScheduleMuteExpiry(mute.ID, *expiresAt)
			if err != nil {
				return mutationValue{}, err
			}
			schedule = &created
		}
		updated, exists := candidate.Version().Mute(mute.ID)
		if !exists {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		events, err := moderationUpdatedEvents(target, input.UserID, candidate.Version(), s.stores.Mutes.Now())
		if err != nil {
			return mutationValue{}, err
		}
		if _, err := reserveAllUsers(execution, candidate, events); err != nil {
			return mutationValue{}, err
		}
		return mutationValue{mute: muteResponseFromState(updated), muteID: mute.ID, schedule: schedule}, nil
	})
	if err != nil {
		return MuteResponse{}, StateCommand{}, err
	}
	s.scheduleResult(result.value.muteID, result.value.schedule)
	return result.value.mute, result.state, nil
}

// Update changes a mute's expiry (via relative duration_ms or clear_expiry)
// and/or reason after exact ETag and rank revalidation.
func (s *Service) Update(ctx context.Context, actorID, muteID int64, expectedETag string, input UpdateInput) (MuteResponse, StateCommand, error) {
	if (input.DurationMS == nil && !input.ClearExpiry && input.Reason == nil) ||
		(input.DurationMS != nil && input.ClearExpiry) ||
		(input.DurationMS != nil && *input.DurationMS <= 0) {
		return MuteResponse{}, StateCommand{}, ErrInvalidMute
	}
	targetID, err := s.muteTargetID(muteID)
	if err != nil {
		if !errors.Is(err, ErrTargetNotFound) {
			return MuteResponse{}, StateCommand{}, err
		}
		if _, durable := realtime.HTTPMutationCommandFromContext(ctx); !durable {
			return MuteResponse{}, StateCommand{}, err
		}
		targetID = 0
	}
	result, err := s.runMutation(ctx, actorID, targetID, func(value mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusOK, value.mute, store.IdempotencyHeaders{ETag: value.mute.ETag}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentState()
		if err != nil {
			return mutationValue{}, err
		}
		mute, exists := version.Mute(muteID)
		if !exists {
			return mutationValue{}, ErrTargetNotFound
		}
		decision, err := s.authorize(actorID, mute.Scope, version)
		if err != nil {
			return mutationValue{}, err
		}
		if err := muteETagMatches(mute, expectedETag); err != nil {
			return mutationValue{}, err
		}
		if err := s.protectTarget(actorID, mute.UserID, mute.Scope, decision.Authority, version); err != nil {
			return mutationValue{}, err
		}
		expiresAt := mute.ExpiresAt
		if input.ClearExpiry {
			expiresAt = nil
		} else if input.DurationMS != nil {
			exp := txStores.Mutes.Now() + *input.DurationMS
			expiresAt = &exp
		}
		reason := mute.Reason
		if input.Reason != nil {
			reason = *input.Reason
		}
		if sameOptionalInt64(mute.ExpiresAt, expiresAt) && reason == mute.Reason {
			return mutationValue{mute: muteResponseFromState(mute), noop: true}, nil
		}
		updatedRow, err := txStores.Mutes.Update(commandCtx, muteID, expiresAt, reason)
		if err != nil {
			return mutationValue{}, err
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		if err := candidate.IncrementModerationEpoch(); err != nil {
			return mutationValue{}, err
		}
		var schedule *realtime.ExpirySchedule
		var cancelGeneration uint64
		if expiresAt != nil {
			next, err := candidate.ScheduleMuteExpiry(muteID, *expiresAt)
			if err != nil {
				return mutationValue{}, err
			}
			schedule = &next
		} else {
			prevSchedule, hadSchedule := version.MuteExpiry(muteID)
			candidate.ClearMuteExpiry(muteID)
			cleared, hasCleared := candidate.Version().MuteExpiry(muteID)
			if hasCleared {
				cancelGeneration = cleared.Generation
			} else if hadSchedule {
				cancelGeneration = prevSchedule.Generation
			}
		}
		updated, exists := candidate.Version().Mute(updatedRow.ID)
		if !exists {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		events, err := moderationUpdatedEvents(mute.Scope, mute.UserID, candidate.Version(), s.stores.Mutes.Now())
		if err != nil {
			return mutationValue{}, err
		}
		if _, err := reserveAllUsers(execution, candidate, events); err != nil {
			return mutationValue{}, err
		}
		return mutationValue{
			mute:             muteResponseFromState(updated),
			muteID:           muteID,
			schedule:         schedule,
			cancelSchedule:   expiresAt == nil,
			cancelGeneration: cancelGeneration,
		}, nil
	})
	if err != nil {
		return MuteResponse{}, StateCommand{}, err
	}
	if result.value.cancelSchedule {
		s.cancelSchedule(result.value.muteID, result.value.cancelGeneration)
	}
	s.scheduleResult(result.value.muteID, result.value.schedule)
	return result.value.mute, result.state, nil
}

// Delete removes a mute after exact ETag, scope permission, and rank checks.
func (s *Service) Delete(ctx context.Context, actorID, muteID int64, expectedETag string) (StateCommand, error) {
	targetID, err := s.muteTargetID(muteID)
	if err != nil {
		if !errors.Is(err, ErrTargetNotFound) {
			return StateCommand{}, err
		}
		if _, durable := realtime.HTTPMutationCommandFromContext(ctx); !durable {
			return StateCommand{}, err
		}
		targetID = 0
	}
	result, err := s.runMutation(ctx, actorID, targetID, func(mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusNoContent, nil, store.IdempotencyHeaders{}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentState()
		if err != nil {
			return mutationValue{}, err
		}
		mute, exists := version.Mute(muteID)
		if !exists {
			return mutationValue{}, ErrTargetNotFound
		}
		decision, err := s.authorize(actorID, mute.Scope, version)
		if err != nil {
			return mutationValue{}, err
		}
		if err := muteETagMatches(mute, expectedETag); err != nil {
			return mutationValue{}, err
		}
		if err := s.protectTarget(actorID, mute.UserID, mute.Scope, decision.Authority, version); err != nil {
			return mutationValue{}, err
		}
		prevSchedule, hadSchedule := version.MuteExpiry(muteID)
		if err := txStores.Mutes.Delete(commandCtx, muteID); err != nil {
			return mutationValue{}, err
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		if err := candidate.IncrementModerationEpoch(); err != nil {
			return mutationValue{}, err
		}
		candidate.ClearMuteExpiry(muteID)
		events, err := moderationUpdatedEvents(mute.Scope, mute.UserID, candidate.Version(), s.stores.Mutes.Now())
		if err != nil {
			return mutationValue{}, err
		}
		if _, err := reserveAllUsers(execution, candidate, events); err != nil {
			return mutationValue{}, err
		}
		return mutationValue{cancelSchedule: hadSchedule, cancelGeneration: prevSchedule.Generation}, nil
	})
	if err != nil {
		return StateCommand{}, err
	}
	if result.value.cancelSchedule {
		s.cancelSchedule(muteID, result.value.cancelGeneration)
	}
	return result.state, nil
}

// mutationValue carries one command-owned mute DTO or no-op marker.
type mutationValue struct {
	mute             MuteResponse
	muteID           int64
	schedule         *realtime.ExpirySchedule
	cancelSchedule   bool
	cancelGeneration uint64
	noop             bool
}

// mutationResult combines the command result with its final published state.
type mutationResult struct {
	value mutationValue
	state StateCommand
}

// mutationCallback performs one rollbackable mutation in a transaction-bound store.
type mutationCallback func(context.Context, *store.Stores, *realtime.CommandExecution) (mutationValue, error)

// mutationResponse builds one successful HTTP result for durable persistence.
type mutationResponse func(mutationValue) (int, any, store.IdempotencyHeaders)

// runMutation holds actor/target barriers and the shared publication gate from
// sequencer dequeue through StatePublication.
func (s *Service) runMutation(ctx context.Context, actorID, targetID int64, response mutationResponse, mutate mutationCallback) (mutationResult, error) {
	if s == nil || s.stores == nil || s.principals == nil || s.gate == nil || s.state == nil || s.sequencer == nil || mutate == nil || actorID <= 0 {
		return mutationResult{}, ErrRealtimeUnavailable
	}
	command, durableCommand := realtime.HTTPMutationCommandFromContext(ctx)
	if durableCommand && (s.durable == nil || response == nil || command.Identity.PrincipalID != actorID) {
		return mutationResult{}, ErrRealtimeUnavailable
	}
	completion, err := s.sequencer.Submit(ctx, realtime.PostCommitCommand{
		QueueBytes: 1,
		Acquire: func(commandCtx context.Context) (func(), error) {
			var unlock func()
			if targetID > 0 {
				unlock = s.principals.LockMutation(actorID, targetID)
			} else {
				unlock = s.principals.LockMutation(actorID)
			}
			release, err := s.gate.Acquire(commandCtx)
			if err != nil {
				unlock()
				return nil, err
			}
			var releaseRelay func()
			if s.voiceRelay != nil && targetID > 0 {
				releaseRelay = s.voiceRelay.AcquireVoiceRelayGate(targetID)
			} else {
				releaseRelay = func() {}
			}
			return func() {
				releaseRelay()
				release()
				unlock()
			}, nil
		},
		Execute: func(commandCtx context.Context, commandID int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
			if durableCommand {
				replay, found, err := s.durable.Lookup(commandCtx, command.Identity, command.IdempotencyKey)
				if err != nil {
					if errors.Is(err, realtime.ErrIdempotencyMismatch) {
						if markErr := execution.MarkNoop(); markErr != nil {
							return realtime.CommandOutput{}, markErr
						}
						mismatch := realtime.IdempotencyMismatchReplay()
						return realtime.CommandOutput{Value: mutationResult{state: StateCommand{Replay: &mismatch}}}, nil
					}
					return realtime.CommandOutput{}, err
				}
				if found {
					if err := execution.MarkNoop(); err != nil {
						return realtime.CommandOutput{}, err
					}
					return realtime.CommandOutput{Value: mutationResult{state: StateCommand{Replay: &replay}}}, nil
				}
			}
			tx, err := s.stores.BeginTx(commandCtx)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			defer tx.Rollback()
			txStores := s.stores.WithTx(tx)
			if durableCommand {
				if err := s.durable.Admit(commandCtx, txStores); err != nil {
					return realtime.CommandOutput{}, err
				}
			}
			result, err := mutate(commandCtx, txStores, execution)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if result.noop {
				if durableCommand {
					state := StateCommand{CommandID: commandID}
					status, data, headers := response(result)
					body, err := durableBody(status, data)
					if err != nil {
						return realtime.CommandOutput{}, err
					}
					if err := s.durable.Save(commandCtx, txStores, command.Identity, command.IdempotencyKey, realtime.CanonicalCommandResult{
						CommandID: commandID,
						Status:    status,
						Body:      body,
						Headers:   headers,
					}); err != nil {
						return realtime.CommandOutput{}, err
					}
					if err := execution.CommitNoop(tx); err != nil {
						return realtime.CommandOutput{}, err
					}
					return realtime.CommandOutput{Value: mutationResult{value: result, state: state}}, nil
				}
				if err := execution.MarkNoop(); err != nil {
					return realtime.CommandOutput{}, err
				}
				return realtime.CommandOutput{Value: mutationResult{value: result, state: StateCommand{CommandID: commandID}}}, nil
			}
			state := StateCommand{CommandID: commandID}
			if durableCommand {
				status, data, headers := response(result)
				body, err := durableBody(status, data)
				if err != nil {
					return realtime.CommandOutput{}, err
				}
				if err := s.durable.Save(commandCtx, txStores, command.Identity, command.IdempotencyKey, realtime.CanonicalCommandResult{
					CommandID: commandID,
					Status:    status,
					Body:      body,
					Headers:   headers,
				}); err != nil {
					return realtime.CommandOutput{}, err
				}
			}
			if _, err := execution.Commit(tx); err != nil {
				return realtime.CommandOutput{}, err
			}
			return realtime.CommandOutput{Value: mutationResult{value: result, state: state}}, nil
		},
	})
	if err != nil {
		return mutationResult{}, err
	}
	result, ok := completion.Value.(mutationResult)
	if !ok {
		return mutationResult{}, ErrRealtimeUnavailable
	}
	return result, nil
}

// durableBody preserves the empty HTTP 204 response while encoding every other
// successful result in the Protocol v2 disjoint success envelope.
func durableBody(status int, data any) ([]byte, error) {
	if status == http.StatusNoContent {
		return nil, nil
	}
	return realtime.CanonicalSuccessBody(data)
}

// currentState returns the current immutable version or an assembly error.
func (s *Service) currentState() (*realtime.StateVersion, error) {
	if s == nil || s.state == nil || s.visibility == nil || s.authorizer == nil {
		return nil, ErrRealtimeUnavailable
	}
	version := s.state.Current()
	if version == nil {
		return nil, ErrRealtimeUnavailable
	}
	return version, nil
}

// muteTargetID captures the immutable mute target before sequencer admission.
func (s *Service) muteTargetID(muteID int64) (int64, error) {
	version, err := s.currentState()
	if err != nil {
		return 0, err
	}
	mute, exists := version.Mute(muteID)
	if !exists {
		return 0, ErrTargetNotFound
	}
	return mute.UserID, nil
}

// scheduleResult installs one successfully published mute deadline.
func (s *Service) scheduleResult(muteID int64, schedule *realtime.ExpirySchedule) {
	if s.scheduler == nil || schedule == nil {
		return
	}
	s.scheduler.Schedule(realtime.DeadlineTask{Kind: "mute", ID: muteID, Generation: schedule.Generation, Deadline: schedule.Deadline})
}

// cancelSchedule stops one pending mute timer after a published cancellation.
func (s *Service) cancelSchedule(muteID int64, generation uint64) {
	if s.scheduler != nil {
		s.scheduler.Cancel("mute", muteID, generation)
	}
}

// RestoreExpiries reconstructs runtime expiry generations for every persisted
// timed mute after process startup.
func (s *Service) RestoreExpiries(ctx context.Context) error {
	version, err := s.currentState()
	if err != nil {
		return err
	}
	for _, mute := range version.Mutes() {
		if mute.ExpiresAt == nil {
			continue
		}
		completion, err := s.sequencer.Submit(ctx, realtime.PostCommitCommand{
			QueueBytes: 1,
			Acquire:    func(commandCtx context.Context) (func(), error) { return s.gate.Acquire(commandCtx) },
			Execute: func(_ context.Context, _ int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
				candidate, err := s.state.BuildRuntimeCandidate()
				if err != nil {
					return realtime.CommandOutput{}, err
				}
				schedule, err := candidate.ScheduleMuteExpiry(mute.ID, *mute.ExpiresAt)
				if err != nil {
					return realtime.CommandOutput{}, err
				}
				if _, err := execution.Reserve(realtime.PublicationRequest{Candidate: candidate}); err != nil {
					return realtime.CommandOutput{}, err
				}
				if err := execution.MarkRuntimeReady(); err != nil {
					return realtime.CommandOutput{}, err
				}
				return realtime.CommandOutput{Value: schedule}, nil
			},
		})
		if err != nil {
			return err
		}
		schedule, ok := completion.Value.(realtime.ExpirySchedule)
		if !ok {
			return ErrRealtimeUnavailable
		}
		if *mute.ExpiresAt <= s.stores.Mutes.Now() {
			if err := s.Expire(ctx, mute.ID, schedule.Generation, schedule.Deadline); err != nil {
				return err
			}
			continue
		}
		s.scheduleResult(mute.ID, &schedule)
	}
	return nil
}

// muteExpiryReschedule carries a still-pending schedule and remaining
// store-clock delay when a monotonic timer fires before wall-clock deadline.
type muteExpiryReschedule struct {
	schedule realtime.ExpirySchedule
	delay    time.Duration
}

// Expire removes one timed mute only when its expected generation, deadline,
// persisted expiry, and wall clock all still agree.
func (s *Service) Expire(ctx context.Context, muteID int64, generation uint64, deadline int64) error {
	targetID, err := s.muteTargetID(muteID)
	if err != nil {
		if errors.Is(err, ErrTargetNotFound) {
			return nil
		}
		return err
	}
	completion, err := s.sequencer.SubmitControl(ctx, realtime.PostCommitCommand{
		QueueBytes: 1,
		Acquire: func(commandCtx context.Context) (func(), error) {
			unlock := s.principals.LockMutation(targetID)
			release, err := s.gate.Acquire(commandCtx)
			if err != nil {
				unlock()
				return nil, err
			}
			var releaseRelay func()
			if s.voiceRelay != nil {
				releaseRelay = s.voiceRelay.AcquireVoiceRelayGate(targetID)
			} else {
				releaseRelay = func() {}
			}
			return func() { releaseRelay(); release(); unlock() }, nil
		},
		Execute: func(commandCtx context.Context, _ int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
			version, err := s.currentState()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			schedule, exists := version.MuteExpiry(muteID)
			mute, muteExists := version.Mute(muteID)
			if !exists || !muteExists || schedule.Generation != generation || schedule.Deadline != deadline || mute.ExpiresAt == nil || *mute.ExpiresAt != deadline {
				return realtime.CommandOutput{}, execution.MarkNoop()
			}
			if txNow := s.stores.Mutes.Now(); txNow < deadline {
				if err := execution.MarkNoop(); err != nil {
					return realtime.CommandOutput{}, err
				}
				return realtime.CommandOutput{Value: muteExpiryReschedule{
					schedule: schedule,
					delay:    time.Duration(deadline-txNow) * time.Millisecond,
				}}, nil
			}
			tx, err := s.stores.BeginTx(commandCtx)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			defer tx.Rollback()
			txStores := s.stores.WithTx(tx)
			if err := txStores.Mutes.Delete(commandCtx, muteID); err != nil {
				return realtime.CommandOutput{}, err
			}
			candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			candidate.ClearMuteExpiry(muteID)
			if err := candidate.IncrementModerationEpoch(); err != nil {
				return realtime.CommandOutput{}, err
			}
			events, err := moderationUpdatedEvents(mute.Scope, mute.UserID, candidate.Version(), s.stores.Mutes.Now())
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if _, err := reserveAllUsers(execution, candidate, events); err != nil {
				return realtime.CommandOutput{}, err
			}
			if _, err := execution.Commit(tx); err != nil {
				return realtime.CommandOutput{}, err
			}
			return realtime.CommandOutput{}, nil
		},
	})
	if errors.Is(err, ErrStaleExpiry) {
		return nil
	}
	if err != nil {
		return err
	}
	if reschedule, ok := completion.Value.(muteExpiryReschedule); ok && s.scheduler != nil {
		s.scheduler.ScheduleAfter(realtime.DeadlineTask{
			Kind:       "mute",
			ID:         muteID,
			Generation: reschedule.schedule.Generation,
			Deadline:   reschedule.schedule.Deadline,
		}, reschedule.delay)
	}
	return nil
}

// authorize checks member.mute at target while converting missing or private
// scopes into the single not-found result required by the management contract.
func (s *Service) authorize(actorID int64, target realtime.Scope, version *realtime.StateVersion) (rbacscope.Decision, error) {
	user, exists := version.User(actorID)
	if !exists || user.Banned {
		return rbacscope.Decision{}, ErrPermissionRequired
	}
	decision, err := s.authorizer.Decide(actorID, target, rbac.PermMemberMute, version)
	if err != nil {
		return rbacscope.Decision{}, err
	}
	if !decision.Visible {
		return rbacscope.Decision{}, ErrTargetNotFound
	}
	if !decision.Allow {
		return rbacscope.Decision{}, ErrPermissionRequired
	}
	return decision, nil
}

// protectTarget enforces self, owner, and strict rank protections at target.
func (s *Service) protectTarget(actorID, targetID int64, target realtime.Scope, actor rbacscope.Authority, version *realtime.StateVersion) error {
	if targetID <= 0 || targetID == actorID {
		return ErrRankProtected
	}
	if _, exists := version.User(targetID); !exists {
		return ErrTargetNotFound
	}
	targetAuthority, err := s.authorizer.Authority(targetID, target, version)
	if err != nil {
		return err
	}
	if targetAuthority.Owner || actor.Rank <= targetAuthority.Rank {
		return ErrRankProtected
	}
	return nil
}

// scopeToRealtime validates a moderation scope before it reaches stores.
func scopeToRealtime(scope Scope) (realtime.Scope, error) {
	if scope.Type == "server" && scope.ID == nil {
		return realtime.Scope{Type: "server"}, nil
	}
	if (scope.Type == "group" || scope.Type == "channel") && scope.ID != nil && *scope.ID > 0 {
		return realtime.Scope{Type: scope.Type, ID: *scope.ID}, nil
	}
	return realtime.Scope{}, ErrInvalidMute
}

// scopeGroupID maps a validated moderation scope to its nullable database ID.
func scopeGroupID(scope realtime.Scope) *int64 {
	if scope.Type != "group" {
		return nil
	}
	id := scope.ID
	return &id
}

// scopeChannelID maps a validated moderation scope to its nullable database ID.
func scopeChannelID(scope realtime.Scope) *int64 {
	if scope.Type != "channel" {
		return nil
	}
	id := scope.ID
	return &id
}

// validKind accepts the fixed mute kind vocabulary.
func validKind(kind string) bool {
	return kind == "text" || kind == "voice" || kind == "desktop_audio"
}

// matchingMute returns the exact persisted mute identified by scope/user/kind.
func matchingMute(version *realtime.StateVersion, scope realtime.Scope, userID int64, kind string) *realtime.Mute {
	for _, mute := range version.Mutes() {
		if mute.Scope == scope && mute.UserID == userID && mute.Kind == kind {
			found := mute
			return &found
		}
	}
	return nil
}

// muteETagMatches reconstructs an exact strong ETag from a mute version.
func muteETagMatches(mute realtime.Mute, expected string) error {
	etag, err := realtime.NumericEntityETag("mute", mute.ID, mute.Version)
	if err != nil {
		return err
	}
	if expected != etag {
		return ErrPreconditionFailed
	}
	return nil
}

// sameOptionalInt64 compares nullable expiry values without sharing pointers.
func sameOptionalInt64(left, right *int64) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

// reserveAllUsers reserves one moderation publication.
func reserveAllUsers(execution *realtime.CommandExecution, candidate *realtime.StateCandidate, events []realtime.StateEventTemplate) (realtime.PublicationResult, error) {
	return execution.Reserve(realtime.PublicationRequest{Candidate: candidate, Events: events})
}

// moderationUpdatedEvents emits the consolidated Protocol v2 moderation.updated
// invalidation plus a flat targeted self.updated event so the muted user
// immediately sees their updated active_mutes projection.
func moderationUpdatedEvents(scope realtime.Scope, targetUserID int64, version *realtime.StateVersion, nowMillis int64) ([]realtime.StateEventTemplate, error) {
	data, err := json.Marshal(moderationInvalidation{
		Scope:           realtime.ScopeToDTO(scope),
		ModerationEpoch: version.ModerationEpoch(),
	})
	if err != nil {
		return nil, err
	}
	events := []realtime.StateEventTemplate{{EventType: "moderation.updated", Scope: scope, Data: data}}
	if _, exists := version.User(targetUserID); exists {
		selfData, err := json.Marshal(realtime.SnapshotSelfForAt(targetUserID, version, nowMillis))
		if err != nil {
			return nil, err
		}
		events = append(events, realtime.StateEventTemplate{
			EventType:       "self.updated",
			Scope:           realtime.Scope{Type: "server"},
			Data:            selfData,
			DeliveryPolicy:  realtime.StateDeliveryUserTargeted,
			RecipientUserID: targetUserID,
		})
	}
	return events, nil
}
