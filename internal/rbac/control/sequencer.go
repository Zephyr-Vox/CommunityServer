package control

import (
	"context"
	"errors"
	"slices"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// mutationResult is the transaction-local outcome used to build a command's
// HTTP result and state publication.
type mutationResult struct {
	value  any
	change StateChange
	noop   bool
}

// mutationCompletion pairs an RBAC operation's result with its command state.
type mutationCompletion struct {
	value any
	state StateCommand
}

// bindingMutation preserves the binding handler's created/no-op distinction.
type bindingMutation struct {
	binding *db.UserRoleBinding
	created bool
}

// transactionMutation performs one rollbackable RBAC mutation against
// transaction-bound stores.
type transactionMutation func(context.Context, *store.Stores) (mutationResult, error)

// mutationResponse builds the successful API result stored for durable retry.
type mutationResponse func(any) (int, any, store.IdempotencyHeaders)

// runMutation executes one persistent RBAC mutation that cannot revoke channel
// voice visibility without stalling active voice relay workers.
func (s *Service) runMutation(ctx context.Context, userIDs []int64, response mutationResponse, mutate transactionMutation) (mutationCompletion, error) {
	return s.runMutationWithVoiceGate(ctx, userIDs, nil, response, mutate)
}

// runMutationWithVoiceGate executes one persistent RBAC mutation through the
// process-wide sequencer while locking only the voice relay gates of users
// whose channel visibility may be revoked.
func (s *Service) runMutationWithVoiceGate(ctx context.Context, userIDs, voiceGateUserIDs []int64, response mutationResponse, mutate transactionMutation) (mutationCompletion, error) {
	if s == nil || s.stores == nil || s.principals == nil || s.state == nil || s.sequencer == nil || mutate == nil {
		return mutationCompletion{}, ErrRealtimeUnavailable
	}
	userIDs = uniqueUserIDs(userIDs)
	voiceGateUserIDs = uniqueUserIDs(voiceGateUserIDs)
	res, err := realtime.RunDurableHTTPMutation(ctx, realtime.DurableHTTPMutationParams[any]{
		Sequencer:      s.sequencer,
		Stores:         s.stores,
		Durable:        s.durable,
		UnavailableErr: ErrRealtimeUnavailable,
		Acquire: func(commandCtx context.Context) (func(), error) {
			unlock := s.principals.LockMutation(userIDs...)
			release, err := acquireMutation(commandCtx, s.gate)
			if err != nil {
				unlock()
				return nil, err
			}
			var releaseRelay func()
			if s.voiceRelay != nil && len(voiceGateUserIDs) > 0 {
				releaseRelay = s.voiceRelay.AcquireVoiceRelayGates(voiceGateUserIDs)
			} else {
				releaseRelay = func() {}
			}
			return func() {
				releaseRelay()
				release()
				unlock()
			}, nil
		},
		Response: response,
		Mutate: func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (realtime.DurableHTTPMutationOutcome[any], error) {
			result, err := mutate(commandCtx, txStores)
			if err != nil {
				return realtime.DurableHTTPMutationOutcome[any]{}, err
			}
			if result.noop {
				return realtime.DurableHTTPMutationOutcome[any]{Value: result.value, Noop: true}, nil
			}
			if result.change.EventType == "" {
				return realtime.DurableHTTPMutationOutcome[any]{}, errors.New("rbac control: missing state change")
			}
			candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
			if err != nil {
				return realtime.DurableHTTPMutationOutcome[any]{}, err
			}
			if result.change.EventType == "owner.transferred" && len(result.change.ModerationScopes) > 0 {
				if err := candidate.IncrementModerationEpoch(); err != nil {
					return realtime.DurableHTTPMutationOutcome[any]{}, err
				}
			}
			events, err := StateEventTemplates(result.change, candidate.Version())
			if err != nil {
				return realtime.DurableHTTPMutationOutcome[any]{}, err
			}
			var voiceCommit func() (func(), error)
			if s.voiceAccessLoss != nil {
				voiceEvents, commit, err := s.voiceAccessLoss(candidate)
				if err != nil {
					return realtime.DurableHTTPMutationOutcome[any]{}, err
				}
				orderedEvents := make([]realtime.StateEventTemplate, 0, len(voiceEvents)+len(events))
				orderedEvents = append(orderedEvents, voiceEvents...)
				orderedEvents = append(orderedEvents, events...)
				events = orderedEvents
				voiceCommit = commit
			}
			var visibilityUserIDs []int64
			if result.change.EventType == "rbac.binding.updated" || result.change.EventType == "owner.transferred" {
				visibilityUserIDs = result.change.UserIDs
			}
			if _, err := execution.Reserve(realtime.PublicationRequest{
				Candidate:         candidate,
				Events:            events,
				VisibilityUserIDs: visibilityUserIDs,
				CommitRuntime:     voiceCommit,
			}); err != nil {
				return realtime.DurableHTTPMutationOutcome[any]{}, err
			}
			changedUsers := result.change.UserIDs
			return realtime.DurableHTTPMutationOutcome[any]{
				Value: result.value,
				AfterCommit: func() {
					s.invalidatePrincipals(changedUsers)
				},
			}, nil
		},
	})
	if err != nil {
		return mutationCompletion{}, err
	}
	return mutationCompletion{
		value: res.Value,
		state: StateCommand{CommandID: res.CommandID, Replay: res.Replay},
	}, nil
}

// usersWithBindings returns a stable barrier set for mutations whose effective
// permission changes can reach any currently bound account.
func (s *Service) usersWithBindings(ctx context.Context, actorID int64) ([]int64, error) {
	if s == nil || s.stores == nil {
		return nil, ErrRealtimeUnavailable
	}
	userIDs, err := s.stores.Roles.ListUsersWithBindings(ctx)
	if err != nil {
		return nil, err
	}
	return uniqueUserIDs(append(userIDs, actorID)), nil
}

// uniqueUserIDs removes invalid and duplicate IDs while producing the lock
// order required by PrincipalCache.LockMutation.
func uniqueUserIDs(userIDs []int64) []int64 {
	seen := make(map[int64]struct{}, len(userIDs))
	result := make([]int64, 0, len(userIDs))
	for _, userID := range userIDs {
		if userID <= 0 {
			continue
		}
		if _, duplicate := seen[userID]; duplicate {
			continue
		}
		seen[userID] = struct{}{}
		result = append(result, userID)
	}
	slices.Sort(result)
	return result
}

// realtimeScope converts one nullable config scope into the StateStore scope.
func realtimeScope(scope store.ConfigScope) realtime.Scope {
	if scope.Type == "server" {
		return realtime.Scope{Type: "server"}
	}
	if scope.ID == nil {
		return realtime.Scope{}
	}
	return realtime.Scope{Type: scope.Type, ID: *scope.ID}
}

// bindingScope returns the StateStore scope represented by a validated binding.
func bindingScope(binding *db.UserRoleBinding) realtime.Scope {
	if binding == nil {
		return realtime.Scope{}
	}
	if binding.ScopeType == "server" {
		return realtime.Scope{Type: "server"}
	}
	if binding.ScopeType == "group" && binding.GroupID.Valid {
		return realtime.Scope{Type: "group", ID: binding.GroupID.Int64}
	}
	if binding.ScopeType == "channel" && binding.ChannelID.Valid {
		return realtime.Scope{Type: "channel", ID: binding.ChannelID.Int64}
	}
	return realtime.Scope{}
}

// bindingScopeFromInput returns the StateStore scope represented by a
// validated binding request.
func bindingScopeFromInput(input BindingInput) realtime.Scope {
	if input.ScopeType == "server" {
		return realtime.Scope{Type: "server"}
	}
	if input.ScopeID == nil {
		return realtime.Scope{}
	}
	return realtime.Scope{Type: input.ScopeType, ID: *input.ScopeID}
}
