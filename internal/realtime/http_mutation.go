package realtime

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"zephyr.vox/server/ce/internal/store"
)

// HTTPMutationCommand identifies one validated HTTP mutation that must persist
// a durable result before its state transaction commits.
type HTTPMutationCommand struct {
	Identity       HTTPCommandIdentity
	IdempotencyKey string
}

// RegistrationHTTPMutationCommand identifies the durable unauthenticated
// registration mutation. Its dedicated identity and store are separate from
// the first-owner activation exception because no principal exists yet.
type RegistrationHTTPMutationCommand struct {
	Identity       RegistrationCommandIdentity
	IdempotencyKey string
}

// HTTPMutationResponse is the canonical successful HTTP result that a
// sequenced domain mutation must persist before its transaction commits.
// Data is the unwrapped API envelope payload; a 204 response uses a nil Data.
type HTTPMutationResponse struct {
	Status  int
	Data    any
	Headers store.IdempotencyHeaders
}

// HTTPMutationResponseBuilder converts a domain result into the exact
// successful HTTP response that durable idempotency must replay.
type HTTPMutationResponseBuilder func(value any) (HTTPMutationResponse, error)

// HTTPMutationState receives the command metadata produced by a sequenced
// HTTP mutation. It is deliberately request-local and must not be shared
// between requests.
type HTTPMutationState struct {
	CommandID int64
	// Committed reports that the owning database transaction committed before
	// a later publication phase returned an error.
	Committed bool
	Replay    *DurableReplay
}

type httpMutationCommandContextKey struct{}
type registrationHTTPMutationCommandContextKey struct{}
type httpMutationResponseBuilderContextKey struct{}
type httpMutationStateContextKey struct{}

// NewHTTPMutationCommand validates the retry key and canonical identity shape
// before an HTTP adapter looks up a completed durable response.
func NewHTTPMutationCommand(identity HTTPCommandIdentity, idempotencyKey string) (HTTPMutationCommand, error) {
	if !IdempotencyKeyValid(idempotencyKey) {
		return HTTPMutationCommand{}, ErrInvalidIdempotencyKey
	}
	if _, err := canonicalHTTPCommandIdentity(identity); err != nil {
		return HTTPMutationCommand{}, err
	}
	return HTTPMutationCommand{Identity: identity, IdempotencyKey: idempotencyKey}, nil
}

// NewRegistrationHTTPCommandIdentity creates the installation-scoped identity
// for registration. The request HMAC covers the complete canonical DTO,
// including sensitive fields, without persisting an activation-code digest.
func NewRegistrationHTTPCommandIdentity(installationID, method, route string, dto any) (RegistrationCommandIdentity, error) {
	raw, err := json.Marshal(dto)
	if err != nil {
		return RegistrationCommandIdentity{}, err
	}
	identity := RegistrationCommandIdentity{
		InstallationID: installationID,
		Method:         method, RouteTemplate: route, CanonicalDTO: raw,
	}
	if _, err := canonicalRegistrationCommandIdentity(identity); err != nil {
		return RegistrationCommandIdentity{}, err
	}
	return identity, nil
}

// NewRegistrationHTTPMutationCommand validates registration before its adapter
// performs durable replay lookup.
func NewRegistrationHTTPMutationCommand(identity RegistrationCommandIdentity, idempotencyKey string) (RegistrationHTTPMutationCommand, error) {
	if !IdempotencyKeyValid(idempotencyKey) {
		return RegistrationHTTPMutationCommand{}, ErrInvalidIdempotencyKey
	}
	if _, err := canonicalRegistrationCommandIdentity(identity); err != nil {
		return RegistrationHTTPMutationCommand{}, err
	}
	return RegistrationHTTPMutationCommand{Identity: identity, IdempotencyKey: idempotencyKey}, nil
}

// WithHTTPMutationCommand attaches one already validated durable command to a
// request context for the application service that owns its transaction.
func WithHTTPMutationCommand(ctx context.Context, command HTTPMutationCommand) context.Context {
	return context.WithValue(ctx, httpMutationCommandContextKey{}, command)
}

// WithRegistrationHTTPMutationCommand attaches registration to a request
// context before the account service enters the sequencer.
func WithRegistrationHTTPMutationCommand(ctx context.Context, command RegistrationHTTPMutationCommand) context.Context {
	return context.WithValue(ctx, registrationHTTPMutationCommandContextKey{}, command)
}

// HTTPMutationCommandFromContext returns the durable command attached by an
// HTTP adapter, or false for non-HTTP callers and focused service tests.
func HTTPMutationCommandFromContext(ctx context.Context) (HTTPMutationCommand, bool) {
	if ctx == nil {
		return HTTPMutationCommand{}, false
	}
	command, ok := ctx.Value(httpMutationCommandContextKey{}).(HTTPMutationCommand)
	return command, ok
}

// RegistrationHTTPMutationCommandFromContext returns registration attached by
// an unauthenticated HTTP adapter, if any.
func RegistrationHTTPMutationCommandFromContext(ctx context.Context) (RegistrationHTTPMutationCommand, bool) {
	if ctx == nil {
		return RegistrationHTTPMutationCommand{}, false
	}
	command, ok := ctx.Value(registrationHTTPMutationCommandContextKey{}).(RegistrationHTTPMutationCommand)
	return command, ok
}

// WithHTTPMutationResponseBuilder attaches the response encoder used by the
// owning HTTP adapter to the command context.
func WithHTTPMutationResponseBuilder(ctx context.Context, builder HTTPMutationResponseBuilder) context.Context {
	return context.WithValue(ctx, httpMutationResponseBuilderContextKey{}, builder)
}

// HTTPMutationResponseBuilderFromContext returns the response encoder attached
// to a sequenced HTTP command, if any.
func HTTPMutationResponseBuilderFromContext(ctx context.Context) (HTTPMutationResponseBuilder, bool) {
	if ctx == nil {
		return nil, false
	}
	builder, ok := ctx.Value(httpMutationResponseBuilderContextKey{}).(HTTPMutationResponseBuilder)
	return builder, ok
}

// WithHTTPMutationState attaches a request-local output carrier for command
// ID and same-key in-flight replay metadata.
func WithHTTPMutationState(ctx context.Context, state *HTTPMutationState) context.Context {
	return context.WithValue(ctx, httpMutationStateContextKey{}, state)
}

// HTTPMutationStateFromContext returns the request-local output carrier, if
// the adapter installed one before submitting its mutation.
func HTTPMutationStateFromContext(ctx context.Context) (*HTTPMutationState, bool) {
	if ctx == nil {
		return nil, false
	}
	state, ok := ctx.Value(httpMutationStateContextKey{}).(*HTTPMutationState)
	return state, ok && state != nil
}

// DurableResponseBody preserves the empty wire body for HTTP 204 responses
// while encoding all other successful payloads in the Protocol v2 disjoint
// success envelope.
func DurableResponseBody(status int, data any) ([]byte, error) {
	if status == http.StatusNoContent {
		return nil, nil
	}
	return CanonicalSuccessBody(data)
}

// DurableHTTPMutationOutcome carries the transaction-local outcome produced by
// a domain mutation callback before the sequencer commits or marks a no-op.
type DurableHTTPMutationOutcome[T any] struct {
	Value T
	// Noop reports that the mutation left persistent state unchanged, so no
	// StateVersion should be published even though a durable HTTP response may
	// still need to be committed.
	Noop bool
	// AfterCommit runs immediately after execution.Commit succeeds while the
	// command's acquired barriers remain held (for example, principal cache
	// invalidation).
	AfterCommit func()
}

// DurableHTTPMutationResult carries the committed value, sequencer command ID,
// and optional durable replay returned by RunDurableHTTPMutation.
type DurableHTTPMutationResult[T any] struct {
	Value     T
	CommandID int64
	Replay    *DurableReplay
}

// DurableHTTPMutationParams configures one sequenced persistent HTTP mutation
// executed by RunDurableHTTPMutation.
type DurableHTTPMutationParams[T any] struct {
	Sequencer *PostCommitSequencer
	Stores    *store.Stores
	Durable   *DurableIdempotency
	// ActorID optionally enforces that an attached durable HTTP command belongs
	// to this exact principal. When zero, any positive PrincipalID is accepted.
	ActorID        int64
	UnavailableErr error
	Acquire        func(context.Context) (func(), error)
	Response       func(T) (int, any, store.IdempotencyHeaders)
	Mutate         func(context.Context, *store.Stores, *CommandExecution) (DurableHTTPMutationOutcome[T], error)
}

// RunDurableHTTPMutation executes one sequenced persistent mutation with
// optional restart-safe HTTP idempotency. When ctx carries a validated
// HTTPMutationCommand, the sequencer checks for an existing durable record
// before opening the transaction, admits and saves the canonical response in
// the same SQLite transaction as the domain mutation (or commits a no-op
// transaction when the domain mutation produces no state change), and exposes
// replay or idempotency-mismatch outcomes without mutating state.
func RunDurableHTTPMutation[T any](ctx context.Context, params DurableHTTPMutationParams[T]) (DurableHTTPMutationResult[T], error) {
	unavailable := params.UnavailableErr
	if unavailable == nil {
		unavailable = errors.New("realtime: durable mutation runtime unavailable")
	}
	if params.Sequencer == nil || params.Stores == nil || params.Mutate == nil {
		return DurableHTTPMutationResult[T]{}, unavailable
	}
	command, durableCommand := HTTPMutationCommandFromContext(ctx)
	if durableCommand {
		principalMismatch := command.Identity.PrincipalID <= 0 || (params.ActorID > 0 && command.Identity.PrincipalID != params.ActorID)
		if params.Durable == nil || params.Response == nil || principalMismatch {
			return DurableHTTPMutationResult[T]{}, unavailable
		}
	}

	completion, err := params.Sequencer.Submit(ctx, PostCommitCommand{
		QueueBytes: 1,
		Acquire:    params.Acquire,
		Execute: func(commandCtx context.Context, commandID int64, execution *CommandExecution) (CommandOutput, error) {
			// Step 1: Under the sequencer's acquired barriers, re-check durable
			// idempotency so concurrent retries with the same key observe the
			// already-committed canonical result instead of re-executing.
			if durableCommand {
				replay, found, err := params.Durable.Lookup(commandCtx, command.Identity, command.IdempotencyKey)
				if err != nil {
					if errors.Is(err, ErrIdempotencyMismatch) {
						if markErr := execution.MarkNoop(); markErr != nil {
							return CommandOutput{}, markErr
						}
						mismatch := IdempotencyMismatchReplay()
						return CommandOutput{Value: DurableHTTPMutationResult[T]{Replay: &mismatch}}, nil
					}
					return CommandOutput{}, err
				}
				if found {
					if err := execution.MarkNoop(); err != nil {
						return CommandOutput{}, err
					}
					return CommandOutput{Value: DurableHTTPMutationResult[T]{Replay: &replay}}, nil
				}
			}

			// Step 2: Open a single write transaction, admit the durable record
			// budget, and run the caller's rollbackable domain mutation.
			tx, err := params.Stores.BeginTx(commandCtx)
			if err != nil {
				return CommandOutput{}, err
			}
			defer tx.Rollback()
			txStores := params.Stores.WithTx(tx)
			if durableCommand {
				if err := params.Durable.Admit(commandCtx, txStores); err != nil {
					return CommandOutput{}, err
				}
			}
			outcome, err := params.Mutate(commandCtx, txStores, execution)
			if err != nil {
				return CommandOutput{}, err
			}

			// Step 3: For a no-op mutation, either commit only the durable HTTP
			// response (so retries replay identically without bumping StateVersion)
			// or mark the sequencer command a pure no-op.
			if outcome.Noop {
				if durableCommand {
					if err := saveDurableHTTPResult(commandCtx, params.Durable, txStores, command, commandID, params.Response, outcome.Value); err != nil {
						return CommandOutput{}, err
					}
					if err := execution.CommitNoop(tx); err != nil {
						return CommandOutput{}, err
					}
					return CommandOutput{Value: DurableHTTPMutationResult[T]{Value: outcome.Value, CommandID: commandID}}, nil
				}
				if err := execution.MarkNoop(); err != nil {
					return CommandOutput{}, err
				}
				return CommandOutput{Value: DurableHTTPMutationResult[T]{Value: outcome.Value, CommandID: commandID}}, nil
			}

			// Step 4: For a state-changing mutation, persist the durable record in
			// the same transaction before execution.Commit publishes the reserved
			// StateVersion and runs any post-commit local invalidation.
			if durableCommand {
				if err := saveDurableHTTPResult(commandCtx, params.Durable, txStores, command, commandID, params.Response, outcome.Value); err != nil {
					return CommandOutput{}, err
				}
			}
			if _, err := execution.Commit(tx); err != nil {
				return CommandOutput{}, err
			}
			if outcome.AfterCommit != nil {
				outcome.AfterCommit()
			}
			return CommandOutput{Value: DurableHTTPMutationResult[T]{Value: outcome.Value, CommandID: commandID}}, nil
		},
	})
	if err != nil {
		return DurableHTTPMutationResult[T]{}, err
	}
	result, ok := completion.Value.(DurableHTTPMutationResult[T])
	if !ok {
		return DurableHTTPMutationResult[T]{}, unavailable
	}
	return result, nil
}

// saveDurableHTTPResult encodes the caller's canonical HTTP outcome and saves
// it in the active transaction before commit.
func saveDurableHTTPResult[T any](
	ctx context.Context,
	durable *DurableIdempotency,
	txStores *store.Stores,
	command HTTPMutationCommand,
	commandID int64,
	response func(T) (int, any, store.IdempotencyHeaders),
	value T,
) error {
	status, data, headers := response(value)
	body, err := DurableResponseBody(status, data)
	if err != nil {
		return err
	}
	return durable.Save(ctx, txStores, command.Identity, command.IdempotencyKey, CanonicalCommandResult{
		CommandID: commandID,
		Status:    status,
		Body:      body,
		Headers:   headers,
	})
}
