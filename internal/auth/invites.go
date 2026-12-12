package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"time"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/rbac"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

var (
	// ErrUnknownRole is returned when an invite requests a role that is not
	// defined in the database or requests the protected owner role.
	ErrUnknownRole = errors.New("auth: unknown role")
	// ErrInvalidExpiry is returned when expires_at is not in the future.
	ErrInvalidExpiry = errors.New("auth: expires_at must be in the future")
)

// DefaultInviteTTL is how long an invite stays valid when the admin does not
// set an expiry (24 hours).
const DefaultInviteTTL = 24 * time.Hour

const inviteAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// InviteCreateResult bundles a generated invite code with its persisted row.
type InviteCreateResult struct {
	Code   string
	Invite *db.Invite
}

// InviteService creates registration invite codes. The plaintext code is
// returned exactly once; the store only ever sees its SHA-256 digest.
type InviteService struct {
	stores     *store.Stores
	principals *PrincipalCache
	now        func() int64
	runtime    *StateMutationRuntime
}

// SetStateCommandRuntime installs the ordered mutation runtime used for durable
// idempotency and state headers on invite writes.
func (s *InviteService) SetStateCommandRuntime(runtime *StateMutationRuntime) {
	s.runtime = runtime
}

// NewInviteService returns an InviteService. The now function supplies Unix
// milliseconds and is injectable for deterministic tests.
func NewInviteService(stores *store.Stores, principals *PrincipalCache, now func() int64) *InviteService {
	return &InviteService{stores: stores, principals: principals, now: now}
}

// Create generates an 8-character [0-9A-Z] code and stores its digest.
// Defaults: role = member, uses = 1, expires in DefaultInviteTTL. An
// explicit expiresAt must be in the future.
func (s *InviteService) Create(ctx context.Context, createdBy int64, roleKey string, uses int64, expiresAt *int64) (string, *db.Invite, error) {
	// Validate request-local fields before generating the one-time secret.
	// Role validation stays in the transaction with the authorization recheck,
	// so concurrent role/configuration changes cannot affect the created invite.
	if roleKey == "" {
		roleKey = memberRole
	}
	if uses <= 0 {
		uses = 1
	}
	if expiresAt == nil {
		expiry := s.now() + DefaultInviteTTL.Milliseconds()
		expiresAt = &expiry
	} else if *expiresAt <= s.now() {
		return "", nil, ErrInvalidExpiry
	}

	// The plaintext code is the only secret here: it is returned to the caller
	// once and only its SHA-256 digest is stored in the invites table.
	code, err := generateInviteCode()
	if err != nil {
		return "", nil, err
	}
	if s.runtime != nil {
		value, err := s.runtime.Run(ctx, []int64{createdBy}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			if err := requireServerPermission(commandCtx, txStores, createdBy, rbac.PermInviteManage); err != nil {
				return AccountMutationResult{}, err
			}
			role, err := txStores.Roles.Get(commandCtx, roleKey)
			if errors.Is(err, store.ErrNotFound) || roleKey == ownerRole {
				return AccountMutationResult{}, ErrUnknownRole
			}
			if err != nil {
				return AccountMutationResult{}, err
			}
			inv, err := txStores.Invites.Create(commandCtx, sha256Hex(code), role.Key, uses, expiresAt, &createdBy)
			if err != nil {
				return AccountMutationResult{}, err
			}
			return AccountMutationResult{
				Value:  &InviteCreateResult{Code: code, Invite: inv},
				Change: StateChange{UserID: createdBy},
				Noop:   true,
			}, nil
		})
		if err != nil {
			return "", nil, err
		}
		if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
			return "", nil, nil
		}
		res, ok := value.(*InviteCreateResult)
		if !ok || res == nil {
			return "", nil, errors.New("auth: invite runtime returned invalid result")
		}
		return res.Code, res.Invite, nil
	}
	unlock := s.principals.LockMutation(createdBy)
	defer unlock()
	tx, err := s.stores.BeginTx(ctx)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback()
	txStores := s.stores.WithTx(tx)
	if err := requireServerPermission(ctx, txStores, createdBy, rbac.PermInviteManage); err != nil {
		return "", nil, err
	}
	role, err := txStores.Roles.Get(ctx, roleKey)
	if errors.Is(err, store.ErrNotFound) || roleKey == ownerRole {
		return "", nil, ErrUnknownRole
	}
	if err != nil {
		return "", nil, err
	}
	inv, err := txStores.Invites.Create(ctx, sha256Hex(code), role.Key, uses, expiresAt, &createdBy)
	if err != nil {
		return "", nil, err
	}
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	return code, inv, nil
}

// generateInviteCode returns a random invite code suitable for hashing.
func generateInviteCode() (string, error) {
	alphabetLen := big.NewInt(int64(len(inviteAlphabet)))
	b := make([]byte, 8)
	for i := range b {
		n, err := rand.Int(rand.Reader, alphabetLen)
		if err != nil {
			return "", err
		}
		b[i] = inviteAlphabet[n.Int64()]
	}
	return string(b), nil
}

// List returns invites ordered by creation time descending with
// limit/offset pagination and the total invite count.
func (s *InviteService) List(ctx context.Context, limit, offset int64) ([]db.Invite, int64, error) {
	total, err := s.stores.Invites.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	invites, err := s.stores.Invites.List(ctx, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	return invites, total, nil
}

// Delete removes an invite by ID after actorID is confirmed to still have
// invite.manage in the write transaction.
func (s *InviteService) Delete(ctx context.Context, actorID, id int64) error {
	if s.runtime != nil {
		_, err := s.runtime.Run(ctx, []int64{actorID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			if err := requireServerPermission(commandCtx, txStores, actorID, rbac.PermInviteManage); err != nil {
				return AccountMutationResult{}, err
			}
			if err := txStores.Invites.Delete(commandCtx, id); err != nil {
				return AccountMutationResult{}, err
			}
			return AccountMutationResult{
				Change: StateChange{UserID: actorID},
				Noop:   true,
			}, nil
		})
		if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
			return nil
		}
		return err
	}
	unlock := s.principals.LockMutation(actorID)
	defer unlock()
	return runTx(ctx, s.stores, func(tx *store.Stores) error {
		if err := requireServerPermission(ctx, tx, actorID, rbac.PermInviteManage); err != nil {
			return err
		}
		return tx.Invites.Delete(ctx, id)
	})
}
