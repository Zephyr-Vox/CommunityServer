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
	// ErrInvalidDuration is returned when duration_ms is non-positive.
	ErrInvalidDuration = errors.New("auth: duration_ms must be positive")
)

// DefaultInviteTTL is how long an invite stays valid when the admin does not
// set duration_ms (24 hours).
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
// idempotency on invite writes.
func (s *InviteService) SetStateCommandRuntime(runtime *StateMutationRuntime) {
	s.runtime = runtime
}

// NewInviteService returns an InviteService. The now function supplies Unix
// milliseconds and is injectable for deterministic tests.
func NewInviteService(stores *store.Stores, principals *PrincipalCache, now func() int64) *InviteService {
	return &InviteService{stores: stores, principals: principals, now: now}
}

// Create generates an 8-character [0-9A-Z] code and stores its digest.
// Defaults: roleKey = member, maxUses = 1, duration = DefaultInviteTTL.
// An explicit durationMS must be strictly positive.
func (s *InviteService) Create(ctx context.Context, createdBy int64, roleKey string, maxUses int64, durationMS *int64) (string, *db.Invite, error) {
	if roleKey == "" {
		roleKey = memberRole
	}
	if maxUses <= 0 {
		maxUses = 1
	}
	var expiry int64
	if durationMS == nil {
		expiry = s.now() + DefaultInviteTTL.Milliseconds()
	} else if *durationMS <= 0 {
		return "", nil, ErrInvalidDuration
	} else {
		expiry = s.now() + *durationMS
	}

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
			inv, err := txStores.Invites.Create(commandCtx, sha256Hex(code), role.Key, maxUses, &expiry, &createdBy)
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
	inv, err := txStores.Invites.Create(ctx, sha256Hex(code), role.Key, maxUses, &expiry, &createdBy)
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

// List returns invites ordered by ID descending using keyset pagination,
// returning the page items, optional next cursor ID (0 on the final page), and
// total invite count. A zero cursorID starts from the first page.
func (s *InviteService) List(ctx context.Context, cursorID, limit int64) ([]db.Invite, int64, int64, error) {
	total, err := s.stores.Invites.Count(ctx)
	if err != nil {
		return nil, 0, 0, err
	}
	invites, err := s.stores.Invites.List(ctx, cursorID, limit+1)
	if err != nil {
		return nil, 0, 0, err
	}
	var nextCursorID int64
	if int64(len(invites)) > limit {
		invites = invites[:limit]
		nextCursorID = invites[len(invites)-1].ID
	}
	return invites, nextCursorID, total, nil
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
