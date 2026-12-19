package store

import (
	"context"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/snowflake"
)

// InviteStore provides persistence for registration invite codes.
type InviteStore struct {
	q     *db.Queries
	idGen *snowflake.IDGenerator
	now   func() int64
}

// Now returns the store's injected Unix-millisecond clock.
func (s *InviteStore) Now() int64 { return s.now() }

// Create inserts an invite with maxUses initial capacity and returns it.
// expiresAt and createdBy may be nil.
func (s *InviteStore) Create(ctx context.Context, codeHash, roleKey string, maxUses int64, expiresAt, createdBy *int64) (*db.Invite, error) {
	id, err := s.idGen.Next()
	if err != nil {
		return nil, err
	}
	inv, err := s.q.CreateInvite(ctx, db.CreateInviteParams{
		ID:        id,
		CodeHash:  codeHash,
		RoleKey:   roleKey,
		MaxUses:   maxUses,
		UsesLeft:  maxUses,
		ExpiresAt: nullInt64(expiresAt),
		CreatedBy: nullInt64(createdBy),
		CreatedAt: s.now(),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &inv, nil
}

// GetByCodeHash returns the invite for a code hash, or ErrNotFound.
func (s *InviteStore) GetByCodeHash(ctx context.Context, codeHash string) (*db.Invite, error) {
	inv, err := s.q.GetInviteByCodeHash(ctx, db.GetInviteByCodeHashParams{
		CodeHash: codeHash,
		Now:      s.now(),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &inv, nil
}

// Consume atomically decrements uses_left. An exhausted or missing invite is
// reported as ErrNotFound.
func (s *InviteStore) Consume(ctx context.Context, id int64) (*db.Invite, error) {
	inv, err := s.q.ConsumeInvite(ctx, db.ConsumeInviteParams{
		ID:  id,
		Now: s.now(),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &inv, nil
}

// Delete removes an invite by ID.
func (s *InviteStore) Delete(ctx context.Context, id int64) error {
	_, err := s.q.DeleteInvite(ctx, id)
	return mapError(err)
}

// List returns invites ordered by ID descending using keyset pagination. A
// cursorID of 0 starts from the newest invite.
func (s *InviteStore) List(ctx context.Context, cursorID, limit int64) ([]db.Invite, error) {
	invites, err := s.q.ListInvites(ctx, db.ListInvitesParams{CursorID: cursorID, Limit: limit})
	if err != nil {
		return nil, mapError(err)
	}
	return invites, nil
}

// Count returns the total number of persisted invites.
func (s *InviteStore) Count(ctx context.Context) (int64, error) {
	count, err := s.q.CountInvites(ctx)
	if err != nil {
		return 0, mapError(err)
	}
	return count, nil
}
