package store

import (
	"context"
	"database/sql"

	"zephyr.vox/server/ce/internal/db"
)

// ZephyrPassStore persists external ZephyrPass account bindings and consumed
// zero-config ticket JTIs.
type ZephyrPassStore struct {
	q   *db.Queries
	now func() int64
}

// GetBySub returns the ZephyrPass account metadata for sub, or ErrNotFound.
func (s *ZephyrPassStore) GetBySub(ctx context.Context, sub string) (*db.ZephyrpassAccount, error) {
	acct, err := s.q.GetZephyrPassAccountBySub(ctx, sub)
	if err != nil {
		return nil, mapError(err)
	}
	return &acct, nil
}

// GetByUserID returns the ZephyrPass account metadata for userID, or ErrNotFound.
func (s *ZephyrPassStore) GetByUserID(ctx context.Context, userID int64) (*db.ZephyrpassAccount, error) {
	acct, err := s.q.GetZephyrPassAccountByUserID(ctx, userID)
	if err != nil {
		return nil, mapError(err)
	}
	return &acct, nil
}

// List returns all ZephyrPass accounts ordered by local user ID.
func (s *ZephyrPassStore) List(ctx context.Context) ([]db.ZephyrpassAccount, error) {
	items, err := s.q.ListZephyrPassAccounts(ctx)
	if err != nil {
		return nil, mapError(err)
	}
	return items, nil
}

// UpdateProfileVersion records the mirrored ZephyrPass profile_version.
func (s *ZephyrPassStore) UpdateProfileVersion(ctx context.Context, userID, profileVersion int64) error {
	return mapError(s.q.UpdateZephyrPassProfileVersion(ctx, db.UpdateZephyrPassProfileVersionParams{
		ProfileVersion: profileVersion,
		SyncedAt:       s.now(),
		UserID:         userID,
	}))
}

// UpdateAvatarHash records the SHA-256 hex digest of the locally cached avatar
// object, or clears it when hash is nil.
func (s *ZephyrPassStore) UpdateAvatarHash(ctx context.Context, userID int64, hash *string) error {
	return mapError(s.q.UpdateZephyrPassAvatarHash(ctx, db.UpdateZephyrPassAvatarHashParams{
		AvatarHash: nullString(hash),
		SyncedAt:   s.now(),
		UserID:     userID,
	}))
}

// UpdateRemoteStatus records the latest status fetched from ZephyrPass.
func (s *ZephyrPassStore) UpdateRemoteStatus(ctx context.Context, userID int64, status string) error {
	return mapError(s.q.UpdateZephyrPassRemoteStatus(ctx, db.UpdateZephyrPassRemoteStatusParams{
		RemoteStatus: status,
		SyncedAt:     s.now(),
		UserID:       userID,
	}))
}

// UpdateRemoteAuthVersion records the latest ZephyrPass auth_version seen on a ticket.
func (s *ZephyrPassStore) UpdateRemoteAuthVersion(ctx context.Context, userID, version int64) error {
	return mapError(s.q.UpdateZephyrPassRemoteAuthVersion(ctx, db.UpdateZephyrPassRemoteAuthVersionParams{
		RemoteAuthVersion: version,
		SyncedAt:          s.now(),
		UserID:            userID,
	}))
}

// ConsumeTicketJTI atomically marks jti as redeemed until expiresAt (Unix ms).
// It returns true if this call inserted the row, or false if jti was already used.
func (s *ZephyrPassStore) ConsumeTicketJTI(ctx context.Context, jti string, expiresAt int64) (bool, error) {
	rows, err := s.q.ConsumeTicketJTI(ctx, db.ConsumeTicketJTIParams{
		Jti:       jti,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		return false, mapError(err)
	}
	return rows == 1, nil
}

// HasConsumedTicketJTI reports whether jti is already recorded as redeemed.
func (s *ZephyrPassStore) HasConsumedTicketJTI(ctx context.Context, jti string) (bool, error) {
	count, err := s.q.HasConsumedTicketJTI(ctx, jti)
	if err != nil {
		return false, mapError(err)
	}
	return count > 0, nil
}

// DeleteExpiredTicketJTIs removes consumed ticket markers whose expiry has passed.
func (s *ZephyrPassStore) DeleteExpiredTicketJTIs(ctx context.Context, nowMS int64) (int64, error) {
	rows, err := s.q.DeleteExpiredTicketJTIs(ctx, nowMS)
	if err != nil {
		return 0, mapError(err)
	}
	return rows, nil
}

// SetZephyrPassIssuer records issuer if the installation has not yet bound one,
// or verifies exact equality when already bound. Returning ErrConflict prevents
// mixing identities from two different ZephyrPass instances in one database.
func (s *InstallationStore) SetOrVerifyZephyrPassIssuer(ctx context.Context, issuer string) error {
	state, err := s.Get(ctx)
	if err != nil {
		return err
	}
	if !state.ZephyrpassIssuer.Valid || state.ZephyrpassIssuer.String == "" {
		rows, err := s.q.SetInstallationZephyrPassIssuer(ctx, sql.NullString{String: issuer, Valid: true})
		if err != nil {
			return mapError(err)
		}
		if rows == 1 {
			return nil
		}
		state, err = s.Get(ctx)
		if err != nil {
			return err
		}
	}
	if state.ZephyrpassIssuer.String != issuer {
		return ErrConflict
	}
	return nil
}
