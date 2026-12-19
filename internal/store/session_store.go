package store

import (
	"context"
	"database/sql"
	"errors"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/snowflake"
)

// SessionStore provides persistence for per-device login sessions.
type SessionStore struct {
	q     *db.Queries
	idGen *snowflake.IDGenerator
	now   func() int64
}

// Now returns the current store wall-clock time in Unix milliseconds.
func (s *SessionStore) Now() int64 { return s.now() }

// Upsert creates a session for a device, or replaces the existing one for the
// same (user, device) pair while clearing any previous token hash and grace
// metadata. Concurrent upserts for the same device are serialized by SQLite;
// the last writer wins.
func (s *SessionStore) Upsert(ctx context.Context, userID int64, deviceID, tokenHash string, expiresAt int64) (*db.Session, error) {
	id, err := s.idGen.Next()
	if err != nil {
		return nil, err
	}
	now := s.now()
	sess, err := s.q.UpsertSession(ctx, db.UpsertSessionParams{
		ID:                  id,
		UserID:              userID,
		DeviceID:            deviceID,
		TokenHash:           tokenHash,
		PrevTokenHash:       nullString(nil),
		GraceIdempotencyKey: nullString(nil),
		GraceExpiresAt:      nullInt64(nil),
		ExpiresAt:           expiresAt,
		LastUsedAt:          now,
		CreatedAt:           now,
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &sess, nil
}

// GetByTokenHash returns the session owning the token hash, or ErrNotFound.
func (s *SessionStore) GetByTokenHash(ctx context.Context, tokenHash string) (*db.Session, error) {
	sess, err := s.q.GetSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		return nil, mapError(err)
	}
	return &sess, nil
}

// GetByAnyTokenHash returns the session whose current or immediately previous
// refresh-token hash matches tokenHash, or ErrNotFound. Refresh reuse handling
// uses it to identify the user before acquiring that user's mutation barrier.
func (s *SessionStore) GetByAnyTokenHash(ctx context.Context, tokenHash string) (*db.Session, error) {
	sess, err := s.q.GetSessionByAnyTokenHash(ctx, tokenHash)
	if err != nil {
		return nil, mapError(err)
	}
	return &sess, nil
}

// GetByID returns the session with the given ID, or ErrNotFound.
func (s *SessionStore) GetByID(ctx context.Context, id int64) (*db.Session, error) {
	sess, err := s.q.GetSessionByID(ctx, id)
	if err != nil {
		return nil, mapError(err)
	}
	return &sess, nil
}

// Rotate moves a session to a new refresh token and records a crash-safe SQLite
// grace window keyed by graceKey until graceExpiresAt.
//
// Process:
//  1. Attempt an atomic primary rotation matching token_hash = oldTokenHash and
//     expires_at > now. On success, prev_token_hash becomes oldTokenHash and
//     grace metadata is persisted for retries with the same Idempotency-Key.
//  2. If oldTokenHash is not the current token and graceKey is non-empty,
//     attempt an atomic grace rotation matching prev_token_hash = oldTokenHash,
//     grace_idempotency_key = graceKey, and grace_expires_at > now. On success,
//     token_hash is updated to newTokenHash while prev_token_hash and grace
//     fields stay unchanged so repeated retries within the window remain valid
//     even across process restarts.
//  3. Otherwise, delete any session whose prev_token_hash matches oldTokenHash.
//     A match means a rotated token was replayed without the matching grace key
//     or after the grace window expired, returning ErrSessionReused; zero rows
//     means the token is unknown or expired, returning ErrNotFound.
func (s *SessionStore) Rotate(
	ctx context.Context,
	oldTokenHash, newTokenHash, graceKey string,
	graceExpiresAt, expiresAt, now int64,
) (*db.Session, error) {
	if now <= 0 {
		now = s.now()
	}
	var graceKeyArg sql.NullString
	var graceExpArg sql.NullInt64
	if graceKey != "" && graceExpiresAt > now {
		graceKeyArg = sql.NullString{String: graceKey, Valid: true}
		graceExpArg = sql.NullInt64{Int64: graceExpiresAt, Valid: true}
	}

	rotated, err := s.q.RotateSession(ctx, db.RotateSessionParams{
		NewTokenHash:        newTokenHash,
		GraceIdempotencyKey: graceKeyArg,
		GraceExpiresAt:      graceExpArg,
		LastUsedAt:          now,
		ExpiresAt:           expiresAt,
		OldTokenHash:        oldTokenHash,
		Now:                 now,
	})
	if err == nil {
		return &rotated, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, mapError(err)
	}

	if graceKey != "" {
		graced, err := s.q.RotateSessionGrace(ctx, db.RotateSessionGraceParams{
			NewTokenHash:        newTokenHash,
			LastUsedAt:          now,
			ExpiresAt:           expiresAt,
			OldTokenHash:        oldTokenHash,
			GraceIdempotencyKey: graceKey,
			Now:                 now,
		})
		if err == nil {
			return &graced, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, mapError(err)
		}
	}

	// Not the current token and not a valid grace retry. If it matches the
	// previous token hash, a rotated-away token was replayed: revoke the session.
	n, err := s.q.DeleteSessionByPrevTokenHash(ctx, nullString(&oldTokenHash))
	if err != nil {
		return nil, mapError(err)
	}
	if n == 0 {
		return nil, ErrNotFound
	}
	return nil, ErrSessionReused
}

// Delete removes a session by ID.
func (s *SessionStore) Delete(ctx context.Context, id int64) error {
	return mapError(s.q.DeleteSession(ctx, id))
}

// DeleteByTokenHash removes a session by its current token hash.
func (s *SessionStore) DeleteByTokenHash(ctx context.Context, tokenHash string) error {
	return mapError(s.q.DeleteSessionByTokenHash(ctx, tokenHash))
}

// ListByUser returns all sessions of a user, most recently used first.
func (s *SessionStore) ListByUser(ctx context.Context, userID int64) ([]db.Session, error) {
	sessions, err := s.q.ListSessionsByUser(ctx, userID)
	if err != nil {
		return nil, mapError(err)
	}
	return sessions, nil
}

// DeleteUserSessions revokes every session of a user.
func (s *SessionStore) DeleteUserSessions(ctx context.Context, userID int64) error {
	return mapError(s.q.DeleteUserSessions(ctx, userID))
}

// DeleteExpired removes sessions whose expiry is before the given timestamp and
// returns the number of deleted rows.
func (s *SessionStore) DeleteExpired(ctx context.Context, before int64) (int64, error) {
	n, err := s.q.DeleteExpiredSessions(ctx, before)
	if err != nil {
		return 0, mapError(err)
	}
	return n, nil
}
