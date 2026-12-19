package store

import (
	"context"
	"database/sql"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/snowflake"
)

const (
	// AuthSourceLocal marks accounts backed by local_credentials.
	AuthSourceLocal = "local"
	// AuthSourceZephyrPass marks accounts backed by zephyrpass_accounts.
	AuthSourceZephyrPass = "zephyrpass"
)

// LocalUser pairs a core user row with its local password hash.
type LocalUser struct {
	User         *db.User
	PasswordHash string
}

// UserStore provides persistence for user accounts and their credentials.
type UserStore struct {
	conn  *sql.DB
	q     *db.Queries
	idGen *snowflake.IDGenerator
	now   func() int64
}

// CreateUser inserts a local user and its credential row inside one
// transaction and returns the created user. A duplicate local username
// (case-insensitive) is reported as ErrConflict.
func (s *UserStore) CreateUser(ctx context.Context, username, passwordHash, nickname string, avatar *string) (*db.User, error) {
	id, err := s.idGen.Next()
	if err != nil {
		return nil, err
	}
	now := s.now()
	insert := func(q *db.Queries) (*db.User, error) {
		user, err := q.CreateUser(ctx, db.CreateUserParams{
			ID:         id,
			AuthSource: AuthSourceLocal,
			Username:   username,
			Nickname:   nickname,
			Avatar:     nullString(avatar),
			AvatarHash: nullString(nil),
			CreatedAt:  now,
			UpdatedAt:  now,
		})
		if err != nil {
			return nil, mapError(err)
		}
		if err := q.CreateLocalCredential(ctx, db.CreateLocalCredentialParams{
			UserID:       user.ID,
			PasswordHash: passwordHash,
		}); err != nil {
			return nil, mapError(err)
		}
		return &user, nil
	}
	if s.conn == nil {
		return insert(s.q)
	}
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	user, err := insert(db.New(tx))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return user, nil
}

// CreateZephyrPassUser inserts a ZephyrPass-backed user row and its linked
// zephyrpass_accounts metadata inside one transaction. A duplicate sub is
// reported as ErrConflict.
func (s *UserStore) CreateZephyrPassUser(
	ctx context.Context,
	sub, username, nickname string,
	profileVersion, remoteAuthVersion int64,
) (*db.User, *db.ZephyrpassAccount, error) {
	id, err := s.idGen.Next()
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	insert := func(q *db.Queries) (*db.User, *db.ZephyrpassAccount, error) {
		user, err := q.CreateUser(ctx, db.CreateUserParams{
			ID:         id,
			AuthSource: AuthSourceZephyrPass,
			Username:   username,
			Nickname:   nickname,
			CreatedAt:  now,
			UpdatedAt:  now,
		})
		if err != nil {
			return nil, nil, mapError(err)
		}
		acct, err := q.CreateZephyrPassAccount(ctx, db.CreateZephyrPassAccountParams{
			UserID:            user.ID,
			Sub:               sub,
			ProfileVersion:    profileVersion,
			RemoteStatus:      "active",
			RemoteAuthVersion: remoteAuthVersion,
			SyncedAt:          now,
		})
		if err != nil {
			return nil, nil, mapError(err)
		}
		return &user, &acct, nil
	}
	if s.conn == nil {
		return insert(s.q)
	}
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	user, acct, err := insert(db.New(tx))
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return user, acct, nil
}

// GetUserByID returns the user with the given ID, or ErrNotFound.
func (s *UserStore) GetUserByID(ctx context.Context, id int64) (*db.User, error) {
	user, err := s.q.GetUserByID(ctx, id)
	if err != nil {
		return nil, mapError(err)
	}
	return &user, nil
}

// GetLocalUserByUsername looks up a local account by case-insensitive username
// together with its Argon2id password hash, or returns ErrNotFound.
func (s *UserStore) GetLocalUserByUsername(ctx context.Context, username string) (*LocalUser, error) {
	row, err := s.q.GetLocalUserByUsername(ctx, username)
	if err != nil {
		return nil, mapError(err)
	}
	return &LocalUser{
		User: &db.User{
			ID:          row.ID,
			AuthSource:  row.AuthSource,
			Username:    row.Username,
			Nickname:    row.Nickname,
			Avatar:      row.Avatar,
			AvatarHash:  row.AvatarHash,
			AuthVersion: row.AuthVersion,
			BannedAt:    row.BannedAt,
			LastLoginAt: row.LastLoginAt,
			CreatedAt:   row.CreatedAt,
			UpdatedAt:   row.UpdatedAt,
		},
		PasswordHash: row.PasswordHash,
	}, nil
}

// GetLocalPasswordHash returns the password hash for a local account, or
// ErrNotFound when the user does not exist or is externally managed.
func (s *UserStore) GetLocalPasswordHash(ctx context.Context, userID int64) (string, error) {
	hash, err := s.q.GetLocalPasswordHash(ctx, userID)
	if err != nil {
		return "", mapError(err)
	}
	return hash, nil
}

// UpdateNickname changes a user's nickname and returns the updated user.
// It never touches the avatar column; avatar changes go through SetAvatar.
func (s *UserStore) UpdateNickname(ctx context.Context, id int64, nickname string) (*db.User, error) {
	user, err := s.q.UpdateUserNickname(ctx, db.UpdateUserNicknameParams{
		Nickname:  nickname,
		UpdatedAt: s.now(),
		ID:        id,
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &user, nil
}

// UpdateIdentity updates both username and nickname for a user (used when
// mirroring ZephyrPass public profile updates).
func (s *UserStore) UpdateIdentity(ctx context.Context, id int64, username, nickname string) (*db.User, error) {
	user, err := s.q.UpdateUserIdentity(ctx, db.UpdateUserIdentityParams{
		Username:  username,
		Nickname:  nickname,
		UpdatedAt: s.now(),
		ID:        id,
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &user, nil
}

// SetAvatar sets the user's avatar object name and SHA-256 hex digest, or
// clears both when avatar is nil. It returns the updated user.
func (s *UserStore) SetAvatar(ctx context.Context, id int64, avatar, avatarHash *string) (*db.User, error) {
	if avatar == nil {
		avatarHash = nil
	}
	user, err := s.q.SetUserAvatar(ctx, db.SetUserAvatarParams{
		Avatar:     nullString(avatar),
		AvatarHash: nullString(avatarHash),
		UpdatedAt:  s.now(),
		ID:         id,
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &user, nil
}

// SetPasswordHash replaces a local user's password hash and bumps auth_version,
// invalidating previously issued access tokens. It returns ErrNotFound when no
// local credential row exists for id.
func (s *UserStore) SetPasswordHash(ctx context.Context, id int64, passwordHash string) error {
	update := func(q *db.Queries) error {
		rows, err := q.SetLocalPasswordHash(ctx, db.SetLocalPasswordHashParams{
			PasswordHash: passwordHash,
			UserID:       id,
		})
		if err != nil {
			return mapError(err)
		}
		if rows == 0 {
			return ErrNotFound
		}
		return mapError(q.BumpUserAuthVersion(ctx, db.BumpUserAuthVersionParams{
			UpdatedAt: s.now(),
			ID:        id,
		}))
	}
	if s.conn == nil {
		return update(s.q)
	}
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := update(db.New(tx)); err != nil {
		return err
	}
	return tx.Commit()
}

// TouchLastLogin records the current time as last_login_at.
func (s *UserStore) TouchLastLogin(ctx context.Context, id int64) error {
	now := s.now()
	return mapError(s.q.TouchUserLastLogin(ctx, db.TouchUserLastLoginParams{
		LastLoginAt: sql.NullInt64{Int64: now, Valid: true},
		UpdatedAt:   now,
		ID:          id,
	}))
}

// Ban soft-bans the user by setting banned_at to the current time.
func (s *UserStore) Ban(ctx context.Context, id int64) error {
	now := s.now()
	return mapError(s.q.SetUserBanned(ctx, db.SetUserBannedParams{
		BannedAt:  sql.NullInt64{Int64: now, Valid: true},
		UpdatedAt: now,
		ID:        id,
	}))
}

// Unban clears the user's banned_at.
func (s *UserStore) Unban(ctx context.Context, id int64) error {
	now := s.now()
	return mapError(s.q.SetUserBanned(ctx, db.SetUserBannedParams{
		BannedAt:  sql.NullInt64{},
		UpdatedAt: now,
		ID:        id,
	}))
}

// BumpAuthVersion invalidates previously issued access tokens for the user.
// Callers that also need refresh tokens dead must revoke the user's sessions.
func (s *UserStore) BumpAuthVersion(ctx context.Context, id int64) error {
	return mapError(s.q.BumpUserAuthVersion(ctx, db.BumpUserAuthVersionParams{
		UpdatedAt: s.now(),
		ID:        id,
	}))
}

// ListUsers returns users ordered by ID descending using keyset pagination. A
// cursorID of 0 starts from the newest user.
func (s *UserStore) ListUsers(ctx context.Context, cursorID, limit int64) ([]db.User, error) {
	users, err := s.q.ListUsers(ctx, db.ListUsersParams{CursorID: cursorID, Limit: limit})
	if err != nil {
		return nil, mapError(err)
	}
	return users, nil
}

// Count returns the total number of persisted users.
func (s *UserStore) Count(ctx context.Context) (int64, error) {
	count, err := s.q.CountUsers(ctx)
	if err != nil {
		return 0, mapError(err)
	}
	return count, nil
}

// ListAll returns every user in ascending ID order for a consistent internal
// state projection. HTTP pagination must use ListUsers instead.
func (s *UserStore) ListAll(ctx context.Context) ([]db.User, error) {
	users, err := s.q.ListAllUsers(ctx)
	if err != nil {
		return nil, mapError(err)
	}
	return users, nil
}

// Delete removes a user row. Credentials, ZephyrPass account metadata, sessions,
// and role bindings cascade; invites created by the user keep created_by NULL.
func (s *UserStore) Delete(ctx context.Context, id int64) error {
	_, err := s.q.DeleteUser(ctx, id)
	return mapError(err)
}
