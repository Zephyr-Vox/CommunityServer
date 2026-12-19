package auth

import (
	"context"
	"errors"
	"sync"
	"time"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/rbac"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

const refreshGraceTTL = 30 * time.Second

var (
	// ErrInvalidCredentials is returned when the username or password is wrong.
	ErrInvalidCredentials = errors.New("auth: invalid credentials")
	// ErrUserBanned is returned when a banned user attempts to log in or refresh.
	ErrUserBanned = errors.New("auth: user banned")
	// ErrInvalidRefresh is returned when a refresh token is unknown, expired,
	// or revoked.
	ErrInvalidRefresh = errors.New("auth: invalid refresh token")
	// ErrRefreshReused is returned when a previously rotated refresh token is
	// presented outside the idempotent retry grace window.
	ErrRefreshReused = errors.New("auth: refresh token reused")
	// ErrWrongPassword is returned when the current password does not match.
	ErrWrongPassword = errors.New("auth: wrong current password")
)

// TokenPair is the result of a successful login or refresh.
type TokenPair struct {
	AccessToken       string
	RefreshToken      string
	AccessExpiresInMS int64
	AccessExpiresAt   int64
	ServerTime        int64
}

type refreshGraceKey struct {
	sessionID      int64
	prevTokenHash  string
	idempotencyKey string
}

type refreshGraceEntry struct {
	pair      TokenPair
	expiresAt int64
}

// LoginResult augments a TokenPair with the authenticated user.
type LoginResult struct {
	TokenPair
	User *db.User
}

// AuthService orchestrates the authentication flows on top of the stores.
// It never reads roles: those are resolved per request through the principal
// cache by the resolver.
type AuthService struct {
	stores       *store.Stores
	users        *store.UserStore
	sessions     *store.SessionStore
	principals   *PrincipalCache
	secret       []byte
	accessTTL    time.Duration
	refreshTTL   time.Duration
	authMode     AuthMode
	now          func() int64 // Unix milliseconds, injectable for tests
	connections  ConnectionRevoker
	gate         MutationGate
	runtime      *StateMutationRuntime
	graceMu      sync.Mutex
	refreshGrace map[refreshGraceKey]refreshGraceEntry
}

// SetAuthMode configures which auth sources Login and Refresh accept.
func (s *AuthService) SetAuthMode(mode AuthMode) {
	if mode == "" {
		mode = AuthModeHybrid
	}
	s.authMode = mode
}

// SetConnectionRevoker installs the lifecycle owner used by session and
// account revocations. Server assembly calls it before routes accept requests;
// a nil value leaves the service usable for HTTP-only tests.
func (s *AuthService) SetConnectionRevoker(revoker ConnectionRevoker) {
	s.connections = revoker
}

// SetStateMutationGate installs the process-wide persistent mutation gate.
func (s *AuthService) SetStateMutationGate(gate MutationGate) { s.gate = gate }

// SetStateCommandRuntime installs the ordered account mutation runtime. It is
// configured once during server assembly before password mutations are exposed.
func (s *AuthService) SetStateCommandRuntime(runtime *StateMutationRuntime) {
	s.runtime = runtime
}

// NewAuthService returns an AuthService. The now function supplies Unix
// milliseconds and is injectable for deterministic tests.
func NewAuthService(
	stores *store.Stores,
	principals *PrincipalCache,
	secret []byte,
	accessTTL, refreshTTL time.Duration,
	now func() int64,
) *AuthService {
	return &AuthService{
		stores:       stores,
		users:        stores.Users,
		sessions:     stores.Sessions,
		principals:   principals,
		secret:       secret,
		accessTTL:    accessTTL,
		refreshTTL:   refreshTTL,
		authMode:     AuthModeHybrid,
		now:          now,
		refreshGrace: make(map[refreshGraceKey]refreshGraceEntry),
	}
}

// Login authenticates a local user, creates (or replaces) the session for the
// device, and returns a token pair.
func (s *AuthService) Login(ctx context.Context, username, password, deviceID string) (*LoginResult, error) {
	if !s.authMode.AllowsLocal() {
		return nil, ErrMethodDisabled
	}
	local, err := s.users.GetLocalUserByUsername(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		// Burn the same argon2id cost as a real password check so the
		// response time does not let unauthenticated callers enumerate
		// usernames.
		_, _ = VerifyPassword(password, dummyPasswordHash)
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, err
	}

	ok, err := VerifyPassword(password, local.PasswordHash)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrInvalidCredentials
	}
	if local.User.BannedAt.Valid {
		return nil, ErrUserBanned
	}

	s.cleanupExpired(ctx, s.now())
	pair, err := s.issue(ctx, local.User.ID, local.User.AuthVersion, deviceID)
	if err != nil {
		return nil, err
	}
	_ = s.users.TouchLastLogin(ctx, local.User.ID) // best-effort bookkeeping
	return &LoginResult{TokenPair: *pair, User: local.User}, nil
}

// Refresh rotates the session to a new refresh token and issues a fresh
// access token. Within 30 seconds of a rotation, retrying the previous refresh
// token with the same idempotencyKey replays the newly issued pair without
// triggering reuse revocation; presenting the old token with a different or
// missing key, or after the 30-second window, revokes the entire login session.
func (s *AuthService) Refresh(ctx context.Context, refreshToken, idempotencyKey string) (*TokenPair, error) {
	newRefresh, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	now := s.now()
	s.cleanupExpired(ctx, now)
	oldTokenHash := sha256Hex(refreshToken)
	previous, err := s.sessions.GetByAnyTokenHash(ctx, oldTokenHash)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrInvalidRefresh
	}
	if err != nil {
		return nil, err
	}

	// A refresh-token reuse can delete the session. Holding the same user write
	// barrier as WS admission ensures its connection set is later scanned from a
	// single lifecycle linearization point rather than missing an opening socket.
	unlock := s.principals.LockMutation(previous.UserID)
	defer unlock()

	if idempotencyKey != "" {
		if entry, ok := s.lookupRefreshGrace(previous.ID, oldTokenHash, idempotencyKey, now); ok {
			current, err := s.sessions.GetByID(ctx, previous.ID)
			if errors.Is(err, store.ErrNotFound) {
				s.clearRefreshGrace(previous.ID)
				return nil, ErrInvalidRefresh
			}
			if err != nil {
				return nil, err
			}
			if current.ExpiresAt <= now || !current.PrevTokenHash.Valid || current.PrevTokenHash.String != oldTokenHash {
				s.clearRefreshGrace(previous.ID)
			} else {
				user, err := s.users.GetUserByID(ctx, current.UserID)
				if errors.Is(err, store.ErrNotFound) {
					_ = s.sessions.Delete(ctx, current.ID)
					s.clearRefreshGrace(current.ID)
					s.principals.Invalidate(current.UserID)
					s.disconnectLoginSession(current.UserID, current.ID, "account_deleted")
					return nil, ErrInvalidRefresh
				}
				if err != nil {
					return nil, err
				}
				if err := s.checkRefreshAllowed(ctx, current.UserID, current.ID, user); err != nil {
					return nil, err
				}
				replayed := entry.pair
				replayed.ServerTime = now
				replayed.AccessExpiresInMS = max(int64(0), replayed.AccessExpiresAt-now)
				return &replayed, nil
			}
		}
	}

	sess, err := s.sessions.Rotate(ctx, oldTokenHash, sha256Hex(newRefresh), now+s.refreshTTL.Milliseconds())
	if errors.Is(err, store.ErrSessionReused) {
		s.clearRefreshGrace(previous.ID)
		s.principals.Invalidate(previous.UserID)
		s.disconnectLoginSession(previous.UserID, previous.ID, "refresh_reused")
		return nil, ErrRefreshReused
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrInvalidRefresh
	}
	if err != nil {
		return nil, err
	}

	user, err := s.users.GetUserByID(ctx, sess.UserID)
	if errors.Is(err, store.ErrNotFound) {
		_ = s.sessions.Delete(ctx, sess.ID)
		s.clearRefreshGrace(sess.ID)
		s.principals.Invalidate(sess.UserID)
		s.disconnectLoginSession(sess.UserID, sess.ID, "account_deleted")
		return nil, ErrInvalidRefresh
	}
	if err != nil {
		return nil, err
	}
	if err := s.checkRefreshAllowed(ctx, sess.UserID, sess.ID, user); err != nil {
		return nil, err
	}
	s.principals.Invalidate(sess.UserID)

	access, err := SignAccess(s.secret, sess.UserID, user.AuthVersion, sess.ID, s.accessTTL, time.UnixMilli(now))
	if err != nil {
		return nil, err
	}
	accessTTLMS := s.accessTTL.Milliseconds()
	pair := TokenPair{
		AccessToken:       access,
		RefreshToken:      newRefresh,
		AccessExpiresInMS: accessTTLMS,
		AccessExpiresAt:   now + accessTTLMS,
		ServerTime:        now,
	}
	s.clearRefreshGrace(sess.ID)
	if idempotencyKey != "" {
		s.storeRefreshGrace(refreshGraceKey{
			sessionID:      sess.ID,
			prevTokenHash:  oldTokenHash,
			idempotencyKey: idempotencyKey,
		}, pair, now+refreshGraceTTL.Milliseconds(), now)
	}
	return &pair, nil
}

// Logout revokes the session behind the refresh token. Logging out with an
// unknown token is a no-op (idempotent).
func (s *AuthService) Logout(ctx context.Context, refreshToken string) error {
	tokenHash := sha256Hex(refreshToken)
	sess, err := s.sessions.GetByTokenHash(ctx, tokenHash)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}

	unlock := s.principals.LockMutation(sess.UserID)
	defer unlock()
	// Re-verify the exact token hash under the user's mutation barrier before
	// deleting or tearing down live connections: a concurrent Refresh holds the
	// same lock and may have rotated this session to a new refresh token, and
	// DeleteByTokenHash succeeds with 0 rows affected on SQLite.
	current, err := s.sessions.GetByTokenHash(ctx, tokenHash)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	err = s.sessions.DeleteByTokenHash(ctx, tokenHash)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err == nil {
		s.clearRefreshGrace(current.ID)
		s.principals.Invalidate(current.UserID)
		s.disconnectLoginSession(current.UserID, current.ID, "logged_out")
	}
	return err
}

// LogoutByAccessToken verifies an access token and idempotently revokes its
// bound login session. Invalid or expired tokens return an error so callers
// cannot use malformed Authorization headers to probe logout.
func (s *AuthService) LogoutByAccessToken(ctx context.Context, accessToken string) error {
	claims, err := ParseAccess(s.secret, accessToken)
	if err != nil {
		return err
	}
	unlock := s.principals.LockMutation(claims.UserID)
	defer unlock()
	snap, err := s.principals.GetUnderBarrier(ctx, claims.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if claims.Ver != snap.AuthVersion {
		return ErrTokenRevoked
	}
	sess, err := s.sessions.GetByID(ctx, claims.LoginSessionID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if sess.UserID != claims.UserID {
		return nil
	}
	if err := s.sessions.Delete(ctx, sess.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	s.clearRefreshGrace(sess.ID)
	s.principals.Invalidate(claims.UserID)
	s.disconnectLoginSession(claims.UserID, sess.ID, "logged_out")
	return nil
}

// lookupRefreshGrace returns a live grace-window entry if present.
func (s *AuthService) lookupRefreshGrace(sessionID int64, prevTokenHash, idempotencyKey string, now int64) (refreshGraceEntry, bool) {
	s.graceMu.Lock()
	defer s.graceMu.Unlock()
	entry, ok := s.refreshGrace[refreshGraceKey{
		sessionID:      sessionID,
		prevTokenHash:  prevTokenHash,
		idempotencyKey: idempotencyKey,
	}]
	if !ok || entry.expiresAt <= now {
		return refreshGraceEntry{}, false
	}
	return entry, true
}

// storeRefreshGrace records one rotated pair and evicts expired entries.
func (s *AuthService) storeRefreshGrace(key refreshGraceKey, pair TokenPair, expiresAt, now int64) {
	s.graceMu.Lock()
	defer s.graceMu.Unlock()
	if s.refreshGrace == nil {
		s.refreshGrace = make(map[refreshGraceKey]refreshGraceEntry)
	}
	for k, v := range s.refreshGrace {
		if v.expiresAt <= now {
			delete(s.refreshGrace, k)
		}
	}
	s.refreshGrace[key] = refreshGraceEntry{pair: pair, expiresAt: expiresAt}
}

// clearRefreshGrace removes all grace-window entries for one login session.
func (s *AuthService) clearRefreshGrace(sessionID int64) {
	s.graceMu.Lock()
	defer s.graceMu.Unlock()
	for k := range s.refreshGrace {
		if k.sessionID == sessionID {
			delete(s.refreshGrace, k)
		}
	}
}

// ChangePassword atomically replaces a verified user's password hash, bumps
// auth_version, and revokes all sessions before invalidating the principal
// cache. Administrative resets use ResetPassword, which rechecks actor rights.
func (s *AuthService) ChangePassword(ctx context.Context, userID int64, newPasswordHash string) error {
	return s.changePasswordWithExpectedHash(ctx, userID, "", newPasswordHash)
}

// changePasswordWithExpectedHash applies ChangePassword while optionally
// checking inside the write transaction that the user's password hash has not
// changed since old-password verification.
func (s *AuthService) changePasswordWithExpectedHash(ctx context.Context, userID int64, expectedHash, newPasswordHash string) error {
	if s.runtime != nil {
		_, err := s.runtime.Run(ctx, []int64{userID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			if expectedHash != "" {
				currentHash, err := txStores.Users.GetLocalPasswordHash(commandCtx, userID)
				if errors.Is(err, store.ErrNotFound) {
					return AccountMutationResult{}, ErrInvalidCredentials
				}
				if err != nil {
					return AccountMutationResult{}, err
				}
				if currentHash != expectedHash {
					return AccountMutationResult{}, ErrWrongPassword
				}
			}
			if err := txStores.Users.SetPasswordHash(commandCtx, userID, newPasswordHash); err != nil {
				return AccountMutationResult{}, err
			}
			if err := txStores.Sessions.DeleteUserSessions(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			return AccountMutationResult{
				Change:             StateChange{UserID: userID},
				PreparePublication: accountTeardownPreparation(s.connections, userID, "password_changed"),
			}, nil
		})
		if err != nil {
			return err
		}
		if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
			return nil
		}
		return nil
	}
	unlock := s.principals.LockMutation(userID)
	defer unlock()
	release, err := acquireMutation(ctx, s.gate)
	if err != nil {
		return err
	}
	defer release()
	if err := runTx(ctx, s.stores, func(tx *store.Stores) error {
		if expectedHash != "" {
			currentHash, err := tx.Users.GetLocalPasswordHash(ctx, userID)
			if errors.Is(err, store.ErrNotFound) {
				return ErrInvalidCredentials
			}
			if err != nil {
				return err
			}
			if currentHash != expectedHash {
				return ErrWrongPassword
			}
		}
		if err := tx.Users.SetPasswordHash(ctx, userID, newPasswordHash); err != nil {
			return err
		}
		return tx.Sessions.DeleteUserSessions(ctx, userID)
	}); err != nil {
		return err
	}
	s.disconnectUser(userID, "password_changed")
	s.principals.Invalidate(userID)
	return nil
}

// ResetPassword hashes a new password and replaces the target credentials only
// after actorID is confirmed to still hold user:update in the write transaction.
// It rejects the current owner; ownership changes must use owner transfer and
// no administrative password-reset path may take over that account.
func (s *AuthService) ResetPassword(ctx context.Context, actorID, userID int64, newPassword string) error {
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	if s.runtime != nil {
		_, err := s.runtime.Run(ctx, []int64{actorID, userID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			if err := requireServerPermission(commandCtx, txStores, actorID, rbac.PermUserUpdate); err != nil {
				return AccountMutationResult{}, err
			}
			owner, err := isOwner(commandCtx, txStores.Roles, userID)
			if err != nil {
				return AccountMutationResult{}, err
			}
			if owner {
				return AccountMutationResult{}, ErrOwnerProtected
			}
			target, err := txStores.Users.GetUserByID(commandCtx, userID)
			if err != nil {
				return AccountMutationResult{}, err
			}
			if target.AuthSource != store.AuthSourceLocal {
				return AccountMutationResult{}, ErrManagedExternally
			}
			if err := txStores.Users.SetPasswordHash(commandCtx, userID, hash); err != nil {
				return AccountMutationResult{}, err
			}
			if err := txStores.Sessions.DeleteUserSessions(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			return AccountMutationResult{
				Change:             StateChange{UserID: userID},
				PreparePublication: accountTeardownPreparation(s.connections, userID, "password_reset"),
			}, nil
		})
		if err != nil {
			return err
		}
		if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
			return nil
		}
		return nil
	}
	unlock := s.principals.LockMutation(actorID, userID)
	defer unlock()
	release, err := acquireMutation(ctx, s.gate)
	if err != nil {
		return err
	}
	defer release()
	if err := runTx(ctx, s.stores, func(tx *store.Stores) error {
		if err := requireServerPermission(ctx, tx, actorID, rbac.PermUserUpdate); err != nil {
			return err
		}
		owner, err := isOwner(ctx, tx.Roles, userID)
		if err != nil {
			return err
		}
		if owner {
			return ErrOwnerProtected
		}
		target, err := tx.Users.GetUserByID(ctx, userID)
		if err != nil {
			return err
		}
		if target.AuthSource != store.AuthSourceLocal {
			return ErrManagedExternally
		}
		if err := tx.Users.SetPasswordHash(ctx, userID, hash); err != nil {
			return err
		}
		return tx.Sessions.DeleteUserSessions(ctx, userID)
	}); err != nil {
		return err
	}
	s.disconnectUser(userID, "password_reset")
	s.principals.Invalidate(userID)
	return nil
}

// ChangeOwnPassword verifies the current password before applying
// ChangePassword, so a caller needs proof of the old secret. Under a durable
// HTTP retry, a verification failure still passes through the sequencer so a
// concurrent retry with the same Idempotency-Key can replay the completed
// result instead of failing against the already-rotated hash.
func (s *AuthService) ChangeOwnPassword(ctx context.Context, userID int64, oldPassword, newPassword string) error {
	user, err := s.users.GetUserByID(ctx, userID)
	var verifyErr error
	var observedHash string
	if errors.Is(err, store.ErrNotFound) {
		verifyErr = ErrInvalidCredentials
	} else if err != nil {
		return err
	} else if user.AuthSource != store.AuthSourceLocal {
		verifyErr = ErrManagedExternally
	} else {
		passwordHash, err := s.users.GetLocalPasswordHash(ctx, userID)
		if errors.Is(err, store.ErrNotFound) {
			verifyErr = ErrManagedExternally
		} else if err != nil {
			return err
		} else {
			observedHash = passwordHash
			ok, err := VerifyPassword(oldPassword, passwordHash)
			if err != nil {
				return err
			}
			if !ok {
				verifyErr = ErrWrongPassword
			}
		}
	}
	if verifyErr != nil {
		if s.runtime != nil {
			if _, durable := realtime.HTTPMutationCommandFromContext(ctx); durable {
				_, runErr := s.runtime.Run(ctx, []int64{userID}, func(context.Context, *store.Stores) (AccountMutationResult, error) {
					return AccountMutationResult{}, verifyErr
				})
				if runErr != nil {
					return runErr
				}
				if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
					return nil
				}
			}
		}
		return verifyErr
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	return s.changePasswordWithExpectedHash(ctx, userID, observedHash, hash)
}

// checkRefreshAllowed enforces auth.mode, local ban state, and cached
// ZephyrPass remote_status during token refresh. Disallowed sessions are
// revoked immediately and their sockets are torn down.
func (s *AuthService) checkRefreshAllowed(ctx context.Context, userID, sessionID int64, user *db.User) error {
	if !s.authMode.AllowsSource(user.AuthSource) {
		_ = s.sessions.Delete(ctx, sessionID)
		s.clearRefreshGrace(sessionID)
		s.principals.Invalidate(userID)
		s.disconnectLoginSession(userID, sessionID, "method_disabled")
		return ErrMethodDisabled
	}
	if user.BannedAt.Valid {
		_ = s.sessions.Delete(ctx, sessionID)
		s.clearRefreshGrace(sessionID)
		s.principals.Invalidate(userID)
		s.disconnectLoginSession(userID, sessionID, "banned")
		return ErrUserBanned
	}
	if user.AuthSource == store.AuthSourceZephyrPass {
		acct, err := s.stores.ZephyrPass.GetByUserID(ctx, userID)
		if err != nil {
			return err
		}
		if acct.RemoteStatus != "active" {
			_ = s.sessions.Delete(ctx, sessionID)
			s.clearRefreshGrace(sessionID)
			s.principals.Invalidate(userID)
			s.disconnectLoginSession(userID, sessionID, "remote_account_unavailable")
			return ErrRemoteAccountUnavailable
		}
	}
	return nil
}

// runTx executes fn on stores bound to one transaction and commits it; the
// caller's error rolls the transaction back.
func runTx(ctx context.Context, stores *store.Stores, fn func(*store.Stores) error) error {
	tx, err := stores.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(stores.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit()
}

// issue creates and persists a refresh token before signing an access token
// bound to the returned login-session ID.
func (s *AuthService) issue(ctx context.Context, userID, authVersion int64, deviceID string) (*TokenPair, error) {
	refresh, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	now := s.now()

	unlock := s.principals.LockMutation(userID)
	sess, err := s.sessions.Upsert(ctx, userID, deviceID, sha256Hex(refresh), now+s.refreshTTL.Milliseconds())
	if err == nil {
		s.clearRefreshGrace(sess.ID)
		s.principals.Invalidate(userID)
	}
	unlock()
	if err != nil {
		return nil, err
	}
	access, err := SignAccess(s.secret, userID, authVersion, sess.ID, s.accessTTL, time.UnixMilli(now))
	if err != nil {
		return nil, err
	}
	accessTTLMS := s.accessTTL.Milliseconds()
	return &TokenPair{
		AccessToken:       access,
		RefreshToken:      refresh,
		AccessExpiresInMS: accessTTLMS,
		AccessExpiresAt:   now + accessTTLMS,
		ServerTime:        now,
	}, nil
}

// cleanupExpired removes expired refresh-token sessions on a best-effort basis.
func (s *AuthService) cleanupExpired(ctx context.Context, now int64) {
	_, _ = s.sessions.DeleteExpired(ctx, now)
}

// disconnectLoginSession delegates the post-revocation lifecycle transition
// while the caller still holds the corresponding principal mutation barrier.
func (s *AuthService) disconnectLoginSession(userID, loginSessionID int64, reason string) {
	if s.connections != nil {
		s.connections.DisconnectLoginSession(userID, loginSessionID, reason)
	}
}

// disconnectUser delegates an account-wide lifecycle transition while the
// caller still holds the target user's principal mutation barrier.
func (s *AuthService) disconnectUser(userID int64, reason string) {
	if s.connections != nil {
		s.connections.DisconnectUser(userID, reason)
	}
}
