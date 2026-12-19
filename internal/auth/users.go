package auth

import (
	"context"
	"errors"
	"strconv"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/rbac"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

var (
	// ErrSelfAction is returned when a user kicks, bans or deletes themselves.
	ErrSelfAction = errors.New("auth: cannot act on yourself")
	// ErrInvalidPagination is returned when limit/offset query parameters are
	// missing, malformed or out of range.
	ErrInvalidPagination = errors.New("auth: invalid pagination")
	// ErrOwnerProtected is returned when an operation would mutate the sole
	// owner through a non-transfer path.
	ErrOwnerProtected = errors.New("auth: owner is protected")
)

// AvatarCleaner removes a user's avatar object on account deletion.
// image.AvatarService satisfies it; the interface keeps auth free of any
// image-domain dependency. Cleanup is best-effort and never fails deletion.
type AvatarCleaner interface {
	DeleteAvatar(ctx context.Context, name string) error
}

// UserWithRoles is a user row together with its role names.
type UserWithRoles struct {
	User  *db.User
	Roles []string
}

// UserService implements admin user management and the /me self-service
// endpoints on top of the stores.
type UserService struct {
	stores        *store.Stores
	users         *store.UserStore
	principals    *PrincipalCache
	avatarCleaner AvatarCleaner
	connections   ConnectionRevoker
	gate          MutationGate
	runtime       *StateMutationRuntime
}

// SetStateMutationGate installs the process-wide persistent mutation gate.
func (s *UserService) SetStateMutationGate(gate MutationGate) { s.gate = gate }

// SetStateCommandRuntime installs the ordered account mutation runtime. It is
// configured once during server assembly before user mutations are exposed.
func (s *UserService) SetStateCommandRuntime(runtime *StateMutationRuntime) {
	s.runtime = runtime
}

// SetConnectionRevoker installs the lifecycle owner used to linearize kick,
// ban, and account-deletion teardown with their account publications. Server
// assembly calls it before routes accept requests.
func (s *UserService) SetConnectionRevoker(revoker ConnectionRevoker) {
	s.connections = revoker
}

// NewUserService returns a UserService. avatarCleaner may be nil, in which
// case account deletion leaves avatar objects behind. Presence is owned by
// realtime connection lifecycle and is intentionally not injected here.
func NewUserService(stores *store.Stores, principals *PrincipalCache, avatarCleaner AvatarCleaner) *UserService {
	return &UserService{
		stores:        stores,
		users:         stores.Users,
		principals:    principals,
		avatarCleaner: avatarCleaner,
	}
}

// List returns users ordered by creation time descending with
// limit/offset pagination and the total user count.
func (s *UserService) List(ctx context.Context, limit, offset int64) ([]UserWithRoles, int64, error) {
	total, err := s.users.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	users, err := s.users.ListUsers(ctx, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	out := make([]UserWithRoles, 0, len(users))
	for i := range users {
		roles, err := s.serverRoles(ctx, users[i].ID)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, UserWithRoles{User: &users[i], Roles: roles})
	}
	return out, total, nil
}

// Get returns one user with its roles, or ErrNotFound.
func (s *UserService) Get(ctx context.Context, userID int64) (*UserWithRoles, error) {
	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	roles, err := s.serverRoles(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &UserWithRoles{User: user, Roles: roles}, nil
}

// UpdateProfile changes a user's nickname. An empty nickname keeps the
// current one. Avatar changes are out of scope: they go through the avatar
// endpoints in the image domain, so arbitrary strings can never enter the
// avatar column here.
func (s *UserService) UpdateProfile(ctx context.Context, userID int64, nickname string) (*db.User, error) {
	if nickname == "" {
		if s.runtime != nil {
			value, err := s.runtime.Run(ctx, []int64{userID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
				user, err := txStores.Users.GetUserByID(commandCtx, userID)
				if err != nil {
					return AccountMutationResult{}, err
				}
				return AccountMutationResult{Value: user, Change: StateChange{UserID: userID}, Noop: true}, nil
			})
			if err != nil {
				return nil, err
			}
			if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
				return nil, nil
			}
			user, ok := value.(*db.User)
			if !ok {
				return nil, errors.New("auth: profile runtime returned invalid user")
			}
			return user, nil
		}
		// An omitted patch field is not a write. Reusing the value read above
		// would overwrite a nickname committed concurrently by another request.
		return s.users.GetUserByID(ctx, userID)
	}
	if s.runtime != nil {
		value, err := s.runtime.Run(ctx, []int64{userID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			current, err := txStores.Users.GetUserByID(commandCtx, userID)
			if err != nil {
				return AccountMutationResult{}, err
			}
			if current.AuthSource != store.AuthSourceLocal {
				return AccountMutationResult{}, ErrManagedExternally
			}
			user, err := txStores.Users.UpdateNickname(commandCtx, userID, nickname)
			if err != nil {
				return AccountMutationResult{}, err
			}
			return AccountMutationResult{
				Value:  user,
				Change: StateChange{EventType: "user.updated", UserID: userID},
			}, nil
		})
		if err != nil {
			return nil, err
		}
		if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
			return nil, nil
		}
		user, ok := value.(*db.User)
		if !ok {
			return nil, errors.New("auth: profile runtime returned invalid user")
		}
		return user, nil
	}
	release, err := acquireMutation(ctx, s.gate)
	if err != nil {
		return nil, err
	}
	defer release()
	current, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if current.AuthSource != store.AuthSourceLocal {
		return nil, ErrManagedExternally
	}
	updated, err := s.users.UpdateNickname(ctx, userID, nickname)
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// UpdateManagedProfile changes a user's nickname after verifying that actorID
// still has user:update within the write transaction. An omitted nickname
// returns the target row without writing. Self-service callers use
// UpdateProfile instead and require no management permission.
func (s *UserService) UpdateManagedProfile(ctx context.Context, actorID, userID int64, nickname string) (*db.User, error) {
	if nickname == "" {
		if s.runtime != nil {
			value, err := s.runtime.Run(ctx, []int64{actorID, userID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
				if err := requireServerPermission(commandCtx, txStores, actorID, rbac.PermUserUpdate); err != nil {
					return AccountMutationResult{}, err
				}
				user, err := txStores.Users.GetUserByID(commandCtx, userID)
				if err != nil {
					return AccountMutationResult{}, err
				}
				return AccountMutationResult{Value: user, Change: StateChange{UserID: userID}, Noop: true}, nil
			})
			if err != nil {
				return nil, err
			}
			if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
				return nil, nil
			}
			user, ok := value.(*db.User)
			if !ok {
				return nil, errors.New("auth: managed profile runtime returned invalid user")
			}
			return user, nil
		}
		return s.users.GetUserByID(ctx, userID)
	}
	if s.runtime != nil {
		value, err := s.runtime.Run(ctx, []int64{actorID, userID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			if err := requireServerPermission(commandCtx, txStores, actorID, rbac.PermUserUpdate); err != nil {
				return AccountMutationResult{}, err
			}
			target, err := txStores.Users.GetUserByID(commandCtx, userID)
			if err != nil {
				return AccountMutationResult{}, err
			}
			if target.AuthSource != store.AuthSourceLocal {
				return AccountMutationResult{}, ErrManagedExternally
			}
			user, err := txStores.Users.UpdateNickname(commandCtx, userID, nickname)
			if err != nil {
				return AccountMutationResult{}, err
			}
			return AccountMutationResult{
				Value:  user,
				Change: StateChange{EventType: "user.updated", UserID: userID},
			}, nil
		})
		if err != nil {
			return nil, err
		}
		if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
			return nil, nil
		}
		user, ok := value.(*db.User)
		if !ok {
			return nil, errors.New("auth: managed profile runtime returned invalid user")
		}
		return user, nil
	}
	unlock := s.principals.LockMutation(actorID, userID)
	defer unlock()
	release, err := acquireMutation(ctx, s.gate)
	if err != nil {
		return nil, err
	}
	defer release()
	var user *db.User
	if err := runTx(ctx, s.stores, func(tx *store.Stores) error {
		if err := requireServerPermission(ctx, tx, actorID, rbac.PermUserUpdate); err != nil {
			return err
		}
		var err error
		user, err = tx.Users.GetUserByID(ctx, userID)
		if err != nil {
			return err
		}
		if user.AuthSource != store.AuthSourceLocal {
			return ErrManagedExternally
		}
		user, err = tx.Users.UpdateNickname(ctx, userID, nickname)
		return err
	}); err != nil {
		return nil, err
	}
	return user, nil
}

// serverRoles returns server-scope role keys for the existing user response
// DTO. Scoped bindings remain available through the DB-backed RBAC store.
func (s *UserService) serverRoles(ctx context.Context, userID int64) ([]string, error) {
	bindings, err := s.stores.Roles.ListBindings(ctx, userID)
	if err != nil {
		return nil, err
	}
	roles := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding.ScopeType == "server" {
			roles = append(roles, binding.RoleKey)
		}
	}
	return roles, nil
}

// isOwner reports whether userID has the unique server owner binding.
func isOwner(ctx context.Context, roles *store.RoleStore, userID int64) (bool, error) {
	bindings, err := roles.ListBindings(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, binding := range bindings {
		if binding.ScopeType == "server" && binding.RoleKey == ownerRole {
			return true, nil
		}
	}
	return false, nil
}

// Kick bumps auth_version and deletes every session in one transaction, then
// disconnects the user's active control connections so all issued tokens die
// immediately. Presence is derived by realtime connection lifecycle.
func (s *UserService) Kick(ctx context.Context, actorID, userID int64) error {
	if actorID == userID {
		return ErrSelfAction
	}
	if s.runtime != nil {
		_, err := s.runtime.Run(ctx, []int64{actorID, userID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			if err := requireServerPermission(commandCtx, txStores, actorID, rbac.PermUserKick); err != nil {
				return AccountMutationResult{}, err
			}
			if _, err := txStores.Users.GetUserByID(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			owner, err := isOwner(commandCtx, txStores.Roles, userID)
			if err != nil {
				return AccountMutationResult{}, err
			}
			if owner {
				return AccountMutationResult{}, ErrOwnerProtected
			}
			if err := txStores.Users.BumpAuthVersion(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			if err := txStores.Sessions.DeleteUserSessions(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			return AccountMutationResult{
				Change:             StateChange{UserID: userID},
				PreparePublication: accountTeardownPreparation(s.connections, userID, "kicked"),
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
		if err := requireServerPermission(ctx, tx, actorID, rbac.PermUserKick); err != nil {
			return err
		}
		// Owner transfer holds this same user barrier. Rechecking after the
		// lock and inside this transaction prevents a target promoted while a
		// moderation request was waiting from being kicked.
		if _, err := tx.Users.GetUserByID(ctx, userID); err != nil {
			return err
		}
		owner, err := isOwner(ctx, tx.Roles, userID)
		if err != nil {
			return err
		}
		if owner {
			return ErrOwnerProtected
		}
		if err := tx.Users.BumpAuthVersion(ctx, userID); err != nil {
			return err
		}
		return tx.Sessions.DeleteUserSessions(ctx, userID)
	}); err != nil {
		return err
	}
	s.disconnectUser(userID, "kicked")
	s.principals.Invalidate(userID)
	return nil
}

// Ban soft-bans a user and clears the principal cache; the resolver rejects
// the next request with 403.
func (s *UserService) Ban(ctx context.Context, actorID, userID int64) error {
	if actorID == userID {
		return ErrSelfAction
	}
	if s.runtime != nil {
		_, err := s.runtime.Run(ctx, []int64{actorID, userID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			if err := requireServerPermission(commandCtx, txStores, actorID, rbac.PermUserUpdate); err != nil {
				return AccountMutationResult{}, err
			}
			if _, err := txStores.Users.GetUserByID(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			owner, err := isOwner(commandCtx, txStores.Roles, userID)
			if err != nil {
				return AccountMutationResult{}, err
			}
			if owner {
				return AccountMutationResult{}, ErrOwnerProtected
			}
			if err := txStores.Users.Ban(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			// Revoke every active login session and bump auth_version atomically
			// with the ban so pre-ban refresh and access tokens cannot resurrect
			// if the account is later unbanned.
			if err := txStores.Users.BumpAuthVersion(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			if err := txStores.Sessions.DeleteUserSessions(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			return AccountMutationResult{
				Change:             StateChange{UserID: userID},
				PreparePublication: accountTeardownPreparation(s.connections, userID, "banned"),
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
		// See Kick: transfer and account mutation must serialize on the target.
		if _, err := tx.Users.GetUserByID(ctx, userID); err != nil {
			return err
		}
		owner, err := isOwner(ctx, tx.Roles, userID)
		if err != nil {
			return err
		}
		if owner {
			return ErrOwnerProtected
		}
		if err := tx.Users.Ban(ctx, userID); err != nil {
			return err
		}
		if err := tx.Users.BumpAuthVersion(ctx, userID); err != nil {
			return err
		}
		return tx.Sessions.DeleteUserSessions(ctx, userID)
	}); err != nil {
		return err
	}
	s.disconnectUser(userID, "banned")
	s.principals.Invalidate(userID)
	return nil
}

// Unban lifts the ban after confirming actorID still has user:update, then
// clears the target's principal cache.
func (s *UserService) Unban(ctx context.Context, actorID, userID int64) error {
	if s.runtime != nil {
		_, err := s.runtime.Run(ctx, []int64{actorID, userID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			if err := requireServerPermission(commandCtx, txStores, actorID, rbac.PermUserUpdate); err != nil {
				return AccountMutationResult{}, err
			}
			if _, err := txStores.Users.GetUserByID(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			if err := txStores.Users.Unban(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			return AccountMutationResult{Change: StateChange{UserID: userID}}, nil
		})
		if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
			return nil
		}
		return err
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
		if _, err := tx.Users.GetUserByID(ctx, userID); err != nil {
			return err
		}
		return tx.Users.Unban(ctx, userID)
	}); err != nil {
		return err
	}
	s.principals.Invalidate(userID)
	return nil
}

// disconnectUser delegates an account-wide lifecycle transition while the
// caller still holds the target user's principal mutation barrier.
func (s *UserService) disconnectUser(userID int64, reason string) {
	if s.connections != nil {
		s.connections.DisconnectUser(userID, reason)
	}
}

// Delete hard-deletes a user. Sessions and role bindings cascade; invites the user
// created keep their rows with created_by set to NULL. The committed avatar
// reference is removed best-effort after the deletion transaction succeeds.
func (s *UserService) Delete(ctx context.Context, actorID, userID int64) error {
	if actorID == userID {
		return ErrSelfAction
	}
	if s.runtime != nil {
		value, err := s.runtime.Run(ctx, []int64{actorID, userID}, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			if err := requireServerPermission(commandCtx, txStores, actorID, rbac.PermUserDelete); err != nil {
				return AccountMutationResult{}, err
			}
			user, err := txStores.Users.GetUserByID(commandCtx, userID)
			if err != nil {
				return AccountMutationResult{}, err
			}
			owner, err := isOwner(commandCtx, txStores.Roles, userID)
			if err != nil {
				return AccountMutationResult{}, err
			}
			if owner {
				return AccountMutationResult{}, ErrOwnerProtected
			}
			var moderationScopes []realtime.Scope
			if version := s.runtime.currentState(); version != nil {
				for _, mute := range version.Mutes() {
					if mute.UserID == userID {
						moderationScopes = append(moderationScopes, mute.Scope)
					}
				}
			}
			if err := txStores.Users.Delete(commandCtx, userID); err != nil {
				return AccountMutationResult{}, err
			}
			var avatarName string
			if user.Avatar.Valid {
				avatarName = user.Avatar.String
			}
			return AccountMutationResult{
				Value:              avatarName,
				Change:             StateChange{EventType: "user.deleted", UserID: userID, ModerationScopes: moderationScopes},
				PreparePublication: accountTeardownPreparation(s.connections, userID, "account_deleted"),
			}, nil
		})
		if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
			return nil
		}
		if err != nil {
			return err
		}
		avatarName, ok := value.(string)
		if !ok {
			return errors.New("auth: delete runtime returned invalid avatar")
		}
		if s.avatarCleaner != nil && avatarName != "" {
			_ = s.avatarCleaner.DeleteAvatar(ctx, avatarName)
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
	var avatarName string
	if err := runTx(ctx, s.stores, func(tx *store.Stores) error {
		if err := requireServerPermission(ctx, tx, actorID, rbac.PermUserDelete); err != nil {
			return err
		}
		// See Kick: deletion must observe owner status after any pending transfer.
		user, err := tx.Users.GetUserByID(ctx, userID)
		if err != nil {
			return err
		}
		owner, err := isOwner(ctx, tx.Roles, userID)
		if err != nil {
			return err
		}
		if owner {
			return ErrOwnerProtected
		}
		if user.Avatar.Valid {
			avatarName = user.Avatar.String
		}
		return tx.Users.Delete(ctx, userID)
	}); err != nil {
		return err
	}
	s.disconnectUser(userID, "account_deleted")
	s.principals.Invalidate(userID)
	if s.avatarCleaner != nil && avatarName != "" {
		_ = s.avatarCleaner.DeleteAvatar(ctx, avatarName) // best-effort after commit
	}
	return nil
}

// parsePagination reads limit/offset query parameters with defaults of 50 and
// 0; limits above 100 are rejected.
func parsePagination(c *echo.Context) (limit, offset int64, err error) {
	limit = 50
	offset = 0
	if raw := c.QueryParam("limit"); raw != "" {
		limit, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || limit < 1 || limit > 100 {
			return 0, 0, ErrInvalidPagination
		}
	}
	if raw := c.QueryParam("offset"); raw != "" {
		offset, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || offset < 0 {
			return 0, 0, ErrInvalidPagination
		}
	}
	return limit, offset, nil
}

// parsePathID reads a positive snowflake id from the :id path parameter.
func parsePathID(c *echo.Context) (int64, error) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("auth: invalid id")
	}
	return id, nil
}
