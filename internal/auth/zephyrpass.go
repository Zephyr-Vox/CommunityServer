package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/store"
	"zephyr.vox/server/ce/internal/zephyrpass"
)

// AvatarMirror schedules or executes edge-cache mirroring for one ZephyrPass
// user's avatar. When avatarURL or avatarHash is nil/empty, implementations clear
// the cached avatar. profileVersion guards against out-of-order delayed mirrors.
type AvatarMirror func(userID, profileVersion int64, avatarURL, avatarHash *string)

// AvatarSyncMirror executes bounded-timeout synchronous edge-cache mirroring for
// one ZephyrPass user's avatar during an explicit profile sync request.
type AvatarSyncMirror func(ctx context.Context, userID, profileVersion int64, avatarURL, avatarHash *string) error

// ZephyrPassService handles ticket-based login, JIT member provisioning,
// incremental profile sync, and periodic remote directory updates.
type ZephyrPassService struct {
	stores      *store.Stores
	authSvc     *AuthService
	principals  *PrincipalCache
	verifier    zephyrpass.TicketVerifier
	authMode    AuthMode
	regMode     RegistrationMode
	serverFP    func() string
	mirror      AvatarMirror
	syncMirror  AvatarSyncMirror
	connections ConnectionRevoker
	gate        MutationGate
	runtime     *StateMutationRuntime
}

// NewZephyrPassService constructs a ZephyrPassService.
func NewZephyrPassService(
	stores *store.Stores,
	authSvc *AuthService,
	principals *PrincipalCache,
	verifier zephyrpass.TicketVerifier,
	authMode AuthMode,
	regMode RegistrationMode,
) *ZephyrPassService {
	if authMode == "" {
		authMode = AuthModeHybrid
	}
	return &ZephyrPassService{
		stores:     stores,
		authSvc:    authSvc,
		principals: principals,
		verifier:   verifier,
		authMode:   authMode,
		regMode:    regMode,
	}
}

// SetServerFingerprintProvider installs a callback returning the active TLS
// leaf certificate SPKI SHA-256 fingerprint (64 lowercase hex chars), or empty
// when the server runs without direct TLS.
func (s *ZephyrPassService) SetServerFingerprintProvider(fn func() string) {
	s.serverFP = fn
}

// SetAvatarMirror installs the async/sync avatar edge-cache mirror hook.
func (s *ZephyrPassService) SetAvatarMirror(fn AvatarMirror) { s.mirror = fn }

// SetAvatarSyncMirror installs the bounded-timeout inline avatar mirror hook
// used by SyncProfile so active sync responses return the updated avatar
// immediately whenever origin fetch finishes within budget.
func (s *ZephyrPassService) SetAvatarSyncMirror(fn AvatarSyncMirror) { s.syncMirror = fn }

// SetConnectionRevoker installs the connection teardown owner.
func (s *ZephyrPassService) SetConnectionRevoker(revoker ConnectionRevoker) {
	s.connections = revoker
}

// SetStateMutationGate installs the process-wide persistent mutation gate.
func (s *ZephyrPassService) SetStateMutationGate(gate MutationGate) { s.gate = gate }

// SetStateCommandRuntime installs the ordered account mutation runtime.
func (s *ZephyrPassService) SetStateCommandRuntime(runtime *StateMutationRuntime) {
	s.runtime = runtime
}

// currentServerFP returns the active TLS certificate SPKI fingerprint, or empty.
func (s *ZephyrPassService) currentServerFP() string {
	if s.serverFP == nil {
		return ""
	}
	return s.serverFP()
}

// mapTicketErr translates zephyrpass verifier errors to auth domain errors.
func mapTicketErr(err error) error {
	switch {
	case errors.Is(err, zephyrpass.ErrTicketExpired):
		return ErrTicketExpired
	case errors.Is(err, zephyrpass.ErrAccountUnavailable):
		return ErrRemoteAccountUnavailable
	case errors.Is(err, zephyrpass.ErrTicketInvalid):
		return ErrTicketInvalid
	default:
		return err
	}
}

// peekUnverifiedTicketSub decodes the JWT payload segment of rawTicket without
// verifying its signature to inspect the "sub" claim before invoking remote
// single-use ticket verification.
func peekUnverifiedTicketSub(rawTicket string) (string, bool) {
	parts := strings.Split(rawTicket, ".")
	if len(parts) != 3 || parts[1] == "" {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var payload struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", false
	}
	sub := strings.TrimSpace(payload.Sub)
	return sub, sub != ""
}

// resolveDisplayNickname chooses the nickname mirrored into users.nickname.
func resolveDisplayNickname(profile zephyrpass.Profile) (username, nickname string) {
	username = strings.TrimSpace(profile.Username)
	nickname = strings.TrimSpace(profile.Nickname)
	if nickname == "" {
		nickname = username
	}
	return username, nickname
}

// avatarDiffers reports whether the cached SHA-256 hex digest differs from the
// remote digest. Comparing digests instead of profile_version lets transient
// download failures self-heal on the next login or sync cycle.
func avatarDiffers(cachedHash string, remoteHash *string) bool {
	remote := ""
	if remoteHash != nil {
		remote = strings.ToLower(strings.TrimSpace(*remoteHash))
	}
	return strings.ToLower(strings.TrimSpace(cachedHash)) != remote
}

// scheduleAvatarMirror invokes the configured mirror callback when available.
func (s *ZephyrPassService) scheduleAvatarMirror(userID, profileVersion int64, cachedHash string, profile zephyrpass.Profile) {
	if s.mirror == nil || !avatarDiffers(cachedHash, profile.AvatarHash) {
		return
	}
	s.mirror(userID, profileVersion, profile.AvatarURL, profile.AvatarHash)
}

// Login verifies a single-use ZephyrPass ticket, provisions a new member row on
// first sign-in (honoring registration_mode and invite codes), refreshes cached
// profile fields on version advance, kicks pre-existing sessions if global
// auth_version increased, and issues a local session token pair.
//
// On an invite_only server when inviteCode is empty, Login inspects the
// unverified JWT sub claim before calling verifier.Verify so a first-time user
// receives ErrInviteRequired without burning a single-use remote ticket.
func (s *ZephyrPassService) Login(ctx context.Context, rawTicket, deviceID, inviteCode string) (*LoginResult, error) {
	if !s.authMode.AllowsZephyrPass() || s.verifier == nil {
		return nil, ErrMethodDisabled
	}
	if s.regMode == RegistrationInviteOnly && normalizeCode(inviteCode) == "" {
		if sub, ok := peekUnverifiedTicketSub(rawTicket); ok {
			if _, err := s.stores.ZephyrPass.GetBySub(ctx, sub); errors.Is(err, store.ErrNotFound) {
				return nil, ErrInviteRequired
			} else if err != nil {
				return nil, err
			}
		}
	}
	inst, err := s.stores.Installation.Get(ctx)
	if err != nil {
		return nil, err
	}
	ticket, consumeFn, err := s.verifier.Verify(ctx, rawTicket, inst.InstallationID, s.currentServerFP())
	if err != nil {
		return nil, mapTicketErr(err)
	}
	username, nickname := resolveDisplayNickname(ticket.Profile)
	if username == "" {
		return nil, ErrTicketInvalid
	}

	existing, err := s.stores.ZephyrPass.GetBySub(ctx, ticket.Sub)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if existing != nil {
		return s.loginExisting(ctx, existing.UserID, ticket, consumeFn, username, nickname, deviceID)
	}
	return s.loginNewUser(ctx, ticket, consumeFn, username, nickname, deviceID, inviteCode)
}

// loginExisting updates an already-provisioned ZephyrPass member and issues a
// fresh session token pair.
func (s *ZephyrPassService) loginExisting(
	ctx context.Context,
	userID int64,
	ticket zephyrpass.VerifiedTicket,
	consumeFn zephyrpass.ConsumeFunc,
	username, nickname, deviceID string,
) (*LoginResult, error) {
	var outUser *db.User
	var cachedAvatarHash string
	var allowAvatarMirror bool
	var globalVersionBumped bool

	apply := func(txCtx context.Context, txStores *store.Stores) (StateChange, AccountPublicationPreparation, error) {
		user, err := txStores.Users.GetUserByID(txCtx, userID)
		if err != nil {
			return StateChange{}, nil, err
		}
		acct, err := txStores.ZephyrPass.GetByUserID(txCtx, userID)
		if err != nil {
			return StateChange{}, nil, err
		}
		if ticket.AuthVersion < acct.RemoteAuthVersion {
			return StateChange{}, nil, ErrTicketInvalid
		}
		if user.BannedAt.Valid {
			return StateChange{}, nil, ErrUserBanned
		}
		if acct.RemoteStatus != "active" {
			return StateChange{}, nil, ErrRemoteAccountUnavailable
		}
		if consumeFn != nil {
			if err := consumeFn(txCtx, txStores); err != nil {
				return StateChange{}, nil, mapTicketErr(err)
			}
		}
		if acct.AvatarHash.Valid {
			cachedAvatarHash = acct.AvatarHash.String
		}
		allowAvatarMirror = ticket.ProfileVersion >= acct.ProfileVersion
		var prep AccountPublicationPreparation
		// A higher remote auth_version means the user changed/reset their global
		// ZephyrPass password; bump local auth_version and drop prior sessions so
		// pre-reset devices cannot stay signed into this server.
		if ticket.AuthVersion > acct.RemoteAuthVersion {
			if err := txStores.ZephyrPass.UpdateRemoteAuthVersion(txCtx, userID, ticket.AuthVersion); err != nil {
				return StateChange{}, nil, err
			}
			if err := txStores.Users.BumpAuthVersion(txCtx, userID); err != nil {
				return StateChange{}, nil, err
			}
			if err := txStores.Sessions.DeleteUserSessions(txCtx, userID); err != nil {
				return StateChange{}, nil, err
			}
			user.AuthVersion++
			globalVersionBumped = true
			prep = accountTeardownPreparation(s.connections, userID, "password_changed")
		}
		change := StateChange{UserID: userID}
		if ticket.ProfileVersion > acct.ProfileVersion {
			if user.Username != username || user.Nickname != nickname {
				updated, err := txStores.Users.UpdateIdentity(txCtx, userID, username, nickname)
				if err != nil {
					return StateChange{}, nil, err
				}
				user = updated
				change.EventType = "user.updated"
			}
			if err := txStores.ZephyrPass.UpdateProfileVersion(txCtx, userID, ticket.ProfileVersion); err != nil {
				return StateChange{}, nil, err
			}
		}
		outUser = user
		return change, prep, nil
	}

	if err := s.runMutation(ctx, []int64{userID}, apply); err != nil {
		return nil, err
	}
	if globalVersionBumped && s.runtime == nil && s.connections != nil {
		s.connections.DisconnectUser(userID, "password_changed")
	}
	s.principals.Invalidate(userID)
	s.authSvc.cleanupExpired(ctx, s.authSvc.now())
	pair, err := s.authSvc.issue(ctx, outUser.ID, outUser.AuthVersion, deviceID)
	if err != nil {
		return nil, err
	}
	_ = s.stores.Users.TouchLastLogin(ctx, outUser.ID)
	if allowAvatarMirror {
		s.scheduleAvatarMirror(outUser.ID, ticket.ProfileVersion, cachedAvatarHash, ticket.Profile)
	}
	return &LoginResult{TokenPair: *pair, User: outUser}, nil
}

// loginNewUser provisions a first-time ZephyrPass user, validating invite rules
// before calling consumeFn so missing-invite retries preserve zero-config tickets.
func (s *ZephyrPassService) loginNewUser(
	ctx context.Context,
	ticket zephyrpass.VerifiedTicket,
	consumeFn zephyrpass.ConsumeFunc,
	username, nickname, deviceID, inviteCode string,
) (*LoginResult, error) {
	var invite *db.Invite
	roleKey := memberRole
	if s.regMode == RegistrationInviteOnly {
		code := normalizeCode(inviteCode)
		if code == "" {
			return nil, ErrInviteRequired
		}
		got, err := s.stores.Invites.GetByCodeHash(ctx, sha256Hex(code))
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrInvalidInvite
		}
		if err != nil {
			return nil, err
		}
		if got.UsesLeft <= 0 || got.RoleKey == ownerRole {
			return nil, ErrInvalidInvite
		}
		if _, err := s.stores.Roles.Get(ctx, got.RoleKey); errors.Is(err, store.ErrNotFound) {
			return nil, ErrInvalidInvite
		} else if err != nil {
			return nil, err
		}
		invite = got
		roleKey = got.RoleKey
	}

	var outUser *db.User
	var cachedAvatarHash string
	var allowAvatarMirror bool
	apply := func(txCtx context.Context, txStores *store.Stores) (StateChange, AccountPublicationPreparation, error) {
		if existing, err := txStores.ZephyrPass.GetBySub(txCtx, ticket.Sub); err == nil {
			// Concurrent first sign-in already created the account; log in without spending an invite.
			user, err := txStores.Users.GetUserByID(txCtx, existing.UserID)
			if err != nil {
				return StateChange{}, nil, err
			}
			if user.BannedAt.Valid {
				return StateChange{}, nil, ErrUserBanned
			}
			if existing.RemoteStatus != "active" {
				return StateChange{}, nil, ErrRemoteAccountUnavailable
			}
			if consumeFn != nil {
				if err := consumeFn(txCtx, txStores); err != nil {
					return StateChange{}, nil, mapTicketErr(err)
				}
			}
			if existing.AvatarHash.Valid {
				cachedAvatarHash = existing.AvatarHash.String
			}
			allowAvatarMirror = ticket.ProfileVersion >= existing.ProfileVersion
			outUser = user
			return StateChange{UserID: user.ID}, nil, nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return StateChange{}, nil, err
		}

		if consumeFn != nil {
			if err := consumeFn(txCtx, txStores); err != nil {
				return StateChange{}, nil, mapTicketErr(err)
			}
		}
		user, _, err := txStores.Users.CreateZephyrPassUser(
			txCtx,
			ticket.Sub,
			username,
			nickname,
			ticket.ProfileVersion,
			ticket.AuthVersion,
		)
		if err != nil {
			return StateChange{}, nil, err
		}
		if invite != nil {
			if _, err := txStores.Roles.Get(txCtx, roleKey); errors.Is(err, store.ErrNotFound) {
				return StateChange{}, nil, ErrInvalidInvite
			} else if err != nil {
				return StateChange{}, nil, err
			}
		}
		if _, err := txStores.Roles.InsertBinding(txCtx, user.ID, roleKey, "server", nil, nil); err != nil {
			return StateChange{}, nil, err
		}
		if invite != nil {
			if _, err := txStores.Invites.Consume(txCtx, invite.ID); errors.Is(err, store.ErrNotFound) {
				return StateChange{}, nil, ErrInvalidInvite
			} else if err != nil {
				return StateChange{}, nil, err
			}
		}
		allowAvatarMirror = true
		outUser = user
		return StateChange{EventType: "user.created", UserID: user.ID}, nil, nil
	}

	if err := s.runMutation(ctx, nil, apply); err != nil {
		return nil, err
	}
	s.authSvc.cleanupExpired(ctx, s.authSvc.now())
	pair, err := s.authSvc.issue(ctx, outUser.ID, outUser.AuthVersion, deviceID)
	if err != nil {
		return nil, err
	}
	_ = s.stores.Users.TouchLastLogin(ctx, outUser.ID)
	if allowAvatarMirror {
		s.scheduleAvatarMirror(outUser.ID, ticket.ProfileVersion, cachedAvatarHash, ticket.Profile)
	}
	return &LoginResult{TokenPair: *pair, User: outUser}, nil
}

// SyncProfile refreshes an online ZephyrPass user's cached profile using a
// fresh single-use ticket (used silently by clients after profile edits on
// ZephyrPass so zero-config servers reflect changes immediately). Local
// accounts receive ErrManagedLocally.
func (s *ZephyrPassService) SyncProfile(ctx context.Context, userID int64, rawTicket string) (*db.User, error) {
	if !s.authMode.AllowsZephyrPass() || s.verifier == nil {
		return nil, ErrMethodDisabled
	}
	user, err := s.stores.Users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user.AuthSource != store.AuthSourceZephyrPass {
		return nil, ErrManagedLocally
	}
	acct, err := s.stores.ZephyrPass.GetByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	inst, err := s.stores.Installation.Get(ctx)
	if err != nil {
		return nil, err
	}
	ticket, consumeFn, err := s.verifier.Verify(ctx, rawTicket, inst.InstallationID, s.currentServerFP())
	if err != nil {
		return nil, mapTicketErr(err)
	}
	if ticket.Sub != acct.Sub {
		return nil, ErrTicketInvalid
	}
	username, nickname := resolveDisplayNickname(ticket.Profile)
	if username == "" {
		return nil, ErrTicketInvalid
	}

	var outUser *db.User
	var cachedAvatarHash string
	var allowAvatarMirror bool
	var revoked bool

	apply := func(txCtx context.Context, txStores *store.Stores) (StateChange, AccountPublicationPreparation, error) {
		current, err := txStores.Users.GetUserByID(txCtx, userID)
		if err != nil {
			return StateChange{}, nil, err
		}
		currentAcct, err := txStores.ZephyrPass.GetByUserID(txCtx, userID)
		if err != nil {
			return StateChange{}, nil, err
		}
		if ticket.AuthVersion < currentAcct.RemoteAuthVersion {
			return StateChange{}, nil, ErrTicketInvalid
		}
		if currentAcct.RemoteStatus != "active" {
			return StateChange{}, nil, ErrRemoteAccountUnavailable
		}
		if consumeFn != nil {
			if err := consumeFn(txCtx, txStores); err != nil {
				return StateChange{}, nil, mapTicketErr(err)
			}
		}
		if currentAcct.AvatarHash.Valid {
			cachedAvatarHash = currentAcct.AvatarHash.String
		}
		allowAvatarMirror = ticket.ProfileVersion >= currentAcct.ProfileVersion
		if ticket.AuthVersion > currentAcct.RemoteAuthVersion {
			if err := txStores.ZephyrPass.UpdateRemoteAuthVersion(txCtx, userID, ticket.AuthVersion); err != nil {
				return StateChange{}, nil, err
			}
			if err := txStores.Users.BumpAuthVersion(txCtx, userID); err != nil {
				return StateChange{}, nil, err
			}
			if err := txStores.Sessions.DeleteUserSessions(txCtx, userID); err != nil {
				return StateChange{}, nil, err
			}
			revoked = true
			return StateChange{UserID: userID}, accountTeardownPreparation(s.connections, userID, "password_changed"), nil
		}
		change := StateChange{UserID: userID}
		if ticket.ProfileVersion > currentAcct.ProfileVersion {
			if current.Username != username || current.Nickname != nickname {
				updated, err := txStores.Users.UpdateIdentity(txCtx, userID, username, nickname)
				if err != nil {
					return StateChange{}, nil, err
				}
				current = updated
				change.EventType = "user.updated"
			}
			if err := txStores.ZephyrPass.UpdateProfileVersion(txCtx, userID, ticket.ProfileVersion); err != nil {
				return StateChange{}, nil, err
			}
		}
		outUser = current
		return change, nil, nil
	}
	if err := s.runMutation(ctx, []int64{userID}, apply); err != nil {
		return nil, err
	}
	if revoked {
		if s.runtime == nil && s.connections != nil {
			s.connections.DisconnectUser(userID, "password_changed")
		}
		s.principals.Invalidate(userID)
		return nil, ErrTokenRevoked
	}
	if allowAvatarMirror && avatarDiffers(cachedAvatarHash, ticket.Profile.AvatarHash) {
		if s.syncMirror != nil {
			if err := s.syncMirror(ctx, userID, ticket.ProfileVersion, ticket.Profile.AvatarURL, ticket.Profile.AvatarHash); err == nil {
				if refreshed, getErr := s.stores.Users.GetUserByID(ctx, userID); getErr == nil {
					outUser = refreshed
				}
				return outUser, nil
			}
		}
		s.scheduleAvatarMirror(userID, ticket.ProfileVersion, cachedAvatarHash, ticket.Profile)
	}
	return outUser, nil
}

// ApplyRemoteUsers reconciles a batch of public directory records fetched from
// ZephyrPass POST /api/v1/users/batch. Status transitions away from "active"
// immediately invalidate caches and drop active WS connections without
// modifying local banned_at moderation state.
func (s *ZephyrPassService) ApplyRemoteUsers(ctx context.Context, users []zephyrpass.PublicUser) error {
	for _, remote := range users {
		acct, err := s.stores.ZephyrPass.GetBySub(ctx, remote.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		username, nickname := resolveDisplayNickname(zephyrpass.Profile{
			Username: remote.Username,
			Nickname: remote.Nickname,
		})
		statusChanged := remote.Status != "" && remote.Status != acct.RemoteStatus
		profileChanged := username != "" && remote.ProfileVersion > acct.ProfileVersion
		if statusChanged || profileChanged {
			deactivate := statusChanged && remote.Status != "active"
			userID := acct.UserID
			if err := s.runMutation(ctx, []int64{userID}, func(txCtx context.Context, txStores *store.Stores) (StateChange, AccountPublicationPreparation, error) {
				change := StateChange{UserID: userID}
				var prep AccountPublicationPreparation
				if statusChanged {
					if err := txStores.ZephyrPass.UpdateRemoteStatus(txCtx, userID, remote.Status); err != nil {
						return StateChange{}, nil, err
					}
					if deactivate {
						if err := txStores.Sessions.DeleteUserSessions(txCtx, userID); err != nil {
							return StateChange{}, nil, err
						}
						prep = accountTeardownPreparation(s.connections, userID, "remote_account_unavailable")
					}
				}
				if profileChanged {
					currentUser, err := txStores.Users.GetUserByID(txCtx, userID)
					if err != nil {
						return StateChange{}, nil, err
					}
					if currentUser.Username != username || currentUser.Nickname != nickname {
						if _, err := txStores.Users.UpdateIdentity(txCtx, userID, username, nickname); err != nil {
							return StateChange{}, nil, err
						}
						change.EventType = "user.updated"
					}
					if err := txStores.ZephyrPass.UpdateProfileVersion(txCtx, userID, remote.ProfileVersion); err != nil {
						return StateChange{}, nil, err
					}
				}
				return change, prep, nil
			}); err != nil {
				return err
			}
			if deactivate && s.runtime == nil && s.connections != nil {
				s.connections.DisconnectUser(userID, "remote_account_unavailable")
			}
			if statusChanged {
				s.principals.Invalidate(userID)
			}
		}
		cachedHash := ""
		if acct.AvatarHash.Valid {
			cachedHash = acct.AvatarHash.String
		}
		if remote.ProfileVersion >= acct.ProfileVersion {
			s.scheduleAvatarMirror(acct.UserID, remote.ProfileVersion, cachedHash, zephyrpass.Profile{
				AvatarURL:  remote.AvatarURL,
				AvatarHash: remote.AvatarHash,
			})
		}
	}
	return nil
}

// runMutation executes fn through StateMutationRuntime when wired, or directly
// inside a SQLite transaction under principal mutation locks for standalone tests.
func (s *ZephyrPassService) runMutation(
	ctx context.Context,
	lockUsers []int64,
	fn func(context.Context, *store.Stores) (StateChange, AccountPublicationPreparation, error),
) error {
	if s.runtime != nil {
		_, err := s.runtime.Run(ctx, lockUsers, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			change, prep, err := fn(commandCtx, txStores)
			if err != nil {
				return AccountMutationResult{}, err
			}
			return AccountMutationResult{
				Change:             change,
				PreparePublication: prep,
			}, nil
		})
		return err
	}
	if len(lockUsers) > 0 {
		unlock := s.principals.LockMutation(lockUsers...)
		defer unlock()
	}
	release, err := acquireMutation(ctx, s.gate)
	if err != nil {
		return err
	}
	defer release()
	return runTx(ctx, s.stores, func(txStores *store.Stores) error {
		_, _, err := fn(ctx, txStores)
		return err
	})
}
