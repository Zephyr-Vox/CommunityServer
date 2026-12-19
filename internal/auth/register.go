package auth

import (
	"context"
	"errors"
	"strings"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

var (
	// ErrInvalidInvite is returned when an invite code is missing, unknown,
	// expired, exhausted, or loses the concurrent redemption race.
	ErrInvalidInvite = errors.New("auth: invalid invite code")
	// ErrUsernameTaken is returned when the username already exists.
	ErrUsernameTaken = errors.New("auth: username already taken")
)

// RegistrationMode selects how new accounts may register.
type RegistrationMode string

const (
	// RegistrationOpen lets anyone register without an invite.
	RegistrationOpen RegistrationMode = "open"
	// RegistrationInvite requires a valid invite code to register (config alias).
	RegistrationInvite RegistrationMode = "invite"
	// RegistrationInviteOnly is the canonical Protocol v1 wire name for invite-only registration.
	RegistrationInviteOnly RegistrationMode = "invite_only"
)

// WireRegistrationMode returns the canonical Protocol v1 string for mode.
func WireRegistrationMode(mode string) string {
	switch mode {
	case string(RegistrationOpen):
		return string(RegistrationOpen)
	default:
		return string(RegistrationInviteOnly)
	}
}

// RegisterService creates accounts and redeems invites atomically: user,
// role binding and invite consumption either all commit or all roll back.
type RegisterService struct {
	stores   *store.Stores
	mode     RegistrationMode
	authMode AuthMode
	gate     MutationGate
	runtime  *StateMutationRuntime
}

// SetAuthMode configures whether local registration is permitted.
func (s *RegisterService) SetAuthMode(mode AuthMode) {
	if mode == "" {
		mode = AuthModeHybrid
	}
	s.authMode = mode
}

// SetStateMutationGate installs the process-wide persistent mutation gate.
func (s *RegisterService) SetStateMutationGate(gate MutationGate) { s.gate = gate }

// SetStateCommandRuntime installs the ordered account mutation runtime. It is
// configured once during server assembly before registration is exposed.
func (s *RegisterService) SetStateCommandRuntime(runtime *StateMutationRuntime) {
	s.runtime = runtime
}

// NewRegisterService returns a RegisterService.
func NewRegisterService(stores *store.Stores, mode RegistrationMode) *RegisterService {
	return &RegisterService{stores: stores, mode: mode, authMode: AuthModeHybrid}
}

// Register validates the invite (invite mode), creates the user with the
// granted role, and consumes the invite in a single transaction.
func (s *RegisterService) Register(ctx context.Context, username, password, nickname, inviteCode string) (*db.User, error) {
	if !s.authMode.AllowsLocal() {
		return nil, ErrMethodDisabled
	}
	// 1) Resolve the granted role before touching the database. Open
	//    registration always grants member; invite registration adopts a live,
	//    non-owner role that still exists in the database.
	var invite *db.Invite
	var inviteErr error
	roleKey := memberRole
	if s.mode == RegistrationInvite || s.mode == RegistrationInviteOnly {
		code := normalizeCode(inviteCode)
		if code == "" {
			return nil, ErrInvalidInvite
		}
		got, err := s.stores.Invites.GetByCodeHash(ctx, sha256Hex(code))
		if errors.Is(err, store.ErrNotFound) {
			inviteErr = ErrInvalidInvite
		} else if err != nil {
			return nil, err
		} else if got.UsesLeft <= 0 || got.RoleKey == ownerRole {
			inviteErr = ErrInvalidInvite
		} else if _, err := s.stores.Roles.Get(ctx, got.RoleKey); errors.Is(err, store.ErrNotFound) {
			inviteErr = ErrInvalidInvite
		} else if err != nil {
			return nil, err
		} else {
			invite = got
			roleKey = got.RoleKey
		}
	}
	if inviteErr != nil {
		if s.runtime != nil {
			if _, durable := realtime.RegistrationHTTPMutationCommandFromContext(ctx); durable {
				// Let a concurrent retry with the same Idempotency-Key hit
				// registrationDurable.Lookup inside runtime.Run so a spent
				// single-use invite still replays the completed registration.
				_, runErr := s.runtime.Run(ctx, nil, func(context.Context, *store.Stores) (AccountMutationResult, error) {
					return AccountMutationResult{}, inviteErr
				})
				if runErr != nil {
					return nil, runErr
				}
				if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
					return nil, nil
				}
			}
		}
		return nil, inviteErr
	}

	// 2) Derive the derived account fields. Argon2id is deliberately slow, so
	//    hashing must happen before the transaction begins: a hashing run must
	//    never hold the SQLite write lock.
	hash, nickname, err := prepareAccount(username, password, nickname)
	if err != nil {
		return nil, err
	}
	if s.runtime != nil {
		value, err := s.runtime.Run(ctx, nil, func(commandCtx context.Context, txStores *store.Stores) (AccountMutationResult, error) {
			// The user row, its initial server binding and invite consumption are
			// one rollbackable unit. Consume remains last so a failed account or
			// binding write never spends the invite.
			user, err := txStores.Users.CreateUser(commandCtx, username, hash, nickname, nil)
			if errors.Is(err, store.ErrConflict) {
				return AccountMutationResult{}, ErrUsernameTaken
			}
			if err != nil {
				return AccountMutationResult{}, err
			}
			if invite != nil {
				if _, err := txStores.Roles.Get(commandCtx, roleKey); errors.Is(err, store.ErrNotFound) {
					return AccountMutationResult{}, ErrInvalidInvite
				} else if err != nil {
					return AccountMutationResult{}, err
				}
			}
			if _, err := txStores.Roles.InsertBinding(commandCtx, user.ID, roleKey, "server", nil, nil); err != nil {
				return AccountMutationResult{}, err
			}
			if invite != nil {
				if _, err := txStores.Invites.Consume(commandCtx, invite.ID); errors.Is(err, store.ErrNotFound) {
					return AccountMutationResult{}, ErrInvalidInvite
				} else if err != nil {
					return AccountMutationResult{}, err
				}
			}
			return AccountMutationResult{
				Value:  user,
				Change: StateChange{EventType: "user.created", UserID: user.ID},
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
			return nil, errors.New("auth: register runtime returned invalid user")
		}
		return user, nil
	}
	release, err := acquireMutation(ctx, s.gate)
	if err != nil {
		return nil, err
	}
	defer release()

	// 3) Create the user, assign the server binding and consume the invite in one
	//    transaction: either all three persist or none do. The invite is
	//    consumed last so a failed user or role write never eats a code, and
	//    Consume's atomic "uses_left > 0" update makes the last-code race
	//    exactly one winner.
	tx, err := s.stores.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	txStores := s.stores.WithTx(tx)

	user, err := txStores.Users.CreateUser(ctx, username, hash, nickname, nil)
	if errors.Is(err, store.ErrConflict) {
		return nil, ErrUsernameTaken
	}
	if err != nil {
		return nil, err
	}
	if invite != nil {
		if _, err := txStores.Roles.Get(ctx, roleKey); errors.Is(err, store.ErrNotFound) {
			return nil, ErrInvalidInvite
		} else if err != nil {
			return nil, err
		}
	}
	if _, err := txStores.Roles.InsertBinding(ctx, user.ID, roleKey, "server", nil, nil); err != nil {
		return nil, err
	}
	if invite != nil {
		if _, err := txStores.Invites.Consume(ctx, invite.ID); errors.Is(err, store.ErrNotFound) {
			return nil, ErrInvalidInvite
		} else if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return user, nil
}

// prepareAccount derives the two fields that need the full request context:
// the password hash and the display nickname. Both account-entry paths
// (Register and Activate) apply the same rules; keeping them in one place
// prevents the fallback rule from drifting.
func prepareAccount(username, password, nickname string) (passwordHash, resolvedNickname string, err error) {
	hash, err := HashPassword(password)
	if err != nil {
		return "", "", err
	}
	if nickname == "" {
		nickname = username
	}
	return hash, nickname, nil
}

// normalizeCode trims surrounding whitespace and uppercases a code so
// hand-typed lowercase input still redeems.
func normalizeCode(code string) string {
	return strings.ToUpper(strings.TrimSpace(code))
}
