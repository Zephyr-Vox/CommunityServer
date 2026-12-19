package auth

import (
	"context"
	"database/sql"
	"maps"
	"time"

	"zephyr.vox/server/ce/internal/cache"
	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/rbac"
	"zephyr.vox/server/ce/internal/store"
)

// PrincipalSnapshot is the cached identity state of a user.
type PrincipalSnapshot struct {
	Bindings   []rbac.RoleBinding
	AuthSource string
	// RemoteStatus mirrors zephyrpass_accounts.remote_status for external users.
	RemoteStatus string
	Banned       bool
	// AuthVersion lets resolvers reject access tokens issued before a
	// password change or explicit account-wide revocation.
	AuthVersion int64
	// Sessions maps each active login session ID for the user to its Unix
	// millisecond expiry so HTTP AuthN immediately rejects single-device
	// logged-out or refresh-reuse-revoked access tokens without touching other
	// devices.
	Sessions map[int64]int64
}

// PrincipalCache is a typed wrapper around cache.Cache for principal
// snapshots. Its loader resolves roles, ban state, and active login sessions
// from one read transaction; concurrent misses for the same user are coalesced.
type PrincipalCache struct {
	c        *cache.Cache[int64, PrincipalSnapshot]
	locks    *principalLocks
	authMode AuthMode
	now      func() int64
}

// SetAuthMode configures which auth sources PrincipalResolver and
// ConnectionAuthenticator accept. Defaults to AuthModeHybrid when unset.
func (p *PrincipalCache) SetAuthMode(mode AuthMode) {
	if p == nil {
		return
	}
	if mode == "" {
		mode = AuthModeHybrid
	}
	p.authMode = mode
}

// AllowsAuthSource reports whether authSource is enabled by the configured auth mode.
func (p *PrincipalCache) AllowsAuthSource(authSource string) bool {
	if p == nil || p.authMode == "" {
		return AuthModeHybrid.AllowsSource(authSource)
	}
	return p.authMode.AllowsSource(authSource)
}

// NewPrincipalCache builds a principal cache with the given TTL.
func NewPrincipalCache(stores *store.Stores, ttl time.Duration) *PrincipalCache {
	loader := func(ctx context.Context, userID int64) (PrincipalSnapshot, error) {
		tx, err := stores.BeginReadTx(ctx)
		if err != nil {
			return PrincipalSnapshot{}, err
		}
		defer tx.Rollback()
		txStores := stores.WithTx(tx)
		user, err := txStores.Users.GetUserByID(ctx, userID)
		if err != nil {
			return PrincipalSnapshot{}, err
		}
		bindings, err := txStores.Roles.ListBindings(ctx, userID)
		if err != nil {
			return PrincipalSnapshot{}, err
		}
		sessions, err := txStores.Sessions.ListByUser(ctx, userID)
		if err != nil {
			return PrincipalSnapshot{}, err
		}
		remoteStatus := "active"
		if user.AuthSource == store.AuthSourceZephyrPass {
			acct, err := txStores.ZephyrPass.GetByUserID(ctx, userID)
			if err != nil {
				return PrincipalSnapshot{}, err
			}
			remoteStatus = acct.RemoteStatus
		}
		if err := tx.Commit(); err != nil {
			return PrincipalSnapshot{}, err
		}
		sessionExpiries := make(map[int64]int64, len(sessions))
		for _, sess := range sessions {
			sessionExpiries[sess.ID] = sess.ExpiresAt
		}
		return PrincipalSnapshot{
			Bindings:     toRoleBindings(bindings),
			AuthSource:   user.AuthSource,
			RemoteStatus: remoteStatus,
			Banned:       user.BannedAt.Valid,
			AuthVersion:  user.AuthVersion,
			Sessions:     sessionExpiries,
		}, nil
	}
	nowFn := func() int64 { return time.Now().UnixMilli() }
	if stores != nil && stores.Sessions != nil {
		nowFn = stores.Sessions.Now
	}
	return &PrincipalCache{
		c: cache.New[int64, PrincipalSnapshot](
			cache.WithTTL[int64, PrincipalSnapshot](ttl),
			cache.WithLoader[int64, PrincipalSnapshot](loader),
		),
		locks:    newPrincipalLocks(),
		authMode: AuthModeHybrid,
		now:      nowFn,
	}
}

// nowMillis returns the cache clock in Unix milliseconds for session expiry
// checks aligned with the underlying store clock.
func (p *PrincipalCache) nowMillis() int64 {
	if p == nil || p.now == nil {
		return time.Now().UnixMilli()
	}
	return p.now()
}

// Get returns the cached snapshot, resolving it from the store on a miss. Its
// read lock is the reader side of LockMutation: writers retain the matching
// write lock through commit and cache invalidation, so this read cannot observe
// a principal snapshot across a mutation boundary.
func (p *PrincipalCache) Get(ctx context.Context, userID int64) (PrincipalSnapshot, error) {
	unlock := p.locks.rLock(userID)
	defer unlock()
	return p.GetUnderBarrier(ctx, userID)
}

// WithReadBarrier runs fn while the user's principal mutation read barrier is
// held. It lets connection admission extend validation through a coordinator
// reservation, preventing a session or account mutation from interleaving
// between those two steps.
func (p *PrincipalCache) WithReadBarrier(userID int64, fn func() error) error {
	unlock := p.locks.rLock(userID)
	defer unlock()
	return fn()
}

// GetUnderBarrier returns the cached snapshot without acquiring a read lock.
// Callers must already hold the matching barrier through WithReadBarrier or an
// internal sequencer-owned equivalent.
func (p *PrincipalCache) GetUnderBarrier(ctx context.Context, userID int64) (PrincipalSnapshot, error) {
	snap, ok, err := p.c.Get(ctx, userID)
	if err != nil {
		return PrincipalSnapshot{}, err
	}
	if !ok {
		return PrincipalSnapshot{}, store.ErrNotFound
	}
	snap.Bindings = cloneRoleBindings(snap.Bindings)
	snap.Sessions = maps.Clone(snap.Sessions)
	return snap, nil
}

// cloneRoleBindings returns bindings that share no mutable scope-ID pointers
// with the cache entry, so callers cannot mutate a later authorization read.
func cloneRoleBindings(bindings []rbac.RoleBinding) []rbac.RoleBinding {
	cloned := make([]rbac.RoleBinding, len(bindings))
	for i, binding := range bindings {
		cloned[i] = binding
		cloned[i].GroupID = cloneID(binding.GroupID)
		cloned[i].ChannelID = cloneID(binding.ChannelID)
	}
	return cloned
}

// cloneID copies an optional scope ID.
func cloneID(value *int64) *int64 {
	if value == nil {
		return nil
	}
	id := *value
	return &id
}

// toRoleBindings converts generated nullable IDs into the domain binding
// shape used by authorization middleware.
func toRoleBindings(bindings []db.UserRoleBinding) []rbac.RoleBinding {
	out := make([]rbac.RoleBinding, 0, len(bindings))
	for _, binding := range bindings {
		out = append(out, rbac.RoleBinding{
			RoleKey:   binding.RoleKey,
			ScopeType: binding.ScopeType,
			GroupID:   nullableID(binding.GroupID),
			ChannelID: nullableID(binding.ChannelID),
		})
	}
	return out
}

// nullableID returns a pointer only for a valid database ID.
func nullableID(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	id := value.Int64
	return &id
}

// LockMutation blocks principal reads for the given users until the caller has
// committed its mutation and invalidated their cache entries.
func (p *PrincipalCache) LockMutation(userIDs ...int64) func() {
	return p.locks.lockMutation(userIDs...)
}

// Invalidate removes a user from the cache; the next Get re-resolves from the
// store. Write paths (password change, ban, role change) call this to make
// changes effective immediately.
func (p *PrincipalCache) Invalidate(userID int64) {
	p.c.Delete(userID)
}
