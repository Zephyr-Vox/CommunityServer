package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/auth"
	"zephyr.vox/server/ce/internal/commandhttp"
	"zephyr.vox/server/ce/internal/image"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/rbac/scope"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

const (
	serverIconMultipartField = "icon"
	maxServerNameRunes       = 64
)

var (
	errServerProfileUnavailable = errors.New("server: profile runtime unavailable")
	errServerPermissionRequired = errors.New("server: server.manage permission required")
	errServerPreconditionFailed = errors.New("server: precondition failed")
)

type updateServerProfileRequest struct {
	Name *string `json:"name" validate:"omitempty,min=1,max=64"`
}

type updateServerProfileIdentity struct {
	Name string `json:"name"`
}

type serverIconUploadIdentity struct {
	SHA256      string `json:"sha256"`
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
}

// serverProfileService owns Protocol v2 server display-profile reads and
// sequenced mutations (name updates, icon uploads, and icon resets).
type serverProfileService struct {
	serverID   string
	stores     *store.Stores
	principals *auth.PrincipalCache
	state      *realtime.StateStore
	sequencer  *realtime.PostCommitSequencer
	gate       *realtime.MutationGate
	durable    *realtime.DurableIdempotency
	avatar     *image.AvatarService
	authorizer *scope.Authorizer

	iconMu sync.Mutex
}

// newServerProfileService builds the server profile service from assembled App
// dependencies.
func newServerProfileService(
	serverID string,
	stores *store.Stores,
	principals *auth.PrincipalCache,
	state *realtime.StateStore,
	sequencer *realtime.PostCommitSequencer,
	gate *realtime.MutationGate,
	durable *realtime.DurableIdempotency,
	avatar *image.AvatarService,
) *serverProfileService {
	return &serverProfileService{
		serverID:   serverID,
		stores:     stores,
		principals: principals,
		state:      state,
		sequencer:  sequencer,
		gate:       gate,
		durable:    durable,
		avatar:     avatar,
		authorizer: scope.NewAuthorizer(),
	}
}

// getHandler handles GET /api/v2/servers/:server_id for any authenticated
// member, returning the current SnapshotServer DTO and strong ETag header.
func (s *serverProfileService) getHandler() echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		version, err := s.currentVersion()
		if err != nil {
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "server state unavailable", 2)
		}
		if _, exists := version.User(p.UserID); !exists {
			return echo.ErrForbidden
		}
		snapshot := realtime.SnapshotServerFor(s.serverID, version)
		c.Response().Header().Set("ETag", snapshot.ETag)
		return api.OK(c, http.StatusOK, snapshot)
	})
}

// updateHandler handles PATCH /api/v2/servers/:server_id. It requires
// server.manage, Idempotency-Key, and a matching strong If-Match ETag.
func (s *serverProfileService) updateHandler() echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := requireServerIdempotencyKey(c)
		if err != nil {
			return err
		}
		expectedETag, err := requireServerIfMatch(c)
		if err != nil {
			return err
		}
		var req updateServerProfileRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		if req.Name == nil {
			return api.InvalidField("name", "at least one updatable field is required")
		}
		name := strings.TrimSpace(*req.Name)
		if name == "" || utf8.RuneCountInString(name) > maxServerNameRunes {
			return api.InvalidField("name", "must be 1-64 non-blank characters")
		}

		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodPatch,
			"/api/v2/servers/:server_id",
			[]realtime.CanonicalField{{Name: "server_id", Value: s.serverID}},
			nil,
			updateServerProfileIdentity{Name: name},
		)
		if err != nil {
			return err
		}
		ctx, replayed, err := s.prepareHTTPMutation(c, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}

		res, err := s.updateName(ctx, p.UserID, expectedETag, name)
		if res.Replay != nil {
			return commandhttp.ReplayDurable(c, *res.Replay)
		}
		switch {
		case errors.Is(err, errServerPermissionRequired):
			return echo.ErrForbidden
		case errors.Is(err, errServerPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, errServerProfileUnavailable):
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "server state unavailable", 2)
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", res.Value.ETag)
		return commandhttp.OK(c, http.StatusOK, res.Value)
	})
}

// uploadIconHandler handles POST /api/v2/servers/:server_id/icon. It accepts a
// multipart "icon" image, transcodes it through AvatarService, commits the
// metadata atomically with server.updated, and cleans up stale objects.
func (s *serverProfileService) uploadIconHandler() echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := requireServerIdempotencyKey(c)
		if err != nil {
			return err
		}
		if s.avatar == nil {
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "image service unavailable", 2)
		}
		spooled, err := image.SpoolMultipartFile(c, serverIconMultipartField, s.avatar.MaxUploadSize())
		if err != nil {
			return err
		}
		defer spooled.Close()

		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/icon",
			[]realtime.CanonicalField{{Name: "server_id", Value: s.serverID}},
			nil,
			serverIconUploadIdentity{
				SHA256:      spooled.SHA256,
				Name:        spooled.FileName,
				ContentType: spooled.ContentType,
			},
		)
		if err != nil {
			return err
		}
		ctx, replayed, err := s.prepareHTTPMutation(c, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}

		// Fail fast on unauthorized callers before consuming transcode slots
		// or writing object-storage bytes. Sequencer execution re-checks the
		// exact same permission at commit time to prevent TOCTOU races.
		if err := s.checkManagePermission(p.UserID); err != nil {
			if errors.Is(err, errServerPermissionRequired) {
				return echo.ErrForbidden
			}
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "server state unavailable", 2)
		}

		res, err := s.uploadIcon(ctx, p.UserID, spooled.File)
		if res.Replay != nil {
			return commandhttp.ReplayDurable(c, *res.Replay)
		}
		if err != nil {
			if mapped := image.MapImageUploadError(err, serverIconMultipartField, api.CodeIconTooLarge); mapped != nil {
				return mapped
			}
			switch {
			case errors.Is(err, errServerPermissionRequired):
				return echo.ErrForbidden
			case errors.Is(err, errServerProfileUnavailable):
				return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "server state unavailable", 2)
			default:
				return err
			}
		}
		c.Response().Header().Set("ETag", res.Value.ETag)
		return commandhttp.OK(c, http.StatusOK, res.Value)
	})
}

// deleteIconHandler handles DELETE /api/v2/servers/:server_id/icon. It clears
// the custom server icon idempotently and emits server.updated when an icon
// was removed.
func (s *serverProfileService) deleteIconHandler() echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := requireServerIdempotencyKey(c)
		if err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodDelete,
			"/api/v2/servers/:server_id/icon",
			[]realtime.CanonicalField{{Name: "server_id", Value: s.serverID}},
			nil,
			struct{}{},
		)
		if err != nil {
			return err
		}
		ctx, replayed, err := s.prepareHTTPMutation(c, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}

		res, err := s.deleteIcon(ctx, p.UserID)
		if res.Replay != nil {
			return commandhttp.ReplayDurable(c, *res.Replay)
		}
		switch {
		case errors.Is(err, errServerPermissionRequired):
			return echo.ErrForbidden
		case errors.Is(err, errServerProfileUnavailable):
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "server state unavailable", 2)
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", res.Value.ETag)
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// updateName updates the server display name through the sequencer after
// re-authorizing server.manage and verifying expectedETag.
func (s *serverProfileService) updateName(ctx context.Context, actorID int64, expectedETag, name string) (realtime.DurableHTTPMutationResult[realtime.SnapshotServer], error) {
	return realtime.RunDurableHTTPMutation(ctx, realtime.DurableHTTPMutationParams[realtime.SnapshotServer]{
		Sequencer:      s.sequencer,
		Stores:         s.stores,
		Durable:        s.durable,
		ActorID:        actorID,
		UnavailableErr: errServerProfileUnavailable,
		Acquire:        s.acquireBarriers(actorID),
		Response: func(snapshot realtime.SnapshotServer) (int, any, store.IdempotencyHeaders) {
			return http.StatusOK, snapshot, store.IdempotencyHeaders{ETag: snapshot.ETag}
		},
		Mutate: func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer], error) {
			version, err := s.currentVersion()
			if err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			if err := s.authorizeManage(actorID, version); err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			current := realtime.SnapshotServerFor(s.serverID, version)
			if expectedETag != current.ETag {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, errServerPreconditionFailed
			}
			if current.Name == name {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{
					Value: current,
					Noop:  true,
				}, nil
			}
			if _, err := txStores.Installation.UpdateName(commandCtx, name); err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			snapshot, err := s.reserveServerUpdated(commandCtx, txStores, execution)
			if err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{Value: snapshot}, nil
		},
	})
}

// uploadIcon serializes icon storage and metadata commit so stale-object
// cleanup never deletes a concurrently uploaded newer icon.
func (s *serverProfileService) uploadIcon(ctx context.Context, actorID int64, src io.Reader) (realtime.DurableHTTPMutationResult[realtime.SnapshotServer], error) {
	if s.avatar == nil {
		return realtime.DurableHTTPMutationResult[realtime.SnapshotServer]{}, errServerProfileUnavailable
	}
	s.iconMu.Lock()
	defer s.iconMu.Unlock()

	name, hash, err := s.avatar.TranscodeAndStore(ctx, src)
	if err != nil {
		return realtime.DurableHTTPMutationResult[realtime.SnapshotServer]{}, err
	}

	var previousIcon *string
	res, err := realtime.RunDurableHTTPMutation(ctx, realtime.DurableHTTPMutationParams[realtime.SnapshotServer]{
		Sequencer:      s.sequencer,
		Stores:         s.stores,
		Durable:        s.durable,
		ActorID:        actorID,
		UnavailableErr: errServerProfileUnavailable,
		Acquire:        s.acquireBarriers(actorID),
		Response: func(snapshot realtime.SnapshotServer) (int, any, store.IdempotencyHeaders) {
			return http.StatusOK, snapshot, store.IdempotencyHeaders{ETag: snapshot.ETag}
		},
		Mutate: func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer], error) {
			version, err := s.currentVersion()
			if err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			if err := s.authorizeManage(actorID, version); err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			previousIcon = version.Server().Icon
			if _, err := txStores.Installation.UpdateIcon(commandCtx, &name, &hash); err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			snapshot, err := s.reserveServerUpdated(commandCtx, txStores, execution)
			if err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{Value: snapshot}, nil
		},
	})
	if err != nil {
		if !errors.Is(err, realtime.ErrSequencerFailed) && !errors.Is(err, realtime.ErrCommandPanic) {
			_ = s.avatar.DeleteAvatar(ctx, name)
		}
		return realtime.DurableHTTPMutationResult[realtime.SnapshotServer]{}, err
	}
	if res.Replay != nil {
		_ = s.avatar.DeleteAvatar(ctx, name)
		return res, nil
	}
	if previousIcon != nil && *previousIcon != "" && *previousIcon != name {
		_ = s.avatar.DeleteAvatar(ctx, *previousIcon)
	}
	return res, nil
}

// deleteIcon clears the custom server icon through the sequencer and removes
// the superseded object best-effort after commit.
func (s *serverProfileService) deleteIcon(ctx context.Context, actorID int64) (realtime.DurableHTTPMutationResult[realtime.SnapshotServer], error) {
	s.iconMu.Lock()
	defer s.iconMu.Unlock()

	var previousIcon *string
	res, err := realtime.RunDurableHTTPMutation(ctx, realtime.DurableHTTPMutationParams[realtime.SnapshotServer]{
		Sequencer:      s.sequencer,
		Stores:         s.stores,
		Durable:        s.durable,
		ActorID:        actorID,
		UnavailableErr: errServerProfileUnavailable,
		Acquire:        s.acquireBarriers(actorID),
		Response: func(snapshot realtime.SnapshotServer) (int, any, store.IdempotencyHeaders) {
			return http.StatusNoContent, nil, store.IdempotencyHeaders{ETag: snapshot.ETag}
		},
		Mutate: func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer], error) {
			version, err := s.currentVersion()
			if err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			if err := s.authorizeManage(actorID, version); err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			current := realtime.SnapshotServerFor(s.serverID, version)
			if current.Icon == nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{
					Value: current,
					Noop:  true,
				}, nil
			}
			previousIcon = current.Icon
			if _, err := txStores.Installation.UpdateIcon(commandCtx, nil, nil); err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			snapshot, err := s.reserveServerUpdated(commandCtx, txStores, execution)
			if err != nil {
				return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{}, err
			}
			return realtime.DurableHTTPMutationOutcome[realtime.SnapshotServer]{Value: snapshot}, nil
		},
	})
	if err != nil || res.Replay != nil {
		return res, err
	}
	if previousIcon != nil && *previousIcon != "" && s.avatar != nil {
		_ = s.avatar.DeleteAvatar(ctx, *previousIcon)
	}
	return res, nil
}

// reserveServerUpdated builds the next persistent candidate from txStores and
// reserves one server-scoped server.updated event carrying the flat
// SnapshotServer payload.
func (s *serverProfileService) reserveServerUpdated(ctx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (realtime.SnapshotServer, error) {
	candidate, err := s.state.BuildPersistentCandidateFrom(ctx, txStores)
	if err != nil {
		return realtime.SnapshotServer{}, err
	}
	snapshot := realtime.SnapshotServerFor(s.serverID, candidate.Version())
	data, err := json.Marshal(snapshot)
	if err != nil {
		return realtime.SnapshotServer{}, err
	}
	events := []realtime.StateEventTemplate{{
		EventType: "server.updated",
		Scope:     realtime.Scope{Type: "server"},
		Data:      data,
	}}
	if _, err := execution.Reserve(realtime.PublicationRequest{
		Candidate: candidate,
		Events:    events,
	}); err != nil {
		return realtime.SnapshotServer{}, err
	}
	return snapshot, nil
}

// acquireBarriers locks actorID's principal barrier and the shared persistent
// mutation gate from sequencer dequeue through StatePublication.
func (s *serverProfileService) acquireBarriers(actorID int64) func(context.Context) (func(), error) {
	return func(commandCtx context.Context) (func(), error) {
		unlock := s.principals.LockMutation(actorID)
		release, err := s.gate.Acquire(commandCtx)
		if err != nil {
			unlock()
			return nil, err
		}
		return func() {
			release()
			unlock()
		}, nil
	}
}

// currentVersion returns the live immutable StateVersion or an availability error.
func (s *serverProfileService) currentVersion() (*realtime.StateVersion, error) {
	if s == nil || s.state == nil {
		return nil, errServerProfileUnavailable
	}
	version := s.state.Current()
	if version == nil {
		return nil, errServerProfileUnavailable
	}
	return version, nil
}

// checkManagePermission performs a lock-free fast-path server.manage check
// against the current immutable StateVersion.
func (s *serverProfileService) checkManagePermission(actorID int64) error {
	version, err := s.currentVersion()
	if err != nil {
		return err
	}
	return s.authorizeManage(actorID, version)
}

// authorizeManage evaluates server.manage for actorID against version,
// rejecting missing or banned users even if they held a stale token.
func (s *serverProfileService) authorizeManage(actorID int64, version *realtime.StateVersion) error {
	user, exists := version.User(actorID)
	if !exists || user.Banned {
		return errServerPermissionRequired
	}
	decision, err := s.authorizer.Decide(actorID, realtime.Scope{Type: "server"}, rbac.PermServerManage, version)
	if err != nil {
		return err
	}
	if !decision.Allow {
		return errServerPermissionRequired
	}
	return nil
}

// prepareHTTPMutation performs fast-path durable replay lookup before
// validating preconditions or entering the sequencer.
func (s *serverProfileService) prepareHTTPMutation(c *echo.Context, key string, identity realtime.HTTPCommandIdentity) (context.Context, bool, error) {
	if s == nil || s.durable == nil {
		return nil, false, api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "command runtime unavailable", 2)
	}
	command, err := realtime.NewHTTPMutationCommand(identity, key)
	if err != nil {
		return nil, false, err
	}
	replay, found, err := s.durable.Lookup(c.Request().Context(), command.Identity, command.IdempotencyKey)
	if errors.Is(err, realtime.ErrIdempotencyMismatch) {
		return nil, false, api.NewError(api.CodeIdempotencyMismatch, http.StatusConflict, "idempotency key reused with different request")
	}
	if err != nil {
		return nil, false, err
	}
	if found {
		return nil, true, commandhttp.ReplayDurable(c, replay)
	}
	return realtime.WithHTTPMutationCommand(c.Request().Context(), command), false, nil
}

// requireServerIdempotencyKey validates the single Idempotency-Key header.
func requireServerIdempotencyKey(c *echo.Context) (string, error) {
	values := c.Request().Header.Values("Idempotency-Key")
	if len(values) != 1 || !realtime.IdempotencyKeyValid(values[0]) {
		return "", api.InvalidField("Idempotency-Key", "must be 16-64 characters using letters, digits, underscore, or hyphen")
	}
	return values[0], nil
}

// requireServerIfMatch validates the single strong If-Match ETag header.
func requireServerIfMatch(c *echo.Context) (string, error) {
	values := c.Request().Header.Values("If-Match")
	if len(values) == 0 {
		return "", api.NewError(api.CodePreconditionRequired, http.StatusPreconditionRequired, "If-Match header is required")
	}
	if len(values) != 1 || !realtime.StrongETagValid(values[0]) {
		return "", api.InvalidField("If-Match", "must contain exactly one strong ETag")
	}
	return values[0], nil
}

// currentServerProfile returns the live community server profile from the
// immutable StateStore, falling back to SQLite when realtime is not yet active.
func (a *App) currentServerProfile(ctx context.Context) (auth.ServerProfileInfo, error) {
	a.runtimeMu.RLock()
	state := a.state
	a.runtimeMu.RUnlock()
	if state != nil {
		if version := state.Current(); version != nil {
			profile := version.Server()
			id := a.serverID
			if id == "" {
				id = profile.ID
			}
			return auth.ServerProfileInfo{
				ID:       id,
				Name:     profile.Name,
				Icon:     profile.Icon,
				IconHash: profile.IconHash,
			}, nil
		}
	}
	inst, err := a.stores.Installation.Get(ctx)
	if err != nil {
		return auth.ServerProfileInfo{}, err
	}
	return auth.ServerProfileInfo{
		ID:       inst.InstallationID,
		Name:     inst.Name,
		Icon:     nullStringPtr(inst.Icon),
		IconHash: nullStringPtr(inst.IconHash),
	}, nil
}

// nullStringPtr converts a valid non-empty sql.NullString into a string pointer.
func nullStringPtr(v sql.NullString) *string {
	if !v.Valid || v.String == "" {
		return nil
	}
	s := v.String
	return &s
}
