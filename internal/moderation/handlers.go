package moderation

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/commandhttp"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/realtime"
)

// ListHandler handles GET /api/v2/servers/:server_id/mutes.
func ListHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		scope, err := scopeFromQuery(c)
		if err != nil {
			return err
		}
		limit, err := api.ParseLimit(c.QueryParam("limit"))
		if err != nil {
			return err
		}
		cursorID, _, err := api.DecodeIDCursor(c.QueryParam("cursor"))
		if err != nil {
			return err
		}
		userID, err := optionalID(c.QueryParam("user_id"))
		if err != nil {
			return api.InvalidField("user_id", "must be a positive decimal snowflake ID")
		}
		kind := c.QueryParam("kind")
		if kind != "" && !validKind(kind) {
			return api.InvalidField("kind", "must be text, voice, or desktop_audio")
		}
		response, err := svc.List(principal.UserID, scope, userID, kind, cursorID, limit)
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeNotFound, http.StatusNotFound, "moderation scope not found")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		return api.OK(c, http.StatusOK, response)
	})
}

// CreateHandler handles POST /api/v2/servers/:server_id/mutes.
func CreateHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req createRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		scope, err := scopeFromRequest(req.Scope)
		if err != nil {
			return err
		}
		userID, err := requiredID(req.UserID)
		if err != nil {
			return api.InvalidField("user_id", "must be a positive decimal snowflake ID")
		}
		if req.DurationMS != nil && *req.DurationMS <= 0 {
			return api.InvalidField("duration_ms", "must be a positive integer")
		}
		input := CreateInput{
			Scope:      scope,
			UserID:     userID,
			Kind:       req.Kind,
			DurationMS: req.DurationMS,
			Reason:     req.Reason,
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/mutes",
			serverPathFields(c),
			nil,
			input,
		)
		if err != nil {
			return err
		}
		ctx, replayed, err := prepareHTTPMutation(c, svc, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		mute, state, err := svc.Create(ctx, principal.UserID, input)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeNotFound, http.StatusNotFound, "mute target not found")
		case errors.Is(err, ErrMuteExists):
			return api.NewError(api.CodeMuteConflict, http.StatusConflict, "mute already exists")
		case errors.Is(err, ErrInvalidMute):
			return api.InvalidField("duration_ms", "invalid mute parameters")
		case errors.Is(err, ErrResourceLimit):
			return api.NewError(api.CodeMuteLimitReached, http.StatusConflict, "active mute limit reached")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "mute target is protected")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", mute.ETag)
		return commandhttp.OK(c, http.StatusCreated, mute)
	})
}

// UpdateHandler handles PATCH /api/v2/servers/:server_id/mutes/:id.
func UpdateHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		muteID, err := requiredID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		var req updateRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		if req.DurationMS == nil && !req.ClearExpiry && req.Reason == nil {
			return api.InvalidField("body", "at least one mutable field is required")
		}
		if req.DurationMS != nil && req.ClearExpiry {
			return api.InvalidField("clear_expiry", "cannot be combined with duration_ms")
		}
		if req.DurationMS != nil && *req.DurationMS <= 0 {
			return api.InvalidField("duration_ms", "must be a positive integer")
		}
		input := UpdateInput{
			DurationMS:  req.DurationMS,
			ClearExpiry: req.ClearExpiry,
			Reason:      req.Reason,
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPatch,
			"/api/v2/servers/:server_id/mutes/:id",
			serverAndIDPathFields(c, muteID),
			[]realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}},
			input,
		)
		if err != nil {
			return err
		}
		ctx, replayed, err := prepareHTTPMutation(c, svc, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		mute, state, err := svc.Update(ctx, principal.UserID, muteID, expectedETag, input)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeMuteNotFound, http.StatusNotFound, "mute not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrInvalidMute):
			return api.InvalidField("duration_ms", "invalid mute parameters")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "mute target is protected")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", mute.ETag)
		return commandhttp.OK(c, http.StatusOK, mute)
	})
}

// DeleteHandler handles DELETE /api/v2/servers/:server_id/mutes/:id.
func DeleteHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		muteID, err := requiredID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodDelete,
			"/api/v2/servers/:server_id/mutes/:id",
			serverAndIDPathFields(c, muteID),
			[]realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}},
			struct{}{},
		)
		if err != nil {
			return err
		}
		ctx, replayed, err := prepareHTTPMutation(c, svc, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		state, err := svc.Delete(ctx, principal.UserID, muteID, expectedETag)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeMuteNotFound, http.StatusNotFound, "mute not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "mute target is protected")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// serverPathFields extracts the server_id path field when present.
func serverPathFields(c *echo.Context) []realtime.CanonicalField {
	if sid := c.Param("server_id"); sid != "" {
		return []realtime.CanonicalField{{Name: "server_id", Value: sid}}
	}
	return nil
}

// serverAndIDPathFields returns canonical path fields for server-scoped :id routes.
func serverAndIDPathFields(c *echo.Context, id int64) []realtime.CanonicalField {
	fields := serverPathFields(c)
	return append(fields, realtime.CanonicalField{Name: "id", Value: strconv.FormatInt(id, 10)})
}

// scopeFromQuery parses the Protocol v2 scope_kind + optional scope_id query
// parameters with exact field attribution.
func scopeFromQuery(c *echo.Context) (Scope, error) {
	return scopeFromRaw(c.QueryParam("scope_kind"), optionalString(c.QueryParam("scope_id")), "scope_kind", "scope_id")
}

// scopeFromRequest converts a JSON Scope object with exact field attribution.
func scopeFromRequest(scope scopeRequest) (Scope, error) {
	return scopeFromRaw(scope.Kind, scope.ID, "scope.kind", "scope.id")
}

// scopeFromRaw validates one server/group/channel scope and its matching ID.
func scopeFromRaw(kind string, rawID *string, kindField, idField string) (Scope, error) {
	switch kind {
	case "server":
		if rawID != nil {
			return Scope{}, api.InvalidField(idField, "must be omitted when scope kind is server")
		}
		return Scope{Type: "server"}, nil
	case "group", "channel":
		if rawID == nil {
			return Scope{}, api.InvalidField(idField, "is required for group or channel scope")
		}
		id, err := requiredID(*rawID)
		if err != nil {
			return Scope{}, api.InvalidField(idField, "must be a positive decimal snowflake ID")
		}
		return Scope{Type: kind, ID: &id}, nil
	default:
		return Scope{}, api.InvalidField(kindField, "must be server, group, or channel")
	}
}

// optionalID parses an optional positive decimal snowflake.
func optionalID(raw string) (*int64, error) {
	if raw == "" {
		return nil, nil
	}
	id, err := requiredID(raw)
	if err != nil {
		return nil, err
	}
	return &id, nil
}

// requiredID parses one positive decimal snowflake ID.
func requiredID(raw string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid snowflake")
	}
	return id, nil
}

// optionalString creates an optional pointer from one non-empty query value.
func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

// exactIfMatch returns one exact mute ETag field value.
func exactIfMatch(c *echo.Context) (string, error) {
	values := c.Request().Header.Values("If-Match")
	if len(values) == 0 {
		return "", api.NewError(api.CodePreconditionRequired, http.StatusPreconditionRequired, "If-Match header is required")
	}
	if len(values) != 1 || !realtime.StrongETagValid(values[0]) {
		return "", api.InvalidField("If-Match", "must contain exactly one strong ETag")
	}
	return values[0], nil
}

// idempotencyKey validates the one required retry key field for a mute command.
func idempotencyKey(c *echo.Context) (string, error) {
	values := c.Request().Header.Values("Idempotency-Key")
	if len(values) != 1 || !realtime.IdempotencyKeyValid(values[0]) {
		return "", api.InvalidField("Idempotency-Key", "must be 16-64 characters using letters, digits, underscore, or hyphen")
	}
	return values[0], nil
}

// prepareHTTPMutation checks durable completion before a mute service command
// performs its sequenced scope and rank authorization.
func prepareHTTPMutation(c *echo.Context, svc *Service, key string, identity realtime.HTTPCommandIdentity) (context.Context, bool, error) {
	command, err := realtime.NewHTTPMutationCommand(identity, key)
	if err != nil {
		return nil, false, err
	}
	ctx, replay, found, err := svc.PrepareHTTPMutation(c.Request().Context(), command)
	if errors.Is(err, realtime.ErrIdempotencyMismatch) {
		return nil, false, api.NewError(api.CodeIdempotencyMismatch, http.StatusConflict, "idempotency key reused with different request")
	}
	if err != nil {
		return nil, false, err
	}
	if found {
		return nil, true, commandhttp.ReplayDurable(c, replay)
	}
	return ctx, false, nil
}
