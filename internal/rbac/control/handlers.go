package control

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/commandhttp"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// ListRolesHandler handles GET /api/v2/servers/:server_id/rbac/roles.
func ListRolesHandler(svc *Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		limit, err := api.ParseLimit(c.QueryParam("limit"))
		if err != nil {
			return err
		}
		cursorKey, hasCursor, err := decodeRoleCursor(c.QueryParam("cursor"))
		if err != nil {
			return err
		}
		roles, err := svc.ListRoles(c.Request().Context())
		if err != nil {
			return err
		}
		total := int64(len(roles))
		start := 0
		if hasCursor {
			start = len(roles)
			for i := range roles {
				if roles[i].Key == cursorKey {
					start = i + 1
					break
				}
			}
		}
		items := make([]roleResponse, 0)
		var nextCursor string
		for i := start; i < len(roles); i++ {
			if int64(len(items)) == limit {
				nextCursor = encodeRoleCursor(items[len(items)-1].Key)
				break
			}
			items = append(items, newRoleResponse(&roles[i]))
		}
		return api.OK(c, http.StatusOK, api.NewPage(items, nextCursor, total))
	}
}

// CreateRoleHandler handles POST /api/v2/servers/:server_id/rbac/roles.
func CreateRoleHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req createRoleRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/rbac/roles",
			serverPathFields(c),
			nil,
			req,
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
		role, state, err := svc.CreateRole(ctx, principal.UserID, req.Key, req.DisplayName, req.Rank)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrInvalidRoleKey):
			return api.InvalidField("key", "invalid role key")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "role rank is protected")
		case errors.Is(err, store.ErrConflict):
			return api.NewError(api.CodeRoleAlreadyExists, http.StatusConflict, "role already exists")
		case errors.Is(err, ErrRoleManageRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		dto := newRoleResponse(role)
		c.Response().Header().Set("ETag", dto.ETag)
		return commandhttp.OK(c, http.StatusCreated, dto)
	})
}

// UpdateRoleHandler handles PATCH /api/v2/servers/:server_id/rbac/roles/:key.
func UpdateRoleHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		var req updateRoleRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		if req.DisplayName == nil && req.Rank == nil {
			return api.InvalidField("body", "at least one field is required")
		}
		roleKey := c.Param("key")
		pathFields := append(serverPathFields(c), realtime.CanonicalField{Name: "key", Value: roleKey})
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPatch,
			"/api/v2/servers/:server_id/rbac/roles/:key",
			pathFields,
			[]realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}},
			req,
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
		role, state, err := svc.UpdateRole(ctx, principal.UserID, roleKey, expectedETag, req.DisplayName, req.Rank)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			return api.NewError(api.CodeRoleNotFound, http.StatusNotFound, "role not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrImmutableRole):
			return api.NewError(api.CodeRoleProtected, http.StatusForbidden, "role is protected")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "role rank is protected")
		case errors.Is(err, ErrRoleManageRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		dto := newRoleResponse(role)
		c.Response().Header().Set("ETag", dto.ETag)
		return commandhttp.OK(c, http.StatusOK, dto)
	})
}

// DeleteRoleHandler handles DELETE /api/v2/servers/:server_id/rbac/roles/:key.
func DeleteRoleHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		roleKey := c.Param("key")
		pathFields := append(serverPathFields(c), realtime.CanonicalField{Name: "key", Value: roleKey})
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodDelete,
			"/api/v2/servers/:server_id/rbac/roles/:key",
			pathFields,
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
		state, err := svc.DeleteRole(ctx, principal.UserID, roleKey, expectedETag)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			return api.NewError(api.CodeRoleNotFound, http.StatusNotFound, "role not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrBuiltinRole):
			return api.NewError(api.CodeRoleProtected, http.StatusForbidden, "role is protected")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "role rank is protected")
		case errors.Is(err, store.ErrConflict):
			return api.NewError(api.CodeRoleInUse, http.StatusConflict, "role is still referenced")
		case errors.Is(err, ErrRoleManageRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// ListBindingsHandler handles GET /api/v2/servers/:server_id/rbac/bindings.
func ListBindingsHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		limit, err := api.ParseLimit(c.QueryParam("limit"))
		if err != nil {
			return err
		}
		cursorID, _, err := api.DecodeIDCursor(c.QueryParam("cursor"))
		if err != nil {
			return err
		}
		bindings, nextCursorID, total, err := svc.ListBindings(c.Request().Context(), principal.UserID, cursorID, limit)
		if err != nil {
			return err
		}
		response := make([]bindingResponse, 0, len(bindings))
		for i := range bindings {
			response = append(response, newBindingResponse(&bindings[i]))
		}
		var nextCursor string
		if nextCursorID > 0 {
			nextCursor = api.EncodeIDCursor(nextCursorID)
		}
		return api.OK(c, http.StatusOK, api.NewPage(response, nextCursor, total))
	})
}

// CreateBindingHandler handles POST /api/v2/servers/:server_id/rbac/bindings.
func CreateBindingHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req createBindingRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		userID, err := parsePositiveID(req.UserID)
		if err != nil {
			return api.InvalidField("user_id", "must be a positive integer string")
		}
		scope, err := parseScopeRequest(req.Scope)
		if err != nil {
			return err
		}
		input := BindingInput{
			UserID:    userID,
			RoleKey:   req.RoleKey,
			ScopeType: scope.Type,
			ScopeID:   scope.ID,
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/rbac/bindings",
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
		binding, created, state, err := svc.CreateBinding(ctx, principal.UserID, input)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrInvalidScope):
			return api.InvalidField("scope", "invalid binding scope")
		case errors.Is(err, store.ErrOwnerBindingProtected):
			return api.NewError(api.CodeLastOwnerProtected, http.StatusConflict, "owner binding is protected")
		case errors.Is(err, store.ErrNotFound):
			return api.NewError(api.CodeNotFound, http.StatusNotFound, "binding target not found")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "binding rank is protected")
		case errors.Is(err, ErrRoleManageRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		return commandhttp.OK(c, status, newBindingResponse(binding))
	})
}

// DeleteBindingHandler handles DELETE /api/v2/servers/:server_id/rbac/bindings/:id.
func DeleteBindingHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		bindingID, err := parsePositiveID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "invalid binding id")
		}
		pathFields := append(serverPathFields(c), realtime.CanonicalField{Name: "id", Value: strconv.FormatInt(bindingID, 10)})
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodDelete,
			"/api/v2/servers/:server_id/rbac/bindings/:id",
			pathFields,
			nil,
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
		state, err := svc.DeleteBinding(ctx, principal.UserID, bindingID)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			return api.NewError(api.CodeBindingNotFound, http.StatusNotFound, "binding not found")
		case errors.Is(err, store.ErrOwnerBindingProtected):
			return api.NewError(api.CodeLastOwnerProtected, http.StatusConflict, "owner binding is protected")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "binding rank is protected")
		case errors.Is(err, ErrRoleManageRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// TransferOwnerHandler handles POST /api/v2/servers/:server_id/owner/transfer.
func TransferOwnerHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req ownerTransferRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		targetUserID, err := parsePositiveID(req.TargetUserID)
		if err != nil {
			return api.InvalidField("target_user_id", "must be a positive integer string")
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/owner/transfer",
			serverPathFields(c),
			nil,
			req,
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
		state, err := svc.TransferOwner(ctx, principal.UserID, targetUserID)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, store.ErrOwnerTransferForbidden):
			return api.NewError(api.CodeForbidden, http.StatusForbidden, "current owner required")
		case errors.Is(err, store.ErrOwnerTransferTarget):
			return api.InvalidField("target_user_id", "invalid owner transfer target")
		case errors.Is(err, store.ErrNotFound):
			return api.NewError(api.CodeUserNotFound, http.StatusNotFound, "target user not found")
		case errors.Is(err, store.ErrInstallationInvariant):
			return api.NewError(api.CodeLastOwnerProtected, http.StatusConflict, "owner invariant violated")
		case err != nil:
			return err
		}
		return commandhttp.OK(c, http.StatusOK, ownerTransferResponse{
			PreviousOwnerID: strconv.FormatInt(principal.UserID, 10),
			NewOwnerID:      strconv.FormatInt(targetUserID, 10),
		})
	})
}

// GetConfigHandler handles GET /api/v2/servers/:server_id/rbac/config.
func GetConfigHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		scope, err := configScopeFromQuery(c)
		if err != nil {
			return err
		}
		config, etag, err := svc.GetConfig(c.Request().Context(), principal.UserID, scope)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return api.NewError(api.CodeNotFound, http.StatusNotFound, "permission config scope not found")
		case errors.Is(err, ErrRoleManageRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		response, err := newPermissionConfigResponse(config, etag)
		if err != nil {
			return err
		}
		c.Response().Header().Set("ETag", etag)
		return api.OK(c, http.StatusOK, response)
	})
}

// UpdateConfigHandler handles PUT /api/v2/servers/:server_id/rbac/config.
func UpdateConfigHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		var req updateConfigRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		scope, err := parseScopeRequest(req.Scope)
		if err != nil {
			return err
		}
		input := ConfigInput{Scope: scope, Config: req.Config}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPut,
			"/api/v2/servers/:server_id/rbac/config",
			serverPathFields(c),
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
		config, etag, state, err := svc.UpdateConfig(ctx, principal.UserID, expectedETag, input)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "permission grant is protected")
		case errors.Is(err, ErrManagementLost):
			return api.NewError(api.CodeForbidden, http.StatusForbidden, "cannot remove own management permission")
		case errors.Is(err, store.ErrNotFound):
			return api.NewError(api.CodeNotFound, http.StatusNotFound, "permission config scope not found")
		case errors.Is(err, store.ErrInvalidPermissionConfig):
			return api.InvalidField("config", "invalid permission config")
		case errors.Is(err, ErrRoleManageRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		response, err := newPermissionConfigResponse(config, etag)
		if err != nil {
			return err
		}
		c.Response().Header().Set("ETag", etag)
		return commandhttp.OK(c, http.StatusOK, response)
	})
}

// ResetConfigHandler handles POST /api/v2/servers/:server_id/rbac/config/reset.
func ResetConfigHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		var req resetConfigRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		scope, err := parseScopeRequest(req.Scope)
		if err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/rbac/config/reset",
			serverPathFields(c),
			[]realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}},
			scope,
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
		config, etag, state, err := svc.ResetConfig(ctx, principal.UserID, expectedETag, scope)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "permission grant is protected")
		case errors.Is(err, ErrManagementLost):
			return api.NewError(api.CodeForbidden, http.StatusForbidden, "cannot remove own management permission")
		case errors.Is(err, store.ErrNotFound):
			return api.NewError(api.CodeNotFound, http.StatusNotFound, "permission config scope not found")
		case errors.Is(err, ErrRoleManageRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		response, err := newPermissionConfigResponse(config, etag)
		if err != nil {
			return err
		}
		c.Response().Header().Set("ETag", etag)
		return commandhttp.OK(c, http.StatusOK, response)
	})
}

// serverPathFields extracts the server_id path field when present.
func serverPathFields(c *echo.Context) []realtime.CanonicalField {
	if sid := c.Param("server_id"); sid != "" {
		return []realtime.CanonicalField{{Name: "server_id", Value: sid}}
	}
	return nil
}

// encodeRoleCursor encodes one role key as an opaque keyset pagination cursor.
func encodeRoleCursor(roleKey string) string {
	return base64.RawURLEncoding.EncodeToString([]byte("role:" + roleKey))
}

// decodeRoleCursor decodes an opaque cursor created by encodeRoleCursor.
func decodeRoleCursor(raw string) (string, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", false, api.InvalidField("cursor", "must be a valid pagination cursor")
	}
	s := string(decoded)
	if !strings.HasPrefix(s, "role:") {
		return "", false, api.InvalidField("cursor", "must be a valid pagination cursor")
	}
	key := strings.TrimPrefix(s, "role:")
	if key == "" {
		return "", false, api.InvalidField("cursor", "must be a valid pagination cursor")
	}
	return key, true, nil
}

// parsePositiveID parses a positive snowflake ID from a string.
func parsePositiveID(raw string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}

// exactIfMatch returns one exact If-Match strong ETag.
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

// idempotencyKey validates the one required retry key field for an RBAC mutation.
func idempotencyKey(c *echo.Context) (string, error) {
	values := c.Request().Header.Values("Idempotency-Key")
	if len(values) != 1 || !realtime.IdempotencyKeyValid(values[0]) {
		return "", api.InvalidField("Idempotency-Key", "must be 16-64 characters using letters, digits, underscore, or hyphen")
	}
	return values[0], nil
}

// prepareHTTPMutation checks durable completion before a new control command
// performs its transaction-local role authorization.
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

// configScopeFromQuery parses Protocol v2 scope_kind + optional scope_id query
// parameters with exact field attribution.
func configScopeFromQuery(c *echo.Context) (store.ConfigScope, error) {
	var rawID *string
	if raw := c.QueryParam("scope_id"); raw != "" {
		rawID = &raw
	}
	return parseScopeFields(c.QueryParam("scope_kind"), rawID, "scope_kind", "scope_id")
}

// parseScopeRequest parses a Protocol v2 JSON scope object with exact field attribution.
func parseScopeRequest(scope scopeRequest) (store.ConfigScope, error) {
	return parseScopeFields(scope.Kind, scope.ID, "scope.kind", "scope.id")
}

// parseScopeFields validates one server/group/channel scope and its matching ID.
func parseScopeFields(kind string, rawID *string, kindField, idField string) (store.ConfigScope, error) {
	switch kind {
	case "server":
		if rawID != nil {
			return store.ConfigScope{}, api.InvalidField(idField, "must be omitted when scope kind is server")
		}
		return store.ConfigScope{Type: "server"}, nil
	case "group", "channel":
		if rawID == nil {
			return store.ConfigScope{}, api.InvalidField(idField, "is required for group or channel scope")
		}
		id, err := parsePositiveID(*rawID)
		if err != nil {
			return store.ConfigScope{}, api.InvalidField(idField, "must be a positive decimal snowflake ID")
		}
		return store.ConfigScope{Type: kind, ID: &id}, nil
	default:
		return store.ConfigScope{}, api.InvalidField(kindField, "must be server, group, or channel")
	}
}
