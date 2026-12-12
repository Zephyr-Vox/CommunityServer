package control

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
	"zephyr.vox/server/ce/internal/store"
)

// ListRolesHandler handles GET /api/v1/rbac/roles. The route must be mounted
// behind AuthN.
func ListRolesHandler(svc *Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		limit, offset, err := bindingPagination(c)
		if err != nil {
			return api.InvalidField("limit", "invalid limit or offset")
		}
		roles, err := svc.ListRoles(c.Request().Context())
		if err != nil {
			return err
		}
		total := int64(len(roles))
		response := make([]roleResponse, 0)
		if offset < total {
			end := min(offset+limit, total)
			response = make([]roleResponse, 0, end-offset)
			for i := offset; i < end; i++ {
				response = append(response, newRoleResponse(&roles[i]))
			}
		}
		return api.OK(c, http.StatusOK, api.NewPage(response, limit, offset, total))
	}
}

// CreateRoleHandler handles POST /api/v1/rbac/roles. The route must be mounted
// behind AuthN; Service rechecks role.manage in its sequenced transaction.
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
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodPost, "/api/v1/rbac/roles", nil, nil, req)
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
		setStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusCreated, dto)
	})
}

// UpdateRoleHandler handles PATCH /api/v1/rbac/roles/:key. The route must be
// mounted behind AuthN; Service rechecks role.manage and If-Match in its
// sequenced transaction.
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
			return api.InvalidField("display_name", "at least one field is required")
		}
		roleKey := c.Param("key")
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPatch,
			"/api/v1/rbac/roles/:key",
			[]realtime.CanonicalField{{Name: "key", Value: roleKey}},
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
		setStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusOK, dto)
	})
}

// DeleteRoleHandler handles DELETE /api/v1/rbac/roles/:key. The route must be
// mounted behind AuthN; Service rechecks role.manage and If-Match in its
// sequenced transaction.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodDelete,
			"/api/v1/rbac/roles/:key",
			[]realtime.CanonicalField{{Name: "key", Value: roleKey}},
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
		setStateHeaders(c, state)
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// ListBindingsHandler handles GET /api/v1/rbac/bindings. The route must be
// mounted behind AuthN and Require(role.manage).
func ListBindingsHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		limit, offset, err := bindingPagination(c)
		if err != nil {
			return api.InvalidField("limit", "invalid limit or offset")
		}
		bindings, total, err := svc.ListBindings(c.Request().Context(), principal.UserID, limit, offset)
		if err != nil {
			return err
		}
		response := make([]bindingResponse, 0, len(bindings))
		for i := range bindings {
			response = append(response, newBindingResponse(&bindings[i]))
		}
		return api.OK(c, http.StatusOK, api.NewPage(response, limit, offset, total))
	})
}

// CreateBindingHandler handles POST /api/v1/rbac/bindings. The route must be
// mounted behind AuthN; Service rechecks role.manage in its sequenced transaction.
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
		var scopeID *int64
		if req.Scope.ID != nil {
			id, err := parsePositiveID(*req.Scope.ID)
			if err != nil {
				return api.InvalidField("scope.id", "must be a positive integer string")
			}
			scopeID = &id
		}
		input := BindingInput{
			UserID:    userID,
			RoleKey:   req.RoleKey,
			ScopeType: req.Scope.Type,
			ScopeID:   scopeID,
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodPost, "/api/v1/rbac/bindings", nil, nil, input)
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
			return api.NewError(api.CodeLastOwnerProtected, http.StatusForbidden, "owner binding is protected")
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
		setStateHeaders(c, state)
		return commandhttp.OK(c, status, newBindingResponse(binding))
	})
}

// DeleteBindingHandler handles DELETE /api/v1/rbac/bindings/:id. The route
// must be mounted behind AuthN; Service rechecks role.manage in its sequenced transaction.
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
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodDelete, "/api/v1/rbac/bindings/:id", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(bindingID, 10)}}, nil, struct{}{})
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
			return api.NewError(api.CodeLastOwnerProtected, http.StatusForbidden, "owner binding is protected")
		case errors.Is(err, ErrRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "binding rank is protected")
		case errors.Is(err, ErrRoleManageRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		setStateHeaders(c, state)
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// TransferOwnerHandler handles POST /api/v1/owner/transfer. The route must be
// mounted behind AuthN; the service verifies the caller is the current owner.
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
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodPost, "/api/v1/owner/transfer", nil, nil, req)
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
		setStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusOK, ownerTransferResponse{
			PreviousOwnerID: strconv.FormatInt(principal.UserID, 10),
			NewOwnerID:      strconv.FormatInt(targetUserID, 10),
		})
	})
}

// GetConfigHandler handles GET /api/v1/rbac/config. The route must be mounted
// behind AuthN and Require(role.manage).
func GetConfigHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		scope, err := configScopeFromQuery(c)
		if err != nil {
			return api.InvalidField("scope_type", "invalid permission config scope")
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

// UpdateConfigHandler handles PUT /api/v1/rbac/config. The route must be
// mounted behind AuthN; Service rechecks role.manage in its sequenced transaction.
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
		scope, err := configScopeFromRequest(req.Scope)
		if err != nil {
			return api.InvalidField("scope", "invalid permission config scope")
		}
		input := ConfigInput{Scope: scope, Config: req.Config}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodPut, "/api/v1/rbac/config", nil, []realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}}, input)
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
		setStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusOK, response)
	})
}

// ResetConfigHandler handles POST /api/v1/rbac/config/reset. The route must
// be mounted behind AuthN; Service rechecks role.manage in its sequenced transaction.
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
		scope, err := configScopeFromRequest(req.Scope)
		if err != nil {
			return api.InvalidField("scope", "invalid permission config scope")
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodPost, "/api/v1/rbac/config/reset", nil, []realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}}, scope)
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
		setStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusOK, response)
	})
}

// bindingPagination reads bounded pagination query parameters.
func bindingPagination(c *echo.Context) (limit, offset int64, err error) {
	limit = 50
	if raw := c.QueryParam("limit"); raw != "" {
		limit, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || limit < 1 || limit > 100 {
			return 0, 0, errors.New("invalid limit")
		}
	}
	if raw := c.QueryParam("offset"); raw != "" {
		offset, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || offset < 0 {
			return 0, 0, errors.New("invalid offset")
		}
	}
	return limit, offset, nil
}

// parsePositiveID parses a positive snowflake ID from a string.
func parsePositiveID(raw string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}

// exactIfMatch returns one exact If-Match strong ETag. Absence returns 428
// request.precondition_required; malformed or repeated headers return 400.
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

// idempotencyKey validates the one required retry key field for an RBAC
// control-plane mutation. Repeated fields are deliberately rejected.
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

// setStateHeaders writes one completed RBAC command's exact replay checkpoint.
func setStateHeaders(c *echo.Context, state StateCommand) {
	commandhttp.SetStateCommandHeaders(c, state.CommandID, state.Checkpoint, state.Cursor)
}

// configScopeFromQuery parses the exact permission-config scope query shape.
func configScopeFromQuery(c *echo.Context) (store.ConfigScope, error) {
	scope := configScopeRequest{Type: c.QueryParam("scope_type")}
	if raw := c.QueryParam("scope_id"); raw != "" {
		scope.ID = &raw
	}
	return configScopeFromRequest(scope)
}

// configScopeFromRequest converts and validates a config scope DTO.
func configScopeFromRequest(scope configScopeRequest) (store.ConfigScope, error) {
	if scope.Type == "server" && scope.ID == nil {
		return store.ConfigScope{Type: scope.Type}, nil
	}
	if (scope.Type == "group" || scope.Type == "channel") && scope.ID != nil {
		id, err := parsePositiveID(*scope.ID)
		if err != nil {
			return store.ConfigScope{}, err
		}
		return store.ConfigScope{Type: scope.Type, ID: &id}, nil
	}
	return store.ConfigScope{}, errors.New("invalid config scope")
}
