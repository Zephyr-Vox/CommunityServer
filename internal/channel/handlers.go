package channel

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

// ListGroupsHandler handles GET /api/v1/groups. The route must be mounted
// behind AuthN.
func ListGroupsHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		limit, offset, err := pagination(c)
		if err != nil {
			return api.InvalidField("limit", "limit must be 1-100 and offset must be non-negative")
		}
		response, err := svc.ListGroups(principal.UserID, limit, offset)
		if errors.Is(err, ErrPermissionRequired) {
			return echo.ErrForbidden
		}
		if err != nil {
			return err
		}
		return api.OK(c, http.StatusOK, response)
	})
}

// CreateGroupHandler handles POST /api/v1/groups. The route must be mounted
// behind AuthN; server-scoped group.create is rechecked by Service at dequeue.
func CreateGroupHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req createGroupRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		input := CreateGroupInput{
			Name:       req.Name,
			Position:   *req.Position,
			Visibility: req.Visibility,
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodPost, "/api/v1/groups", nil, nil, input)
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
		group, state, err := svc.CreateGroup(ctx, principal.UserID, input)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrResourceLimit):
			return api.NewError(api.CodeGroupLimitReached, http.StatusConflict, "group resource limit reached")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", group.ETag)
		setStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusCreated, group)
	})
}

// GetGroupHandler handles GET /api/v1/groups/:id. The route must be mounted
// behind AuthN.
func GetGroupHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		groupID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		group, etag, err := svc.GetGroup(principal.UserID, groupID)
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeGroupNotFound, http.StatusNotFound, "group not found")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", etag)
		return api.OK(c, http.StatusOK, group)
	})
}

// UpdateGroupHandler handles PATCH /api/v1/groups/:id. The route must be
// mounted behind AuthN; Service reauthorizes group.manage at the exact group
// scope at sequencer dequeue.
func UpdateGroupHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		groupID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		var req updateGroupRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		if req.Name == nil && req.Position == nil && req.Visibility == nil {
			return api.InvalidField("name", "at least one mutable field is required")
		}
		input := UpdateGroupInput{
			Name:       req.Name,
			Position:   req.Position,
			Visibility: req.Visibility,
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodPatch, "/api/v1/groups/:id", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(groupID, 10)}}, []realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}}, input)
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
		group, state, err := svc.UpdateGroup(ctx, principal.UserID, groupID, expectedETag, input)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeGroupNotFound, http.StatusNotFound, "group not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", group.ETag)
		setStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusOK, group)
	})
}

// DeleteGroupHandler handles DELETE /api/v1/groups/:id. The route must be
// mounted behind AuthN; Service reauthorizes group.manage at the exact group
// scope at sequencer dequeue.
func DeleteGroupHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		groupID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodDelete, "/api/v1/groups/:id", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(groupID, 10)}}, []realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}}, struct{}{})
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
		state, err := svc.DeleteGroup(ctx, principal.UserID, groupID, expectedETag)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeGroupNotFound, http.StatusNotFound, "group not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrGroupNotEmpty):
			return api.NewError(api.CodeGroupNotEmpty, http.StatusConflict, "group is not empty")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		setStateHeaders(c, state)
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// ListChannelsHandler handles GET /api/v1/channels. The route must be mounted
// behind AuthN.
func ListChannelsHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		limit, offset, err := pagination(c)
		if err != nil {
			return api.InvalidField("limit", "limit must be 1-100 and offset must be non-negative")
		}
		groupID, err := optionalID(c.QueryParam("group_id"))
		if err != nil {
			return api.InvalidField("group_id", "must be a positive decimal snowflake ID")
		}
		response, err := svc.ListChannels(principal.UserID, groupID, limit, offset)
		switch {
		case errors.Is(err, ErrParentNotFound):
			return api.NewError(api.CodeGroupNotFound, http.StatusNotFound, "parent group not found")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		return api.OK(c, http.StatusOK, response)
	})
}

// CreateChannelHandler handles POST /api/v1/channels. The route must be
// mounted behind AuthN; Service rechecks channel.create or
// channel.create_temporary at server or parent-group scope at dequeue.
func CreateChannelHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req createChannelRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		groupID, err := optionalIDValue(req.GroupID)
		if err != nil {
			return api.InvalidField("group_id", "must be a positive decimal snowflake ID")
		}
		input := CreateChannelInput{
			GroupID:    groupID,
			Name:       req.Name,
			Mode:       req.Mode,
			Temporary:  *req.Temporary,
			Visibility: req.Visibility,
			Capacity:   defaultCapacity(req.Capacity),
			Position:   *req.Position,
			Pinned:     *req.Pinned,
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodPost, "/api/v1/channels", nil, nil, input)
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
		channel, state, err := svc.CreateChannel(ctx, principal.UserID, input)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrParentNotFound):
			return api.NewError(api.CodeGroupNotFound, http.StatusNotFound, "parent group not found")
		case errors.Is(err, ErrTemporaryMode):
			return api.InvalidField("mode", "temporary channels must use voice mode")
		case errors.Is(err, ErrResourceLimit):
			return api.NewError(api.CodeChannelLimitReached, http.StatusConflict, "channel resource limit reached")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", channel.ETag)
		setStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusCreated, channel)
	})
}

// GetChannelHandler handles GET /api/v1/channels/:id. The route must be
// mounted behind AuthN.
func GetChannelHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		channelID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		channel, etag, err := svc.GetChannel(principal.UserID, channelID)
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeChannelNotFound, http.StatusNotFound, "channel not found")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", etag)
		return api.OK(c, http.StatusOK, channel)
	})
}

// UpdateChannelHandler handles PATCH /api/v1/channels/:id. The route must be
// mounted behind AuthN; Service reauthorizes channel.manage at the exact
// channel scope and validates any destination group at sequencer dequeue.
func UpdateChannelHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		channelID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		var req updateChannelRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		if req.Mode != nil || req.Temporary != nil || req.CreatedBy != nil {
			return api.InvalidField("mode", "mode, temporary, and created_by are immutable")
		}
		if !req.GroupID.Set && req.Name == nil && req.Visibility == nil && req.Capacity == nil && req.Position == nil && req.Pinned == nil {
			return api.InvalidField("name", "at least one mutable field is required")
		}
		groupID, err := optionalIDValue(req.GroupID.Value)
		if err != nil {
			return api.InvalidField("group_id", "must be a positive decimal snowflake ID")
		}
		input := UpdateChannelInput{
			GroupIDSet: req.GroupID.Set,
			GroupID:    groupID,
			Name:       req.Name,
			Visibility: req.Visibility,
			Capacity:   req.Capacity,
			Position:   req.Position,
			Pinned:     req.Pinned,
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodPatch, "/api/v1/channels/:id", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(channelID, 10)}}, []realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}}, input)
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
		channel, state, err := svc.UpdateChannel(ctx, principal.UserID, channelID, expectedETag, input)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeChannelNotFound, http.StatusNotFound, "channel not found")
		case errors.Is(err, ErrParentNotFound):
			return api.NewError(api.CodeGroupNotFound, http.StatusNotFound, "destination group not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrInvalidChannelState):
			return api.NewError(api.CodeChannelFull, http.StatusConflict, "capacity cannot be reduced below active membership")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", channel.ETag)
		setStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusOK, channel)
	})
}

// DeleteChannelHandler handles DELETE /api/v1/channels/:id. The route must be
// mounted behind AuthN; Service reauthorizes channel.manage at the exact
// channel scope at sequencer dequeue.
func DeleteChannelHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		channelID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodDelete, "/api/v1/channels/:id", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(channelID, 10)}}, []realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}}, struct{}{})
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
		state, err := svc.DeleteChannel(ctx, principal.UserID, channelID, expectedETag)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeChannelNotFound, http.StatusNotFound, "channel not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrChannelActive):
			return api.NewError(api.CodeVoiceControlUnavailable, http.StatusConflict, "channel has active voice authority")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		setStateHeaders(c, state)
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// KickVoiceMemberHandler handles POST /api/v1/channels/:id/members/:user_id/kick.
// The route must be mounted behind AuthN; Service reauthorizes member.kick at
// the exact channel scope and revokes only the target's voice session without
// terminating their control connection or login session.
//
// Errors:
//   - request.invalid_parameters: malformed channel or user ID, or missing Idempotency-Key
//   - request.idempotency_mismatch: Idempotency-Key reused for a different request
//   - user.self_action: cannot kick yourself
//   - user.not_found: target user does not exist
//   - channel.not_found: channel does not exist or is invisible to the actor
//   - channel.not_voice: target channel is not a voice channel
//   - rbac.forbidden: missing member.kick permission at channel scope
//   - rbac.protected_target: target is owner or at/above actor rank
//   - voice.not_in_channel: target is not currently in this voice channel
func KickVoiceMemberHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		channelID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		targetUserID, err := pathID(c.Param("user_id"))
		if err != nil {
			return api.InvalidField("user_id", "must be a positive decimal snowflake ID")
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v1/channels/:id/members/:user_id/kick",
			[]realtime.CanonicalField{
				{Name: "id", Value: strconv.FormatInt(channelID, 10)},
				{Name: "user_id", Value: strconv.FormatInt(targetUserID, 10)},
			},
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
		state, err := svc.KickVoiceMember(ctx, principal.UserID, channelID, targetUserID)
		if state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeChannelNotFound, http.StatusNotFound, "channel not found")
		case errors.Is(err, ErrVoiceKickUserNotFound):
			return api.NewError(api.CodeUserNotFound, http.StatusNotFound, "user not found")
		case errors.Is(err, ErrVoiceNotChannel):
			return api.NewError(api.CodeChannelNotVoice, http.StatusBadRequest, "channel is not a voice channel")
		case errors.Is(err, ErrVoiceKickSelf):
			return api.NewError(api.CodeUserSelfAction, http.StatusBadRequest, "cannot kick yourself")
		case errors.Is(err, ErrVoiceRankProtected):
			return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "kick target is protected")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case errors.Is(err, ErrVoiceNotInChannel):
			return api.NewError(api.CodeVoiceNotInChannel, http.StatusConflict, "user is not in this voice channel")
		case err != nil:
			return err
		}
		setStateHeaders(c, state)
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// ListGroupAccessHandler handles GET /api/v1/groups/:id/access. The route must
// be mounted behind AuthN; Service checks visibility and group.manage at the
// exact group scope.
func ListGroupAccessHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		groupID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		limit, offset, err := pagination(c)
		if err != nil {
			return api.InvalidField("limit", "limit must be 1-100 and offset must be non-negative")
		}
		response, etag, err := svc.ListGroupAccess(c.Request().Context(), principal.UserID, groupID, limit, offset)
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeGroupNotFound, http.StatusNotFound, "group not found")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", etag)
		return api.OK(c, http.StatusOK, response)
	})
}

// AddGroupAccessHandler handles POST /api/v1/groups/:id/access. The route must
// be mounted behind AuthN; Service reauthorizes group.manage and compares the
// exact group ETag inside its sequenced transaction.
func AddGroupAccessHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		groupID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		var req accessRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		if req.GrantParent {
			return api.InvalidField("grant_parent", "is only valid for channel access")
		}
		if req.ParentETag != "" {
			return api.InvalidField("parent_etag", "is only valid for channel access")
		}
		accessPrincipal, err := accessPrincipalFromRequest(req)
		if err != nil {
			return api.InvalidField("principal_type", "must contain exactly one valid principal matching principal_type")
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodPost, "/api/v1/groups/:id/access", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(groupID, 10)}}, []realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}}, accessPrincipal)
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
		result, err := svc.AddGroupAccess(ctx, principal.UserID, groupID, expectedETag, accessPrincipal)
		if result.State.Replay != nil {
			return commandhttp.ReplayDurable(c, *result.State.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeGroupNotFound, http.StatusNotFound, "group not found")
		case errors.Is(err, ErrAccessPrincipalNotFound):
			return api.NewError(api.CodeNotFound, http.StatusNotFound, "access principal not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrResourceLimit):
			return api.NewError(api.CodeGroupLimitReached, http.StatusConflict, "group access resource limit reached")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case errors.Is(err, ErrInvalidAccessPrincipal):
			return api.InvalidField("principal_type", "must contain exactly one valid principal matching principal_type")
		case err != nil:
			return err
		}
		setAccessMutationHeaders(c, result)
		status := http.StatusOK
		if result.Created {
			status = http.StatusCreated
		}
		return commandhttp.OK(c, status, snapshotAccessResponse(result.Entry))
	})
}

// DeleteGroupAccessHandler handles DELETE /api/v1/groups/:id/access/:access_id.
// The route must be mounted behind AuthN; Service reauthorizes group.manage and
// compares the exact group ETag inside its sequenced transaction.
func DeleteGroupAccessHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		groupID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		accessID, err := pathID(c.Param("access_id"))
		if err != nil {
			return api.InvalidField("access_id", "must be a positive decimal snowflake ID")
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodDelete, "/api/v1/groups/:id/access/:access_id", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(groupID, 10)}, {Name: "access_id", Value: strconv.FormatInt(accessID, 10)}}, []realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}}, struct{}{})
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
		result, err := svc.DeleteGroupAccess(ctx, principal.UserID, groupID, accessID, expectedETag)
		if result.State.Replay != nil {
			return commandhttp.ReplayDurable(c, *result.State.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeGroupNotFound, http.StatusNotFound, "group or access entry not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		setAccessMutationHeaders(c, result)
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// ListChannelAccessHandler handles GET /api/v1/channels/:id/access. The route
// must be mounted behind AuthN; Service checks visibility and channel.manage at
// the exact channel scope.
func ListChannelAccessHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		channelID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		limit, offset, err := pagination(c)
		if err != nil {
			return api.InvalidField("limit", "limit must be 1-100 and offset must be non-negative")
		}
		response, etag, err := svc.ListChannelAccess(c.Request().Context(), principal.UserID, channelID, limit, offset)
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeChannelNotFound, http.StatusNotFound, "channel not found")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", etag)
		return api.OK(c, http.StatusOK, response)
	})
}

// AddChannelAccessHandler handles POST /api/v1/channels/:id/access. The route
// must be mounted behind AuthN; Service reauthorizes channel.invite, compares
// the channel ETag, and when grant_parent is true compares parent_etag from the
// JSON body and returns the updated parent_etag in the JSON response.
func AddChannelAccessHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		channelID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		var req accessRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		accessPrincipal, err := accessPrincipalFromRequest(req)
		if err != nil {
			return api.InvalidField("principal_type", "must contain exactly one valid principal matching principal_type")
		}
		expectedParentETag := ""
		if req.GrantParent {
			if req.ParentETag == "" {
				return api.NewError(api.CodePreconditionRequired, http.StatusPreconditionRequired, "parent_etag is required when grant_parent is true")
			}
			if !realtime.StrongETagValid(req.ParentETag) {
				return api.InvalidField("parent_etag", "must contain exactly one strong ETag")
			}
			expectedParentETag = req.ParentETag
		}
		input := ChannelAccessInput{
			Principal:   accessPrincipal,
			GrantParent: req.GrantParent,
			ParentETag:  expectedParentETag,
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v1/channels/:id/access",
			[]realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(channelID, 10)}},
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
		result, err := svc.AddChannelAccess(ctx, principal.UserID, channelID, expectedETag, expectedParentETag, input)
		if result.State.Replay != nil {
			return commandhttp.ReplayDurable(c, *result.State.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeChannelNotFound, http.StatusNotFound, "channel not found")
		case errors.Is(err, ErrAccessPrincipalNotFound):
			return api.NewError(api.CodeNotFound, http.StatusNotFound, "access principal not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrResourceLimit):
			return api.NewError(api.CodeChannelLimitReached, http.StatusConflict, "channel access resource limit reached")
		case errors.Is(err, ErrParentAccessRequired):
			return api.NewError(api.CodeChannelPrivateParentRequired, http.StatusConflict, "private parent access required")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case errors.Is(err, ErrInvalidAccessPrincipal):
			return api.InvalidField("principal_type", "must contain exactly one valid principal matching principal_type")
		case err != nil:
			return err
		}
		setAccessMutationHeaders(c, result)
		status := http.StatusOK
		if result.Created {
			status = http.StatusCreated
		}
		return commandhttp.OK(c, status, snapshotChannelAccessResponse(result.Entry, result.ParentETag))
	})
}

// DeleteChannelAccessHandler handles DELETE /api/v1/channels/:id/access/:access_id.
// The route must be mounted behind AuthN; Service reauthorizes channel.invite
// and compares the exact channel ETag inside its sequenced transaction.
func DeleteChannelAccessHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		channelID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		accessID, err := pathID(c.Param("access_id"))
		if err != nil {
			return api.InvalidField("access_id", "must be a positive decimal snowflake ID")
		}
		expectedETag, err := exactIfMatch(c)
		if err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(principal.UserID, http.MethodDelete, "/api/v1/channels/:id/access/:access_id", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(channelID, 10)}, {Name: "access_id", Value: strconv.FormatInt(accessID, 10)}}, []realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}}, struct{}{})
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
		result, err := svc.DeleteChannelAccess(ctx, principal.UserID, channelID, accessID, expectedETag)
		if result.State.Replay != nil {
			return commandhttp.ReplayDurable(c, *result.State.Replay)
		}
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeChannelNotFound, http.StatusNotFound, "channel or access entry not found")
		case errors.Is(err, ErrPreconditionFailed):
			return api.NewError(api.CodePreconditionFailed, http.StatusPreconditionFailed, "precondition failed")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		setAccessMutationHeaders(c, result)
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// pagination parses the shared bounded list query shape.
func pagination(c *echo.Context) (limit, offset int64, err error) {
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

// optionalID parses an optional query snowflake.
func optionalID(raw string) (*int64, error) {
	if raw == "" {
		return nil, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return nil, errors.New("invalid snowflake")
	}
	return &id, nil
}

// optionalIDValue parses an optional JSON snowflake pointer.
func optionalIDValue(raw *string) (*int64, error) {
	if raw == nil {
		return nil, nil
	}
	if *raw == "" {
		return nil, errors.New("invalid snowflake")
	}
	return optionalID(*raw)
}

// pathID parses a required positive decimal snowflake path segment.
func pathID(raw string) (int64, error) {
	id, err := optionalID(raw)
	if err != nil || id == nil {
		return 0, errors.New("invalid snowflake")
	}
	return *id, nil
}

// exactIfMatch returns one exact If-Match strong ETag. Missing returns 428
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

// accessPrincipalFromRequest parses a JSON ACL request into the exact-one
// service principal shape while preserving decimal snowflake precision.
func accessPrincipalFromRequest(req accessRequest) (AccessPrincipalInput, error) {
	switch req.PrincipalType {
	case "user":
		if req.RoleKey != nil {
			return AccessPrincipalInput{}, errors.New("role key supplied for user principal")
		}
		userID, err := optionalIDValue(req.UserID)
		if err != nil || userID == nil {
			return AccessPrincipalInput{}, errors.New("invalid user principal")
		}
		return AccessPrincipalInput{Type: "user", UserID: userID}, nil
	case "role":
		if req.UserID != nil || req.RoleKey == nil || *req.RoleKey == "" {
			return AccessPrincipalInput{}, errors.New("invalid role principal")
		}
		return AccessPrincipalInput{Type: "role", RoleKey: req.RoleKey}, nil
	default:
		return AccessPrincipalInput{}, errors.New("invalid principal type")
	}
}

// setStateHeaders exposes the exact post-publication checkpoint for a
// successful mutation.
func setStateHeaders(c *echo.Context, state StateCommand) {
	commandhttp.SetStateCommandHeaders(c, state.CommandID, state.Checkpoint, state.Cursor)
}

// setAccessMutationHeaders exposes the post-command resource ETag along with
// normal state headers.
func setAccessMutationHeaders(c *echo.Context, result AccessMutation) {
	c.Response().Header().Set("ETag", result.ETag)
	setStateHeaders(c, result.State)
}

// idempotencyKey validates the one required retry key field for HTTP mutations.
func idempotencyKey(c *echo.Context) (string, error) {
	values := c.Request().Header.Values("Idempotency-Key")
	if len(values) != 1 || !realtime.IdempotencyKeyValid(values[0]) {
		return "", api.InvalidField("Idempotency-Key", "must be 16-64 characters using letters, digits, underscore, or hyphen")
	}
	return values[0], nil
}

// prepareHTTPMutation checks one completed durable result before a new command
// enters the service's sequenced authorization path.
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
