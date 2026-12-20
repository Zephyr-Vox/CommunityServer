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

// ListGroupsHandler handles GET /api/v2/servers/:server_id/groups.
func ListGroupsHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		limit, err := api.ParseLimit(c.QueryParam("limit"))
		if err != nil {
			return err
		}
		cursorPos, cursorID, hasCursor, err := api.DecodePositionCursor(c.QueryParam("cursor"))
		if err != nil {
			return err
		}
		response, err := svc.ListGroups(principal.UserID, cursorPos, cursorID, hasCursor, limit)
		if errors.Is(err, ErrPermissionRequired) {
			return echo.ErrForbidden
		}
		if err != nil {
			return err
		}
		return api.OK(c, http.StatusOK, response)
	})
}

// CreateGroupHandler handles POST /api/v2/servers/:server_id/groups.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/groups",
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
		return commandhttp.OK(c, http.StatusCreated, group)
	})
}

// GetGroupHandler handles GET /api/v2/servers/:server_id/groups/:id.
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

// UpdateGroupHandler handles PATCH /api/v2/servers/:server_id/groups/:id.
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
			return api.InvalidField("body", "at least one mutable field is required")
		}
		input := UpdateGroupInput{
			Name:       req.Name,
			Position:   req.Position,
			Visibility: req.Visibility,
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPatch,
			"/api/v2/servers/:server_id/groups/:id",
			serverAndIDPathFields(c, groupID),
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
		return commandhttp.OK(c, http.StatusOK, group)
	})
}

// DeleteGroupHandler handles DELETE /api/v2/servers/:server_id/groups/:id.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodDelete,
			"/api/v2/servers/:server_id/groups/:id",
			serverAndIDPathFields(c, groupID),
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
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// ListChannelsHandler handles GET /api/v2/servers/:server_id/channels.
func ListChannelsHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		limit, err := api.ParseLimit(c.QueryParam("limit"))
		if err != nil {
			return err
		}
		cursorPos, cursorID, hasCursor, err := api.DecodePositionCursor(c.QueryParam("cursor"))
		if err != nil {
			return err
		}
		groupID, err := optionalID(c.QueryParam("group_id"))
		if err != nil {
			return api.InvalidField("group_id", "must be a positive decimal snowflake ID")
		}
		response, err := svc.ListChannels(principal.UserID, groupID, cursorPos, cursorID, hasCursor, limit)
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

// CreateChannelHandler handles POST /api/v2/servers/:server_id/channels.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/channels",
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
		ch, state, err := svc.CreateChannel(ctx, principal.UserID, input)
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
		c.Response().Header().Set("ETag", ch.ETag)
		return commandhttp.OK(c, http.StatusCreated, ch)
	})
}

// GetChannelHandler handles GET /api/v2/servers/:server_id/channels/:id.
func GetChannelHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		channelID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		ch, etag, err := svc.GetChannel(principal.UserID, channelID)
		switch {
		case errors.Is(err, ErrTargetNotFound):
			return api.NewError(api.CodeChannelNotFound, http.StatusNotFound, "channel not found")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", etag)
		return api.OK(c, http.StatusOK, ch)
	})
}

// UpdateChannelHandler handles PATCH /api/v2/servers/:server_id/channels/:id.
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
		if req.Mode != nil {
			return api.InvalidField("mode", "mode is immutable")
		}
		if req.Temporary != nil {
			return api.InvalidField("temporary", "temporary is immutable")
		}
		if req.CreatedBy != nil {
			return api.InvalidField("created_by", "created_by is immutable")
		}
		if !req.GroupID.Set && req.Name == nil && req.Visibility == nil && req.Capacity == nil && req.Position == nil && req.Pinned == nil {
			return api.InvalidField("body", "at least one mutable field is required")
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
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPatch,
			"/api/v2/servers/:server_id/channels/:id",
			serverAndIDPathFields(c, channelID),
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
		ch, state, err := svc.UpdateChannel(ctx, principal.UserID, channelID, expectedETag, input)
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
		c.Response().Header().Set("ETag", ch.ETag)
		return commandhttp.OK(c, http.StatusOK, ch)
	})
}

// DeleteChannelHandler handles DELETE /api/v2/servers/:server_id/channels/:id.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodDelete,
			"/api/v2/servers/:server_id/channels/:id",
			serverAndIDPathFields(c, channelID),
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
			return api.NewError(api.CodeChannelInUse, http.StatusConflict, "channel has active voice members")
		case errors.Is(err, ErrPermissionRequired):
			return echo.ErrForbidden
		case err != nil:
			return err
		}
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// KickVoiceMemberHandler handles POST /api/v2/servers/:server_id/channels/:id/members/:user_id/kick.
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
		pathFields := append(serverAndIDPathFields(c, channelID), realtime.CanonicalField{Name: "user_id", Value: strconv.FormatInt(targetUserID, 10)})
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/channels/:id/members/:user_id/kick",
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
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// ListGroupAccessHandler handles GET /api/v2/servers/:server_id/groups/:id/access.
func ListGroupAccessHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		groupID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		limit, err := api.ParseLimit(c.QueryParam("limit"))
		if err != nil {
			return err
		}
		cursorID, _, err := api.DecodeIDCursor(c.QueryParam("cursor"))
		if err != nil {
			return err
		}
		response, etag, err := svc.ListGroupAccess(c.Request().Context(), principal.UserID, groupID, cursorID, limit)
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

// AddGroupAccessHandler handles POST /api/v2/servers/:server_id/groups/:id/access.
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
		accessPrincipal, err := accessPrincipalFromRequest(req.Principal)
		if err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/groups/:id/access",
			serverAndIDPathFields(c, groupID),
			[]realtime.CanonicalField{{Name: "If-Match", Value: expectedETag}},
			accessPrincipal,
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
			return api.InvalidField("principal", "must contain exactly one valid principal matching kind")
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", result.ETag)
		status := http.StatusOK
		if result.Created {
			status = http.StatusCreated
		}
		return commandhttp.OK(c, status, snapshotAccessResponse(result.Entry))
	})
}

// DeleteGroupAccessHandler handles DELETE /api/v2/servers/:server_id/groups/:id/access/:access_id.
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
		pathFields := append(serverAndIDPathFields(c, groupID), realtime.CanonicalField{Name: "access_id", Value: strconv.FormatInt(accessID, 10)})
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodDelete,
			"/api/v2/servers/:server_id/groups/:id/access/:access_id",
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
		c.Response().Header().Set("ETag", result.ETag)
		return commandhttp.NoContent(c, http.StatusNoContent)
	})
}

// ListChannelAccessHandler handles GET /api/v2/servers/:server_id/channels/:id/access.
func ListChannelAccessHandler(svc *Service) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		channelID, err := pathID(c.Param("id"))
		if err != nil {
			return api.InvalidField("id", "must be a positive decimal snowflake ID")
		}
		limit, err := api.ParseLimit(c.QueryParam("limit"))
		if err != nil {
			return err
		}
		cursorID, _, err := api.DecodeIDCursor(c.QueryParam("cursor"))
		if err != nil {
			return err
		}
		response, etag, err := svc.ListChannelAccess(c.Request().Context(), principal.UserID, channelID, cursorID, limit)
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

// AddChannelAccessHandler handles POST /api/v2/servers/:server_id/channels/:id/access.
// grant_parent executes atomically under the channel's single If-Match header.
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
		accessPrincipal, err := accessPrincipalFromRequest(req.Principal)
		if err != nil {
			return err
		}
		input := ChannelAccessInput{
			Principal:   accessPrincipal,
			GrantParent: req.GrantParent,
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/channels/:id/access",
			serverAndIDPathFields(c, channelID),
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
		result, err := svc.AddChannelAccess(ctx, principal.UserID, channelID, expectedETag, input)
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
			return api.InvalidField("principal", "must contain exactly one valid principal matching kind")
		case err != nil:
			return err
		}
		c.Response().Header().Set("ETag", result.ETag)
		status := http.StatusOK
		if result.Created {
			status = http.StatusCreated
		}
		return commandhttp.OK(c, status, snapshotAccessResponse(result.Entry))
	})
}

// DeleteChannelAccessHandler handles DELETE /api/v2/servers/:server_id/channels/:id/access/:access_id.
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
		pathFields := append(serverAndIDPathFields(c, channelID), realtime.CanonicalField{Name: "access_id", Value: strconv.FormatInt(accessID, 10)})
		identity, err := realtime.NewHTTPCommandIdentity(
			principal.UserID,
			http.MethodDelete,
			"/api/v2/servers/:server_id/channels/:id/access/:access_id",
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
		c.Response().Header().Set("ETag", result.ETag)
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

// accessPrincipalFromRequest parses a Protocol v2 tagged principal object into
// the exact-one service principal shape with accurate field error attribution.
func accessPrincipalFromRequest(req accessPrincipalRequest) (AccessPrincipalInput, error) {
	switch req.Kind {
	case "user":
		if req.RoleKey != nil {
			return AccessPrincipalInput{}, api.InvalidField("principal.role_key", "must be omitted for user principal")
		}
		userID, err := optionalIDValue(req.ID)
		if err != nil || userID == nil {
			return AccessPrincipalInput{}, api.InvalidField("principal.id", "must be a positive decimal snowflake ID")
		}
		return AccessPrincipalInput{Type: "user", UserID: userID}, nil
	case "role":
		if req.ID != nil {
			return AccessPrincipalInput{}, api.InvalidField("principal.id", "must be omitted for role principal")
		}
		if req.RoleKey == nil || *req.RoleKey == "" {
			return AccessPrincipalInput{}, api.InvalidField("principal.role_key", "must be a non-empty role key")
		}
		return AccessPrincipalInput{Type: "role", RoleKey: req.RoleKey}, nil
	default:
		return AccessPrincipalInput{}, api.InvalidField("principal.kind", "must be user or role")
	}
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
