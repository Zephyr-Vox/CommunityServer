// Package channel implements the Protocol v2 HTTP control plane and WebSocket
// voice signaling handlers for channel groups and channels.
package channel

import "encoding/json"

// createGroupRequest is the POST /api/v2/servers/:server_id/groups payload.
type createGroupRequest struct {
	Name       string `json:"name" validate:"required,min=1,max=64"`
	Position   *int64 `json:"position" validate:"required,gte=-2147483648,lte=2147483647"`
	Visibility string `json:"visibility" validate:"required,oneof=public private"`
}

// createChannelRequest is the POST /api/v2/servers/:server_id/channels payload.
// GroupID remains decimal text at the wire boundary so snowflake precision is never lost.
type createChannelRequest struct {
	GroupID    *string `json:"group_id" validate:"omitempty"`
	Name       string  `json:"name" validate:"required,min=1,max=64"`
	Mode       string  `json:"mode" validate:"required,oneof=voice text announcement"`
	Temporary  *bool   `json:"temporary" validate:"required"`
	Visibility string  `json:"visibility" validate:"required,oneof=public private"`
	Capacity   *int64  `json:"capacity" validate:"omitempty,min=1,max=256"`
	Position   *int64  `json:"position" validate:"required,gte=-2147483648,lte=2147483647"`
	Pinned     *bool   `json:"pinned" validate:"required"`
}

// updateGroupRequest is the PATCH /api/v2/servers/:server_id/groups/:id payload.
type updateGroupRequest struct {
	Name       *string `json:"name" validate:"omitempty,min=1,max=64"`
	Position   *int64  `json:"position" validate:"omitempty,gte=-2147483648,lte=2147483647"`
	Visibility *string `json:"visibility" validate:"omitempty,oneof=public private"`
}

// optionalGroupIDRequest preserves the distinction between an omitted group_id
// and an explicit JSON null that removes a channel from its group.
type optionalGroupIDRequest struct {
	Set   bool
	Value *string
}

// UnmarshalJSON records an explicit group_id field while accepting only a JSON
// string snowflake or null.
func (r *optionalGroupIDRequest) UnmarshalJSON(data []byte) error {
	var value *string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	r.Set = true
	r.Value = value
	return nil
}

// updateChannelRequest is the PATCH /api/v2/servers/:server_id/channels/:id
// payload. Immutable fields are bound only so the handler can reject attempts
// to modify them with exact field attribution.
type updateChannelRequest struct {
	GroupID    optionalGroupIDRequest `json:"group_id"`
	Name       *string                `json:"name" validate:"omitempty,min=1,max=64"`
	Visibility *string                `json:"visibility" validate:"omitempty,oneof=public private"`
	Capacity   *int64                 `json:"capacity" validate:"omitempty,min=1,max=256"`
	Position   *int64                 `json:"position" validate:"omitempty,gte=-2147483648,lte=2147483647"`
	Pinned     *bool                  `json:"pinned" validate:"omitempty"`
	Mode       *string                `json:"mode"`
	Temporary  *bool                  `json:"temporary"`
	CreatedBy  *string                `json:"created_by"`
}

// accessPrincipalRequest is the Protocol v2 tagged union identifying a user or
// role principal on ACL write endpoints.
type accessPrincipalRequest struct {
	Kind    string  `json:"kind" validate:"required,oneof=user role"`
	ID      *string `json:"id" validate:"omitempty"`
	RoleKey *string `json:"role_key" validate:"omitempty,min=1,max=64"`
}

// accessRequest is the POST .../groups/:id/access and POST .../channels/:id/access
// payload. Dual-ETag parent_etag was removed in Protocol v2; grant_parent
// executes atomically under the channel's single If-Match precondition.
type accessRequest struct {
	Principal   accessPrincipalRequest `json:"principal" validate:"required"`
	GrantParent bool                   `json:"grant_parent"`
}
