package channel

import (
	"strconv"

	"zephyr.vox/server/ce/internal/realtime"
)

// AccessPrincipalResponse is the Protocol v2 tagged union identifying a user
// or role principal on ACL read/write responses.
type AccessPrincipalResponse struct {
	Kind    string  `json:"kind"`
	ID      *string `json:"id,omitempty"`
	RoleKey *string `json:"role_key,omitempty"`
}

// AccessResponse is one wire-safe Protocol v2 ACL entry. Snowflake values
// remain decimal text at the JSON boundary to preserve 63-bit precision.
type AccessResponse struct {
	ID        string                  `json:"id"`
	Principal AccessPrincipalResponse `json:"principal"`
	CreatedAt int64                   `json:"created_at"`
}

// snapshotAccessResponse converts one immutable access entry into its Protocol
// v2 JSON DTO without exposing nullable database implementation details.
func snapshotAccessResponse(entry realtime.AccessEntry) AccessResponse {
	principal := AccessPrincipalResponse{
		Kind:    entry.PrincipalType,
		RoleKey: entry.RoleKey,
	}
	if entry.UserID != nil {
		id := strconv.FormatInt(*entry.UserID, 10)
		principal.ID = &id
	}
	return AccessResponse{
		ID:        strconv.FormatInt(entry.ID, 10),
		Principal: principal,
		CreatedAt: entry.CreatedAt,
	}
}
