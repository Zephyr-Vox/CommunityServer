package image

import (
	"strconv"

	"zephyr.vox/server/ce/internal/db"
)

// avatarAccountResponse mirrors the canonical Protocol v2 UserAccount DTO
// returned by POST /api/v2/me/avatar without importing internal/auth.
type avatarAccountResponse struct {
	ID         string  `json:"id"`
	AuthSource string  `json:"auth_source"`
	Username   string  `json:"username"`
	Nickname   string  `json:"nickname"`
	Avatar     *string `json:"avatar"`
	AvatarHash *string `json:"avatar_hash"`
}

// newAvatarAccountResponse converts a database user row into the UserAccount DTO.
func newAvatarAccountResponse(u *db.User) avatarAccountResponse {
	var avatar *string
	if u.Avatar.Valid && u.Avatar.String != "" {
		v := u.Avatar.String
		avatar = &v
	}
	var avatarHash *string
	if u.AvatarHash.Valid && u.AvatarHash.String != "" {
		v := u.AvatarHash.String
		avatarHash = &v
	}
	return avatarAccountResponse{
		ID:         strconv.FormatInt(u.ID, 10),
		AuthSource: u.AuthSource,
		Username:   u.Username,
		Nickname:   u.Nickname,
		Avatar:     avatar,
		AvatarHash: avatarHash,
	}
}
