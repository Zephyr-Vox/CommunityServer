package auth

import (
	"strconv"

	"zephyr.vox/server/ce/internal/db"
)

// Response payloads for the Protocol v2 authentication and account endpoints.

// UserAccount is the canonical account-level user DTO returned by auth login,
// /api/v2/me, /api/v2/me/avatar, and /api/v2/me/profile/sync.
type UserAccount struct {
	ID         string  `json:"id"`
	AuthSource string  `json:"auth_source"`
	Username   string  `json:"username"`
	Nickname   string  `json:"nickname"`
	Avatar     *string `json:"avatar"`
	AvatarHash *string `json:"avatar_hash"`
}

// ServerSummary is one item returned by GET /api/v2/servers.
type ServerSummary struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Icon     *string  `json:"icon"`
	IconHash *string  `json:"icon_hash"`
	RoleKeys []string `json:"role_keys"`
}

type tokenResponse struct {
	AccessToken       string `json:"access_token"`
	RefreshToken      string `json:"refresh_token"`
	AccessExpiresInMS int64  `json:"access_expires_in_ms"`
	AccessExpiresAt   int64  `json:"access_expires_at"`
	ServerTime        int64  `json:"server_time"`
}

type loginResponse struct {
	tokenResponse
	User UserAccount `json:"user"`
}

type inviteResponse struct {
	ID        string `json:"id"`
	RoleKey   string `json:"role_key"`
	MaxUses   int64  `json:"max_uses"`
	UsesLeft  int64  `json:"uses_left"`
	ExpiresAt *int64 `json:"expires_at"`
	CreatedAt int64  `json:"created_at"`
}

type inviteCreateResponse struct {
	Code   string         `json:"code"`
	Invite inviteResponse `json:"invite"`
}

type userDetailResponse struct {
	UserAccount
	Roles       []string `json:"roles"`
	Banned      bool     `json:"banned"`
	LastLoginAt *int64   `json:"last_login_at"`
	CreatedAt   int64    `json:"created_at"`
}

// NewUserAccount converts a database user row into the canonical UserAccount DTO.
func NewUserAccount(u *db.User) UserAccount {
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
	return UserAccount{
		ID:         strconv.FormatInt(u.ID, 10),
		AuthSource: u.AuthSource,
		Username:   u.Username,
		Nickname:   u.Nickname,
		Avatar:     avatar,
		AvatarHash: avatarHash,
	}
}

// newLoginResponse combines a freshly issued token pair and user account.
func newLoginResponse(pair *TokenPair, u *db.User) loginResponse {
	return loginResponse{
		tokenResponse: tokenResponse{
			AccessToken:       pair.AccessToken,
			RefreshToken:      pair.RefreshToken,
			AccessExpiresInMS: pair.AccessExpiresInMS,
			AccessExpiresAt:   pair.AccessExpiresAt,
			ServerTime:        pair.ServerTime,
		},
		User: NewUserAccount(u),
	}
}

// newUserDetailResponse converts a user and its server roles into MemberDetail.
func newUserDetailResponse(u *UserWithRoles) userDetailResponse {
	var lastLoginAt *int64
	if u.User.LastLoginAt.Valid {
		v := u.User.LastLoginAt.Int64
		lastLoginAt = &v
	}
	roles := u.Roles
	if roles == nil {
		roles = []string{}
	}
	return userDetailResponse{
		UserAccount: NewUserAccount(u.User),
		Roles:       roles,
		Banned:      u.User.BannedAt.Valid,
		LastLoginAt: lastLoginAt,
		CreatedAt:   u.User.CreatedAt,
	}
}

// newInviteResponse converts a database invite into its Protocol v2 wire DTO.
func newInviteResponse(inv *db.Invite) inviteResponse {
	var expiresAt *int64
	if inv.ExpiresAt.Valid {
		v := inv.ExpiresAt.Int64
		expiresAt = &v
	}
	return inviteResponse{
		ID:        strconv.FormatInt(inv.ID, 10),
		RoleKey:   inv.RoleKey,
		MaxUses:   inv.MaxUses,
		UsesLeft:  inv.UsesLeft,
		ExpiresAt: expiresAt,
		CreatedAt: inv.CreatedAt,
	}
}
