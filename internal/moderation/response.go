package moderation

import (
	"strconv"

	"zephyr.vox/server/ce/internal/realtime"
)

// MuteResponse is one management-facing Protocol v2 mute resource.
type MuteResponse struct {
	ID        string            `json:"id"`
	Scope     realtime.ScopeDTO `json:"scope"`
	UserID    string            `json:"user_id"`
	Kind      string            `json:"kind"`
	ExpiresAt *int64            `json:"expires_at"`
	Reason    string            `json:"reason"`
	CreatedAt int64             `json:"created_at"`
	Version   int64             `json:"version"`
	ETag      string            `json:"etag"`
}

// moderationInvalidation is the consolidated Protocol v2 moderation.updated
// state-event payload. It deliberately excludes reason and target identity.
type moderationInvalidation struct {
	Scope           realtime.ScopeDTO `json:"scope"`
	ModerationEpoch uint64            `json:"moderation_epoch"`
}

// muteResponseFromState converts immutable state into the management DTO.
func muteResponseFromState(mute realtime.Mute) MuteResponse {
	etag, _ := realtime.NumericEntityETag("mute", mute.ID, mute.Version)
	return MuteResponse{
		ID:        strconv.FormatInt(mute.ID, 10),
		Scope:     realtime.ScopeToDTO(mute.Scope),
		UserID:    strconv.FormatInt(mute.UserID, 10),
		Kind:      mute.Kind,
		ExpiresAt: cloneInt64(mute.ExpiresAt),
		Reason:    mute.Reason,
		CreatedAt: mute.CreatedAt,
		Version:   mute.Version,
		ETag:      etag,
	}
}

// cloneInt64 prevents response callers from observing mutable state pointers.
func cloneInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}
