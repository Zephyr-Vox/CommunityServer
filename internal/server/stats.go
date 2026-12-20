package server

import (
	"encoding/json"
	"strconv"

	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/stats"
)

// observeStatsPublication translates committed immutable StatePublication
// transitions into non-blocking activity statistics events. Because it runs
// after StatePublication releases its commit lock and only enqueues to
// collector's buffered channel, it never blocks the sequencer on SQLite I/O.
func observeStatsPublication(collector *stats.Collector) realtime.PublicationObserver {
	return func(before, after *realtime.StateVersion, events []realtime.StateEvent) {
		if collector == nil || before == nil || after == nil || len(events) == 0 {
			return
		}
		ts := after.PublishedAt()

		var presenceUsers map[int64]struct{}
		var voiceUsers map[int64]struct{}
		var voiceReasons map[int64]string
		var deletedUsers map[int64]struct{}

		// Single pass over the committed event slice to identify only the
		// entities touched by this publication without scanning the full state.
		for i := range events {
			ev := &events[i]
			switch ev.EventType {
			case "presence.updated", "user.updated":
				if ev.SubjectUserID > 0 {
					presenceUsers = addUserSet(presenceUsers, ev.SubjectUserID)
				}
			case "user.deleted":
				if uid := parseJSONUserID(ev.Data, "id"); uid > 0 {
					presenceUsers = addUserSet(presenceUsers, uid)
					voiceUsers = addUserSet(voiceUsers, uid)
					deletedUsers = addUserSet(deletedUsers, uid)
				}
			case "voice.authority.updated":
				if ev.RecipientUserID > 0 {
					presenceUsers = addUserSet(presenceUsers, ev.RecipientUserID)
					voiceUsers = addUserSet(voiceUsers, ev.RecipientUserID)
					if reason := parseVoiceAuthorityReason(ev.Data); reason != "" {
						if voiceReasons == nil {
							voiceReasons = make(map[int64]string, 2)
						}
						voiceReasons[ev.RecipientUserID] = reason
					}
				}
			case "channel.member.joined", "channel.member.left":
				if uid := parseJSONUserID(ev.Data, "user_id"); uid > 0 {
					voiceUsers = addUserSet(voiceUsers, uid)
				}
			case "channel.updated":
				if ev.Scope.Type == "channel" && ev.Scope.ID > 0 {
					beforeCh, hadBefore := before.Channel(ev.Scope.ID)
					afterCh, hasAfter := after.Channel(ev.Scope.ID)
					if hadBefore && hasAfter && beforeCh.Name != afterCh.Name {
						collector.RecordChannelRenamed(ev.Scope.ID, afterCh.Name)
					}
				}
			}
		}

		// Diff presence online/offline transitions. Server-side status treats
		// "invisible" as online (masking only applies to peer wire payloads),
		// so online presence duration is accurate regardless of visibility mode.
		for uid := range presenceUsers {
			wasOnline := isPresenceOnline(before.Presence(uid))
			nowOnline := isPresenceOnline(after.Presence(uid))
			switch {
			case !wasOnline && nowOnline:
				collector.RecordOnlineStart(uid, ts)
			case wasOnline && !nowOnline:
				collector.RecordOnlineEnd(uid, ts)
			}
		}

		// Diff voice authority transitions. Detached <-> attached reconnects and
		// mute/deafen toggles preserve both ChannelID and VoiceSessionID, so
		// they remain one continuous voice channel stay.
		for uid := range voiceUsers {
			beforeAuth, hadBefore := before.VoiceAuthority(uid)
			afterAuth, hasAfter := after.VoiceAuthority(uid)
			switch {
			case !hadBefore && hasAfter:
				collector.RecordVoiceJoin(uid, afterAuth.ChannelID, stateChannelName(after, afterAuth.ChannelID), afterAuth.VoiceSessionID, ts)
			case hadBefore && !hasAfter:
				reason := voiceReasons[uid]
				if reason == "" {
					if _, deleted := deletedUsers[uid]; deleted {
						reason = "user_deleted"
					} else {
						reason = "left"
					}
				}
				collector.RecordVoiceLeave(uid, beforeAuth.ChannelID, beforeAuth.VoiceSessionID, reason, ts)
			case hadBefore && hasAfter:
				if beforeAuth.ChannelID != afterAuth.ChannelID {
					collector.RecordVoiceLeave(uid, beforeAuth.ChannelID, beforeAuth.VoiceSessionID, "moved", ts)
					collector.RecordVoiceJoin(uid, afterAuth.ChannelID, stateChannelName(after, afterAuth.ChannelID), afterAuth.VoiceSessionID, ts)
				} else if beforeAuth.VoiceSessionID != afterAuth.VoiceSessionID {
					reason := voiceReasons[uid]
					if reason == "" {
						reason = "replaced"
					}
					collector.RecordVoiceLeave(uid, beforeAuth.ChannelID, beforeAuth.VoiceSessionID, reason, ts)
					collector.RecordVoiceJoin(uid, afterAuth.ChannelID, stateChannelName(after, afterAuth.ChannelID), afterAuth.VoiceSessionID, ts)
				}
			}
		}
	}
}

// isPresenceOnline reports whether presence represents any connected state.
func isPresenceOnline(p realtime.Presence) bool {
	return p.Status != "" && p.Status != "offline"
}

// stateChannelName returns the channel's current name in version, or empty
// string if the channel is absent.
func stateChannelName(version *realtime.StateVersion, channelID int64) string {
	if ch, ok := version.Channel(channelID); ok {
		return ch.Name
	}
	return ""
}

// addUserSet lazily initializes set and inserts uid.
func addUserSet(set map[int64]struct{}, uid int64) map[int64]struct{} {
	if set == nil {
		set = make(map[int64]struct{}, 2)
	}
	set[uid] = struct{}{}
	return set
}

// parseJSONUserID extracts a decimal snowflake user ID from a flat JSON object.
func parseJSONUserID(data []byte, field string) int64 {
	if len(data) == 0 {
		return 0
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(data, &payload); err != nil {
		return 0
	}
	raw, ok := payload[field]
	if !ok {
		return 0
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0
	}
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

// parseVoiceAuthorityReason extracts the lifecycle reason from a
// voice.authority.updated event payload.
func parseVoiceAuthorityReason(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var payload struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return ""
	}
	return payload.Reason
}
