-- name: UpsertUserOnlineStatsDaily :exec
INSERT INTO user_online_stats_daily (
    day_utc, user_id, online_ms, session_count, updated_at
)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (day_utc, user_id) DO UPDATE SET
    online_ms = user_online_stats_daily.online_ms + excluded.online_ms,
    session_count = user_online_stats_daily.session_count + excluded.session_count,
    updated_at = MAX(user_online_stats_daily.updated_at, excluded.updated_at);

-- name: UpsertUserChannelVoiceStatsDaily :exec
INSERT INTO user_channel_voice_stats_daily (
    day_utc, user_id, channel_id, channel_name, voice_ms, join_count, updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (day_utc, user_id, channel_id) DO UPDATE SET
    channel_name = CASE
        WHEN excluded.channel_name <> '' THEN excluded.channel_name
        ELSE user_channel_voice_stats_daily.channel_name
    END,
    voice_ms = user_channel_voice_stats_daily.voice_ms + excluded.voice_ms,
    join_count = user_channel_voice_stats_daily.join_count + excluded.join_count,
    updated_at = MAX(user_channel_voice_stats_daily.updated_at, excluded.updated_at);

-- name: InsertVoiceSessionLog :exec
INSERT INTO voice_session_logs (
    id, user_id, channel_id, channel_name, joined_at, left_at, duration_ms, leave_reason
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListUserOnlineStatsDaily :many
SELECT day_utc, user_id, online_ms, session_count, updated_at
FROM user_online_stats_daily
WHERE user_id = ?
ORDER BY day_utc ASC;

-- name: ListUserChannelVoiceStatsDaily :many
SELECT day_utc, user_id, channel_id, channel_name, voice_ms, join_count, updated_at
FROM user_channel_voice_stats_daily
WHERE user_id = ?
ORDER BY day_utc ASC, channel_id ASC;

-- name: ListVoiceSessionLogsByUser :many
SELECT id, user_id, channel_id, channel_name, joined_at, left_at, duration_ms, leave_reason
FROM voice_session_logs
WHERE user_id = ?
ORDER BY joined_at ASC, id ASC;

-- name: ListVoiceSessionLogsByChannel :many
SELECT id, user_id, channel_id, channel_name, joined_at, left_at, duration_ms, leave_reason
FROM voice_session_logs
WHERE channel_id = ?
ORDER BY joined_at ASC, id ASC;
