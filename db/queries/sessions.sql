-- name: UpsertSession :one
INSERT INTO sessions (id, user_id, device_id, token_hash, prev_token_hash, grace_idempotency_key, grace_expires_at, expires_at, last_used_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (user_id, device_id) DO UPDATE SET
    token_hash = excluded.token_hash,
    prev_token_hash = NULL,
    grace_idempotency_key = NULL,
    grace_expires_at = NULL,
    expires_at = excluded.expires_at,
    last_used_at = excluded.last_used_at
RETURNING *;

-- name: GetSessionByTokenHash :one
SELECT * FROM sessions WHERE token_hash = ?;

-- name: GetSessionByAnyTokenHash :one
SELECT * FROM sessions WHERE token_hash = ?1 OR prev_token_hash = ?1;

-- name: GetSessionByID :one
SELECT * FROM sessions WHERE id = ?;

-- name: RotateSession :one
UPDATE sessions
SET token_hash = sqlc.arg(new_token_hash),
    prev_token_hash = token_hash,
    grace_idempotency_key = sqlc.arg(grace_idempotency_key),
    grace_expires_at = sqlc.arg(grace_expires_at),
    last_used_at = sqlc.arg(last_used_at),
    expires_at = sqlc.arg(expires_at)
WHERE token_hash = sqlc.arg(old_token_hash) AND expires_at > sqlc.arg(now)
RETURNING *;

-- name: RotateSessionGrace :one
UPDATE sessions
SET token_hash = sqlc.arg(new_token_hash),
    last_used_at = sqlc.arg(last_used_at),
    expires_at = sqlc.arg(expires_at)
WHERE prev_token_hash = sqlc.arg(old_token_hash)
  AND grace_idempotency_key IS NOT NULL
  AND grace_idempotency_key = sqlc.arg(grace_idempotency_key)
  AND grace_expires_at IS NOT NULL
  AND grace_expires_at > sqlc.arg(now)
  AND expires_at > sqlc.arg(now)
RETURNING *;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE id = ?;

-- name: DeleteSessionByTokenHash :exec
DELETE FROM sessions WHERE token_hash = ?;

-- name: DeleteSessionByPrevTokenHash :execrows
DELETE FROM sessions WHERE prev_token_hash = ?;

-- name: ListSessionsByUser :many
SELECT * FROM sessions
WHERE user_id = ?
ORDER BY last_used_at DESC;

-- name: DeleteUserSessions :exec
DELETE FROM sessions WHERE user_id = ?;

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions WHERE expires_at < ?;
