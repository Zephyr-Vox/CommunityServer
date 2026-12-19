-- name: CreateZephyrPassAccount :one
INSERT INTO zephyrpass_accounts (
    user_id, sub, avatar_hash, profile_version, remote_status, remote_auth_version, synced_at
)
VALUES (?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: GetZephyrPassAccountBySub :one
SELECT * FROM zephyrpass_accounts WHERE sub = ?;

-- name: GetZephyrPassAccountByUserID :one
SELECT * FROM zephyrpass_accounts WHERE user_id = ?;

-- name: ListZephyrPassAccounts :many
SELECT * FROM zephyrpass_accounts ORDER BY user_id;

-- name: UpdateZephyrPassProfileVersion :exec
UPDATE zephyrpass_accounts
SET profile_version = ?, synced_at = ?
WHERE user_id = ?;

-- name: UpdateZephyrPassAvatarHash :exec
UPDATE zephyrpass_accounts
SET avatar_hash = ?, synced_at = ?
WHERE user_id = ?;

-- name: UpdateZephyrPassRemoteStatus :exec
UPDATE zephyrpass_accounts
SET remote_status = ?, synced_at = ?
WHERE user_id = ?;

-- name: UpdateZephyrPassRemoteAuthVersion :exec
UPDATE zephyrpass_accounts
SET remote_auth_version = ?, synced_at = ?
WHERE user_id = ?;

-- name: ConsumeTicketJTI :execrows
INSERT OR IGNORE INTO consumed_ticket_jtis (jti, expires_at)
VALUES (?, ?);

-- name: HasConsumedTicketJTI :one
SELECT COUNT(*) AS count FROM consumed_ticket_jtis WHERE jti = ?;

-- name: DeleteExpiredTicketJTIs :execrows
DELETE FROM consumed_ticket_jtis WHERE expires_at <= ?;
