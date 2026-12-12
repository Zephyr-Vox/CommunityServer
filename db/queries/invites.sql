-- name: CreateInvite :one
INSERT INTO invites (id, code_hash, role_key, uses_left, expires_at, created_by, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: GetInviteByCodeHash :one
SELECT * FROM invites WHERE code_hash = ? AND (expires_at IS NULL OR expires_at > CAST(sqlc.arg(now) AS INTEGER));

-- name: ConsumeInvite :one
UPDATE invites
SET uses_left = uses_left - 1
WHERE id = ? AND uses_left > 0 AND (expires_at IS NULL OR expires_at > CAST(sqlc.arg(now) AS INTEGER))
RETURNING *;

-- name: DeleteInvite :one
DELETE FROM invites WHERE id = ? RETURNING id;

-- name: ListInvites :many
SELECT * FROM invites
ORDER BY created_at DESC
LIMIT ? OFFSET ?;

-- name: CountInvites :one
SELECT COUNT(*) AS count FROM invites;
