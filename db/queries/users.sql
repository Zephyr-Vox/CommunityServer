-- name: GetUserByID :one
SELECT * FROM users WHERE id = ?;

-- name: GetLocalUserByUsername :one
SELECT
    u.id,
    u.auth_source,
    u.username,
    u.nickname,
    u.avatar,
    u.avatar_hash,
    u.auth_version,
    u.banned_at,
    u.last_login_at,
    u.created_at,
    u.updated_at,
    lc.password_hash
FROM users u
JOIN local_credentials lc ON lc.user_id = u.id
WHERE u.auth_source = 'local' AND u.username = ? COLLATE NOCASE;

-- name: GetLocalPasswordHash :one
SELECT password_hash FROM local_credentials WHERE user_id = ?;

-- name: CreateUser :one
INSERT INTO users (id, auth_source, username, nickname, avatar, avatar_hash, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: CreateLocalCredential :exec
INSERT INTO local_credentials (user_id, password_hash)
VALUES (?, ?);

-- name: UpdateUserNickname :one
UPDATE users
SET nickname = ?, updated_at = ?
WHERE id = ?
RETURNING *;

-- name: UpdateUserIdentity :one
UPDATE users
SET username = ?, nickname = ?, updated_at = ?
WHERE id = ?
RETURNING *;

-- name: SetUserAvatar :one
UPDATE users
SET avatar = ?, avatar_hash = ?, updated_at = ?
WHERE id = ?
RETURNING *;

-- name: SetLocalPasswordHash :execrows
UPDATE local_credentials
SET password_hash = ?
WHERE user_id = ?;

-- name: TouchUserLastLogin :exec
UPDATE users
SET last_login_at = ?, updated_at = ?
WHERE id = ?;

-- name: SetUserBanned :exec
UPDATE users
SET banned_at = ?, updated_at = ?
WHERE id = ?;

-- name: BumpUserAuthVersion :exec
UPDATE users
SET auth_version = auth_version + 1, updated_at = ?
WHERE id = ?;

-- name: ListUsers :many
SELECT * FROM users
WHERE (sqlc.arg(cursor_id) = 0 OR id < sqlc.arg(cursor_id))
ORDER BY id DESC
LIMIT sqlc.arg(limit);

-- name: ListAllUsers :many
SELECT * FROM users
ORDER BY id;

-- name: DeleteUser :one
DELETE FROM users WHERE id = ? RETURNING id;

-- name: CountUsers :one
SELECT COUNT(*) AS count FROM users;
