# ZephyrVox CommunityServer

**English** | [中文](README.zh-CN.md)

Single-process voice-community server built with Go 1.26, Echo v5 and SQLite.
It implements **ZephyrVox Protocol v2** with account management (local and
ZephyrPass federated authentication), database-backed RBAC, channels,
multiplexed WebSocket realtime synchronization, and a bounded UDP (`ZVX2`)
voice relay.

## Start

```sh
go run ./cmd/zephyrd
```

The first start creates `config/zephyr.toml`, `./data/zephyr.db`, and the local
object store, and prints a one-time owner activation code. The default config
uses HTTPS with an auto-generated self-signed certificate and prints a pinned
Protocol v2 join URL (`zephyrvoxs://host:8745?v=2&fp=<64-hex>`). CommunityServer
always pins its SPKI fingerprint when TLS is enabled (WebPKI is not supported):

```sh
curl -k -X POST https://localhost:8745/api/v2/admin/activate/local \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: activate-first-owner-0001' \
  -d '{"code":"ACTIVATION_CODE","username":"boss","password":"secret123","device_id":"cli-1"}'
```

For local plaintext development, set `server.tls_mode = "off"` and use
`http://localhost:8745`. This also selects plaintext voice sessions.

## Current capabilities

- 1-RTT first-owner activation and registration, `local_only` / `hybrid` / `zephyrpass_only` auth modes, `open` / `invite_only` registration, and crash-safe rotating refresh sessions;
- database-backed roles, bindings, ACLs, and scoped moderation mutes;
- groups, permanent text/announcement channels, and temporary voice channels;
- server-scoped state snapshots, multiplexed WebSocket v2 (`op`/`id`/`type`/`meta`/`data`), authenticated cursors, replayable events, presence, and WS-driven voice control (`voice.join`/`voice.attach`/`voice.leave`/`voice.state.set`);
- bounded `ZVX2` UDP voice sessions, AEAD/HKDF encryption, path validation/RTT probing, relay fanout, load control, and latest-only `voice.stats` telemetry;
- local object storage and SHA-256-indexed JPEG avatar processing.

## API entry points

All Protocol v2 control-plane routes live under `/healthz` and `/api/v2/*`:

- **Gateway / account-scoped**: `GET /healthz`, `GET /api/v2/metadata`,
  `GET /api/v2/ws`, `GET /api/v2/servers`, `GET /api/v2/avatars/:file`,
  `/api/v2/auth/*`, `/api/v2/me*`, `/api/v2/admin/*`.
- **Server-scoped**: `/api/v2/servers/:server_id/{snapshot,me,groups,channels,mutes,users,rbac,owner/transfer,invites}`
  (CommunityServer validates `:server_id` against its `installation_id`).

Voice signaling (`voice.join`, `voice.attach`, `voice.leave`, `voice.state.set`)
runs over WebSocket v2; UDP (`ZVX2`) carries voice media, heartbeats, path
validation/RTT probes, voluntary `BYE`, and `REVOCATION`.

JSON responses use disjoint Protocol v2 envelopes:

- Success: `{"code":"ok","data":...}` (`204 No Content` has no body)
- Error: `{"code":"<domain>.<reason>","message":"...","retryable":false,"details":{...}}`

Paginated lists use keyset pagination (`limit`, `cursor`) returning
`{"items":[...],"next_cursor":null,"total":N}`. Sequenced mutations require
`Idempotency-Key`; versioned resources use strong `ETag` / `If-Match`.

## Configuration

The generated `config/zephyr.toml` configures the HTTP listener (`8745`), UDP
voice listener (`8746`), advertised host, `ws_allowed_origins`, TLS mode,
SQLite path, object-store path, auth mode (`local_only` / `hybrid` /
`zephyrpass_only`), ZephyrPass issuer/credentials, registration mode (`open` /
`invite_only`), avatar limits, voice limits, and log settings. Keep the JWT
secret and TLS private key private.

## Development

```sh
go build ./...
go vet ./...
go test -race ./...
sqlc generate
```

Tests live under `test/` and mirror production packages. Detailed local design
specifications live under `spec/`; that directory is intentionally not tracked
as release documentation.
