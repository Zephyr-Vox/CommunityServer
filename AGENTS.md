# Repository Guidelines

## Project Structure & Module Organization

ZephyrVox CommunityServer is a Go 1.26.5 + Echo v5 + SQLite voice server implementing **Protocol v2**.

- `internal/` — production code, organized by domain: `api/`, `auth/`, `cache/`, `cert/`, `channel/`, `commandhttp/`, `config/`, `db/`, `image/`, `logging/`, `moderation/`, `oss/`, `protocol/`, `rbac/`, `realtime/`, `relay/`, `server/`, `servercard/`, `snowflake/`, `stats/`, `store/`, `validation/`, `zephyrpass/`.
- `internal/protocol/` — the transport-only `ZVX2` UDP voice wire protocol domain: datagram codec, AEAD/HKDF crypto, replay window, per-session rate limit, channel registry, in-memory session manager, path validation/RTT probing, and UDP server. It has no Echo/HTTP/config/channel/realtime dependency; control-plane adapters belong to the application layers.
- `internal/db/` — sqlc-generated data access (`*.sql.go`). The only hand-maintained files are `schema.sql` and `schema.go` (the embedded schema); regenerate with `sqlc generate` whenever SQL changes (or synchronize carefully if `sqlc` is unavailable locally).
- `internal/db/schema.sql` + `db/queries/` — SQL sources.
- `VERSION` at the module root — plain version text embedded into the binary by the root `version` package and exposed by `/healthz` and `/api/v2/metadata`.
- `test/` — all tests, one subdirectory per package (`test/auth/`, `test/store/`, `test/server/`, etc.). Production packages under `internal/` contain no `*_test.go` files.
- `spec/` — local design specs (including `spec/protocol-v2.md`). Gitignored; never commit.

## Architectural Invariants (Protocol v2)

- One CommunityServer process instance is one community server whose canonical `server_id` is its `installation_id` (`[a-z0-9_-]{1,64}`). All server-scoped REST routes are mounted under `/api/v2/servers/:server_id/*` and validate `:server_id == installation_id` (`404 server.not_found` otherwise), keeping the wire protocol forward-compatible with multi-tenant EnterpriseServer gateways without adding a `servers` table to CE.
- CommunityServer does **not** support WebPKI: when `server.tls_mode = "required"`, join URLs (`ServerCard v=2`) always require and pin the leaf certificate's SPKI SHA-256 fingerprint (`fp`).
- `internal/protocol`, `internal/rbac`, `internal/stats`, `internal/store`, `internal/zephyrpass`, `internal/snowflake`, `internal/cache`, `internal/logging`, and `internal/servercard` must not import Echo or `internal/api`.
- `owner` is the only immutable built-in role: globally unique, always grants `*`, bypasses channel/group ACLs, and is protected by last-owner rules (`409 rbac.last_owner_protected`). Ownership may be transferred by the current owner; the previous owner is demoted to `member`.
- Three auth modes are supported: `local_only`, `hybrid` (default), and `zephyrpass_only`. Registration modes are `open` and `invite_only`. First-owner activation and local registration are 1-RTT (`201 LoginResponse`) and never store plaintext tokens in idempotency tables. Refresh token rotation grace (`30s`) is persisted in SQLite (`sessions.grace_idempotency_key`, `sessions.grace_expires_at`) so it survives restarts.
- A user may hold multiple active WebSocket control connections, one per client, multiplexed over a single `GET /api/v2/ws` socket using the 5-key frame envelope (`op`, `id`, `type`, `meta`, `data`). A user has at most one active voice channel binding and one logical UDP `ZVX2` session. Voice control (`voice.join`, `voice.attach`, `voice.leave`, `voice.state.set`) runs over WebSocket; HTTP owns resource/RBAC/moderation/auth mutations and full snapshots; UDP carries media, heartbeats, path validation/RTT probes, voluntary `BYE`, and `REVOCATION`.
- Replayable state events and WS command responses share one ordered FIFO lane so a state mutation event is always delivered before the corresponding `op: "ok"` reply. Telemetry (`voice.stats`) uses a separate droppable latest-only slot and never allocates a GEID or enters the replay ring.
- `StateStore` publishes immutable versioned state snapshots. `CursorSigner` signs opaque v2 HMAC cursors bound to `(user_id, server_id, stream_epoch, geid, visibility_epoch, schema_version)`. Visibility changes, restarts, or ring misses trigger `sync.resync_required`.
- Only `voice` channels can be temporary (`text` and `announcement` channels are permanent). Voice channel capacity checks use projected occupancy so same-user session replacement does not consume a second seat.
- Server metrics are exposed at `GET /api/v2/admin/metrics` guarded by `server.metrics`; per-user voice diagnostics are pushed via scoped `voice.stats` frames.

## Build, Test, and Development Commands

- `sqlc generate` — regenerate data access code after SQL changes.
- `go build ./...` — compile everything.
- `go vet ./...` — static checks.
- `gofmt -w <files>` — format code; Go uses standard tab indentation.
- `go test -race ./...` — full suite with the race detector; must pass before any commit.
- `go mod tidy` — after adding dependencies (requires network).

## Coding Style & Naming Conventions

- Standard Go: tabs, `gofmt`, lowercase file names.
- Prefer modern stdlib idioms: `slices.Contains`/`Sort`, `sync.WaitGroup.Go`, `errors.AsType`.
- Logging uses `log/slog` through `internal/logging` only: human-readable text with optional ANSI colors, a rotating zip file sink, and fanout.
- Every application log call carries a `module` attr (or derives from a logger that sets one). Domain packages do not log directly: they return errors, and boundary layers (`cmd`, the HTTP request logger, the API error handler) record them.
- All entity IDs are 63-bit snowflake IDs serialized as decimal strings in JSON; timestamps and durations are Unix milliseconds (UTC) / relative `*_ms` integers; SQL comments are English.
- Group helpers by what they serve (e.g., `token.go`, `middleware.go`); no generic `utils` packages.
- Until `VERSION` is changed to `1.0.0`, do not preserve code or database compatibility. Prefer clean, breaking refactors and schema rebuilds without migration or legacy compatibility shims.
- Every production function must have an English doc comment. Production code excludes `*_test.go` files and generated files. Internal helpers may be brief but must state their purpose and important behavior; exported functions require standard-library-quality documentation covering contract, errors, side effects, and concurrency semantics.
- Long production functions and implementations involving races, concurrency, resource ownership, state transitions, or non-obvious control flow must include process-oriented comments explaining the design and each non-obvious step.
- Request/response DTOs go in `request.go` / `response.go`; request-shape validation uses struct tags through `internal/validation`.
- HTTP handlers live in each package's `handlers.go`; services/managers stay in their feature files. Handlers receive the authenticated principal via `rbacecho.WithPrincipal` and never re-check auth inline.

## API Response Convention (Protocol v2)

- Every JSON response uses disjoint Protocol v2 envelopes:
  - Success (`2xx` except `204`): `{"code":"ok","data":...}` via `api.OK`
  - No Content (`204`): empty body via `api.NoContent`
  - Error (`4xx`/`5xx`): `{"code":"<domain>.<reason>","message":"...","retryable":bool,"details"?:{...}}` via `api.NewError` / `api.NewRetryableError` / `api.InvalidField`
- Field validation failures (`400 request.invalid_parameters`) always place exact field-to-message attributions in `details.fields`.
- Global domain-prefixed string error codes are defined in `internal/api/codes.go` and mapped uniformly by `api.NewErrorHandler` with `serverErrorMapper`.
- All list endpoints use keyset pagination (`api.ParseLimit`, `api.DecodeIDCursor` / `api.DecodePositionCursor`, `api.NewPage`).
- No `X-Zephyr-*` state headers exist on HTTP responses; `X-Request-ID`, `Idempotency-Key`, `ETag`, `If-Match`, and `Retry-After` are standard HTTP headers.

## Testing Guidelines

- Standard library `testing` only; no external test frameworks.
- Mirror package paths: `test/auth/...` tests `internal/auth`, `test/server/...` tests end-to-end integration.
- Concurrency correctness is load-bearing (snowflake, cache singleflight, invite redemption, WS causal ordering, UDP teardown barriers), so race-sensitive tests are mandatory.
- SQL triggers are permitted only as test fixtures for deterministic database-race tests; production code and schemas must not use SQL triggers.
- Full `go test -race -count=1 ./...` must be green before presenting a commit for review.

## Commit & Pull Request Guidelines

- Conventional Commits: `feat(protocol): ...`, `refactor(server): ...`, `chore: ...`.
- One logical change per commit; no manual line wrapping inside a paragraph.
- Do not commit `spec/` or generated config files.
- **Agent rule:** stop after implementation and tests, present the proposed commit message, and wait for user approval before committing.
