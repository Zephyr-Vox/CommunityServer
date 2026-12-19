# ZephyrVox CommunityServer

[English](README.md) | **中文**

基于 Go 1.26、Echo v5 和 SQLite 的单进程语音社区服务器，实现 **ZephyrVox Protocol v2**，
提供账号管理（本地与 ZephyrPass 联合认证）、数据库驱动的 RBAC、频道管理、
多路复用 WebSocket 实时状态同步以及有界 UDP（`ZVX2`）语音中继。

## 启动

```sh
go run ./cmd/zephyrd
```

首次启动会生成 `config/zephyr.toml`、`./data/zephyr.db` 和本地对象存储，并在日志中
打印一次性 owner 激活码。默认配置使用自动生成的自签名 HTTPS，并输出带 SPKI 指纹锚定的
Protocol v2 加入链接（`zephyrvoxs://host:8745?v=2&fp=<64-hex>`）。CommunityServer
在启用 TLS 时始终要求 SPKI 指纹校验（不支持 WebPKI）：

```sh
curl -k -X POST https://localhost:8745/api/v2/admin/activate/local \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: activate-first-owner-0001' \
  -d '{"code":"ACTIVATION_CODE","username":"boss","password":"secret123","device_id":"cli-1"}'
```

本地明文调试时，把 `server.tls_mode` 设为 `"off"` 并使用 `http://localhost:8745`，
语音会话也会同步切换为明文模式。

## 当前能力

- 1-RTT 首 owner 激活与注册、`local_only` / `hybrid` / `zephyrpass_only` 认证模式、`open` / `invite_only` 注册策略以及持久化防崩溃的 refresh token 轮换宽限窗；
- 数据库角色、binding、tagged ACL 和分层禁言管理；
- 分组、永久文字/公告频道和临时语音频道；
- 面向多租户语义的 `/api/v2/servers/:server_id/*` 状态快照、5 字段 WebSocket v2 帧协议（`op`/`id`/`type`/`meta`/`data`）、HMAC 认证游标、可回放事件、在线状态与 WS 语音控制（`voice.join`/`voice.attach`/`voice.leave`/`voice.state.set`）；
- 有界 `ZVX2` UDP 语音会话、AEAD/HKDF 加密、路径校验与独立 RTT 探测、中继扇出、过载控制与丢弃式 `voice.stats` 诊断；
- 本地对象存储与带 SHA-256 哈希索引的 JPEG 头像处理。

## API 入口

所有控制面路由挂载在 `/healthz` 和 `/api/v2/*`：

- **网关/账号级接口**：`GET /healthz`、`GET /api/v2/metadata`、`GET /api/v2/ws`、
  `GET /api/v2/servers`、`GET /api/v2/avatars/:file`、`/api/v2/auth/*`、
  `/api/v2/me*`、`/api/v2/admin/*`。
- **服务器级接口**：`/api/v2/servers/:server_id/{snapshot,me,groups,channels,mutes,users,rbac,owner/transfer,invites}`
  （CommunityServer 将 `:server_id` 严格校验为本机 `installation_id`）。

语音加入/附着/离开/状态修改通过 WebSocket v2 完成；UDP（`ZVX2`）承载语音媒体、心跳、
路径验证/RTT 探测、客户端主动 `BYE` 以及 `REVOCATION`。

JSON 响应使用 Protocol v2 互斥信封：

- 成功：`{"code":"ok","data":...}`（`204 No Content` 无 body）
- 错误：`{"code":"<domain>.<reason>","message":"...","retryable":false,"details":{...}}`

所有列表接口使用游标分页（`limit`、`cursor`），返回 `{"items":[...],"next_cursor":null,"total":N}`。
顺序化写请求须携带 `Idempotency-Key`；带版本资源使用单一强 `ETag` / `If-Match`。

## 配置

首次生成的 `config/zephyr.toml` 包含 HTTP 监听端口（`8745`）、UDP 语音端口（`8746`）、
对外宣告地址、`ws_allowed_origins`、TLS 模式、SQLite 路径、对象存储路径、认证模式
（`local_only` / `hybrid` / `zephyrpass_only`）、ZephyrPass 发行方与凭据、注册模式
（`open` / `invite_only`）、头像限制、语音限制和日志设置。请妥善保护 JWT secret 和 TLS 私钥。

## 开发

```sh
go build ./...
go vet ./...
go test -race ./...
sqlc generate
```

测试位于 `test/` 并镜像生产包结构。详细本地设计规范位于 `spec/`，不作为发布文档纳入版本库。
