# OnePass 云同步接口规范（v1）

> 版本：v1 草案 · 2026-12-24
> 客户端：OnePass 2.x（Windows 桌面端，Rust）
> 服务端：在**现有后端**中新增 OnePass 同步模块，按本文档实现接口
> 机器可读版本：`docs/sync-api.openapi.yaml`（OpenAPI 3.0，可直接导入 Apifox / Swagger / Postman）

本规范定义「密钥文件 + 密码库（KDBX）云同步」所需的全部后端接口。接口按**现有后端为 REST / JSON / HTTPS** 设计；若现有后端已有统一响应包装、鉴权中间件或文件存储层，见 §8「与现有后端对接」。

---

## 1. 目标与范围

把加密的 KeePass 数据库文件（`.kdbx`）和密钥文件（keyfile）通过现有后端在多台设备间同步：

- 客户端：上传 / 下载完整 KDBX 文件与加密后的密钥文件信封；负责所有加解密、合并、冲突处理 UI。
- 服务端：账号鉴权（复用现有体系）、按用户隔离存储、版本号原子递增、乐观锁冲突检测、配额与限流、软删除、版本历史（P1）。
- **服务端不解析、不解密、不改写任何数据库内容**；主密码、密钥文件明文、解密后的条目数据永远不离开客户端。

**本期不做**：条目级合并（客户端做）、多人共享 / 协作、Web 端查看密码、WebDAV / S3 等第三方网盘直连、增量差分上传（每次上传完整 KDBX）。

---

## 2. 安全模型（先读）

1. **零知识**：`.kdbx` 本身由 KDBX 4 加密（AES-256 + Argon2id），服务端存的是密文；密钥文件在客户端先用主密码（或独立同步口令）派生密钥加密成 `WPKF` 信封（附录 A）后再上传，服务端只存二进制。
2. 服务端**不得**：解析 KDBX / 信封、尝试解密、改写字节（转码、加 BOM、改换行、重新压缩）、把文件内容或令牌写进日志 / 错误消息 / 监控上报。
3. 服务端**必须**：
   - 全站 HTTPS（客户端使用系统证书校验，不接受自签名证书）；
   - 按 token 中的用户身份隔离数据，越权一律返回 `404 vault_not_found`（不要 403，避免枚举）；
   - 下载必须走鉴权接口，存储桶 / 目录不得公网直读；建议静态加密（磁盘加密或对象存储 SSE）。
4. 传输完整性：服务端对收到的文件计算 `sha256` 落库并在响应 / 下载头返回；客户端下载后校验 `sha256`。
5. 诚实说明：密钥文件同步后，新设备只需主密码即可恢复解锁（纯密钥库还需同步口令）；这是任何「密钥文件云同步」的固有权衡，客户端会引导用户使用强主密码。

---

## 3. 通用约定

| 项 | 约定 |
| --- | --- |
| Base URL | `https://<现有后端域名>/api/winpass/v1`（前缀可按现有后端习惯调整，客户端只配置根地址） |
| 鉴权 | `Authorization: Bearer <access_token>`，复用现有后端登录体系（见 §8） |
| 格式 | 上传用 `multipart/form-data`，下载用 `application/octet-stream`，其余请求 / 响应均为 JSON（UTF-8） |
| 字段命名 | `snake_case`（若现有后端统一 camelCase，请整体统一后告知客户端） |
| 时间 | ISO-8601 UTC，形如 `2026-12-24T03:50:00Z` |
| ID | 对客户端是不透明字符串（≤ 64 字符）；建议 UUID，若用自增整数请序列化为字符串 |
| 哈希 | `sha256` 为小写 64 位十六进制 |
| 字节透明 | 上传什么字节，下载就是什么字节；`Content-Length` 与 `sha256` 必须和元数据一致 |
| 幂等键 | `POST /vaults`、`POST /vaults/{id}/revisions` 支持可选请求头 `Idempotency-Key`（≤ 64 字符，建议每次上传带 UUID）；同一用户 24 小时内相同 key 的重复请求返回首次结果（201），不产生重复资源；同 key 但请求体不同返回 422 `idempotency_key_reuse` |
| 大小限制 | `db` ≤ 50 MiB、`keyfile` ≤ 1 MiB、`name` ≤ 120 字符、`file_name` ≤ 255 字符、`device_name` ≤ 64 字符；超限 413 `payload_too_large`。实际阈值由服务端配置并在 `GET /me` 的 `limits` 中下发 |
| 限流 | 建议每用户：读 120 次/分、写 10 次/分；超出 429 `rate_limited` + `Retry-After`（秒） |
| 反向代理 | 若有 Nginx / 网关：`client_max_body_size 64m`（至少 ≥ 60m），上传超时 ≥ 60s，关闭对请求体的缓冲也可以 |

### 3.1 错误响应格式

```json
{
  "error": {
    "code": "version_conflict",
    "message": "服务器当前版本为 8，base_version 为 7"
  }
}
```

- `message` 为中文说明，可直接展示或写日志，**不得包含文件内容**。
- 422 时可在 `error` 内附 `fields`（`{ "字段": "原因" }`，可选）。
- 409 `version_conflict` 响应额外带顶层 `current` 字段（服务器当前 Vault 完整对象，见 §4.1）：

```json
{
  "error": { "code": "version_conflict", "message": "服务器当前版本为 8，base_version 为 7" },
  "current": { "id": "…", "version": 8, "db": { "size": 18432, "sha256": "…", "updated_at": "…" }, "keyfile": null, "name": "个人密码库", "file_name": "passwords.kdbx", "device_name": "LAPTOP-01", "created_at": "…", "updated_at": "…" }
}
```

**错误码表**

| HTTP | `error.code` | 说明 |
| --- | --- | --- |
| 400 | `bad_request` | 请求格式错误（如 multipart 解析失败） |
| 401 | `unauthenticated` | 未登录 / token 失效，客户端会刷新 token 后重试一次 |
| 403 | `forbidden` | 无权限（正常不出现；越权按 404 处理） |
| 403 | `quota_exceeded` | 超出存储配额或库数量上限 |
| 404 | `vault_not_found` | 库不存在、不属于当前用户、或已删除 |
| 404 | `keyfile_not_found` | 该版本没有密钥文件 |
| 404 | `version_not_found` | 指定历史版本不存在或已被清理 |
| 409 | `version_conflict` | `base_version` 与服务器当前版本不一致（乐观锁） |
| 413 | `payload_too_large` | 文件超过大小限制 |
| 415 | `unsupported_media_type` | 上传的 Content-Type 不是 `multipart/form-data` |
| 422 | `validation_failed` | 参数校验失败（缺 `db`、`keyfile_scheme` 非法、名称过长等） |
| 429 | `rate_limited` | 触发限流 |
| 500 | `internal_error` | 服务端异常（客户端最多重试 2 次，指数退避） |
| 503 | `unavailable` | 维护 / 过载（可重试） |

> **若现有后端已有统一响应包装**（如 `{ "code": 0, "msg": "…", "data": {…} }`）：成功时 `data` 放本文档定义的成功体即可；失败时按上表语义映射 `code/msg`。但 **HTTP 状态码必须正确**（尤其 401 / 404 / 409 / 413 / 429），客户端按 HTTP 状态码分支处理。

---

## 4. 数据模型

### 4.1 Vault（密码库）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `id` | string | 库 ID，不透明字符串 |
| `name` | string | 显示名，1–120 字符 |
| `file_name` | string | 最近一次上传的 KDBX 文件名（仅展示），≤ 255 字符 |
| `version` | int | 当前版本号，创建时为 1；**每次 db 或 keyfile 变化 +1**；改名不变 |
| `db` | object | `{ "size": int, "sha256": string, "updated_at": string }` 当前 KDBX 密文 |
| `keyfile` | object \| null | `{ "size": int, "sha256": string, "scheme": "master" \| "passphrase", "updated_at": string }`；无密钥文件为 `null` |
| `device_name` | string \| null | 最近一次上传该版本的设备名（客户端上报，仅展示） |
| `created_at` | string | 创建时间 |
| `updated_at` | string | 最近一次内容 / 元数据更新时间（列表按此倒序） |

```json
{
  "id": "6d0f3a1e-6f2b-4c3e-9a77-1d2b3c4d5e6f",
  "name": "个人密码库",
  "file_name": "passwords.kdbx",
  "version": 7,
  "db": { "size": 18432, "sha256": "3f7c…（64 位十六进制）", "updated_at": "2026-12-24T03:50:00Z" },
  "keyfile": { "size": 148, "sha256": "a91e…（64 位十六进制）", "scheme": "master", "updated_at": "2026-12-24T03:50:00Z" },
  "device_name": "DESKTOP-7F3K2",
  "created_at": "2026-12-20T10:00:00Z",
  "updated_at": "2026-12-24T03:50:00Z"
}
```

> `keyfile` 描述的是客户端加密后的 `WPKF` 信封（附录 A）的 `size` / `sha256`，不是原始密钥文件。

### 4.2 Revision（版本快照）

`{ "version": 7, "db": {…}, "keyfile": {…}|null, "device_name": "…", "created_at": "…" }`

每个版本 = 一个不可变的 `(db blob, keyfile blob | null)` 快照。**db 与 keyfile 必须作为同一版本原子提交**，避免另一台设备拿到「新库 + 旧密钥文件」的错配组合。

### 4.3 服务端存储建议（参考实现）

- `winpass_vault(id, user_id, name, file_name, current_version, device_name, created_at, updated_at, deleted_at)`
- `winpass_revision(id, vault_id, version, db_size, db_sha256, db_key, keyfile_size NULL, keyfile_sha256 NULL, keyfile_scheme NULL, keyfile_key NULL, device_name, created_at)`，唯一索引 `(vault_id, version)`
- 文件放对象存储或本地盘，key 形如 `onepass/{user_id}/{vault_id}/{version}/db.kdbx`、`…/keyfile.enc`（先写临时文件再原子改名）
- 上传写入（单事务）：校验 `base_version` 并锁行（`SELECT … FOR UPDATE`）→ 写 blob → `INSERT revision(version = base + 1)`（唯一索引兜底并发）→ `UPDATE vault SET current_version = base + 1 WHERE id = ? AND current_version = base`（影响 0 行则回滚并返回 409）
- 版本保留：每个库保留最近 **10** 个版本的文件（可配置），更旧的版本删除 blob、可保留元数据；软删除的库 30 天后物理清理（含全部版本文件）
- 幂等：表或缓存 `user_id + idempotency_key` → 首次响应（24h），与业务写入同事务落库最佳

---

## 5. 接口清单

全部相对于 `https://<现有后端域名>/api/winpass/v1`：

| # | 方法 | 路径 | 用途 | 优先级 |
| --- | --- | --- | --- | --- |
| 1 | GET | `/me` | 当前账号 + 配额 / 限制 | MVP |
| 2 | GET | `/vaults` | 列出当前用户的库 | MVP |
| 3 | POST | `/vaults` | 创建库并上传首个版本（kdbx + 可选密钥文件） | MVP |
| 4 | GET | `/vaults/{vault_id}` | 获取单个库元数据 | MVP |
| 5 | PATCH | `/vaults/{vault_id}` | 改名 / 改文件名（不动内容与版本号） | MVP |
| 6 | POST | `/vaults/{vault_id}/revisions` | **核心**：上传新版本（乐观锁 + 原子提交密钥文件变更） | MVP |
| 7 | GET | `/vaults/{vault_id}/content` | 下载 KDBX（当前或 `?version=` 历史版本） | MVP |
| 8 | GET | `/vaults/{vault_id}/keyfile` | 下载密钥文件信封（当前或 `?version=`） | MVP |
| 9 | DELETE | `/vaults/{vault_id}` | 删除库（软删，30 天后清理） | MVP |
| 10 | GET | `/vaults/{vault_id}/versions` | 版本历史列表 | P1 |
| 11 | POST | `/vaults/{vault_id}/restore` | 恢复到历史版本（生成新版本） | P1 |
| 12 | GET | `/vaults?include_deleted=1`、`POST /vaults/{vault_id}/undelete` | 回收站查看 / 恢复 | P1 |
| — | — | 现有后端的登录 / 刷新令牌 | 复用（见 §8） | 依赖 |

---

## 6. 接口详情

### 6.1 `GET /me`

响应 200：

```json
{
  "user": { "id": "u_10086", "name": "jaxhu1108", "email": "user@example.com" },
  "quota": { "used_bytes": 22020096, "vault_count": 3 },
  "limits": { "max_db_bytes": 52428800, "max_keyfile_bytes": 1048576, "max_vaults": null, "max_versions_kept": 10 }
}
```

- `used_bytes`：该用户所有未删除库**当前版本**的 db + keyfile 字节之和（历史版本不计入）。
- `max_vaults` / `max_db_bytes` 等为 `null` 表示不限制。客户端据此在上传前提示，不依赖它做权限判断。

### 6.2 `GET /vaults`

响应 200：`{ "vaults": [ Vault, … ] }`，按 `updated_at` 倒序；只返回 `deleted_at IS NULL` 的库；没有库时 `{"vaults": []}`。
P1：`?include_deleted=1` 额外返回已软删的库（Vault 增加 `deleted_at` 字段）。

### 6.3 `POST /vaults` — 创建库并上传首个版本

`Content-Type: multipart/form-data`

| 表单字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `name` | text | 是 | 库名，1–120 字符 |
| `file_name` | text | 否 | 默认 `vault.kdbx`，≤ 255 字符 |
| `device_name` | text | 否 | 设备名，≤ 64 字符 |
| `db` | file | 是 | KDBX 文件字节，≤ 50 MiB |
| `keyfile` | file | 否 | `WPKF` 信封字节，≤ 1 MiB |
| `keyfile_scheme` | text | 条件 | 带 `keyfile` 时必填：`master` 或 `passphrase` |

可选请求头：`Idempotency-Key`。

成功 201：`{ "vault": Vault }`（`version = 1`）。
错误：401、403 `quota_exceeded`、413、415、422。

### 6.4 `GET /vaults/{vault_id}`

成功 200：`{ "vault": Vault }`；不存在 / 非本人 / 已删除 → 404 `vault_not_found`。

### 6.5 `PATCH /vaults/{vault_id}`

JSON 请求体（至少一个字段）：`{ "name": "新名字", "file_name": "new.kdbx" }`

- 校验同创建；成功 200 `{ "vault": Vault }`，`version` 不变，`updated_at` 更新。
- 不做乐观锁（后写覆盖），不影响任何设备的版本比较。

### 6.6 `POST /vaults/{vault_id}/revisions` — 上传新版本（核心）

`Content-Type: multipart/form-data`

| 表单字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `base_version` | text(int) | 是 | 客户端本地所基于的版本号（本地已知的最新版本） |
| `db` | file | 是 | 完整的新 KDBX 文件字节，≤ 50 MiB |
| `keyfile_action` | text | 否 | `keep`（默认，沿用当前密钥文件）/ `replace`（替换，必须带 `keyfile` 与 `keyfile_scheme`）/ `remove`（移除密钥文件） |
| `keyfile` | file | 条件 | `keyfile_action=replace` 时必填；其它情况不得出现 |
| `keyfile_scheme` | text | 条件 | `keyfile_action=replace` 时必填：`master` 或 `passphrase` |
| `device_name` | text | 否 | 本次上传的设备名 |
| `file_name` | text | 否 | 文件改名时带上；缺省沿用库当前 `file_name` |

可选请求头：`Idempotency-Key`（客户端每次上传都会带；超时重试不会产生重复版本）。

**成功 201**：`{ "vault": Vault }`，`version = base_version + 1`。

**冲突 409**（`base_version` ≠ 服务器当前版本）：

```json
{
  "error": { "code": "version_conflict", "message": "服务器当前版本为 8，客户端基于 7" },
  "current": { "…": "服务器当前 Vault 完整对象" }
}
```

- 服务端**不得**自动合并或覆盖。客户端拿到 `current` 后：`current.db.sha256` 与本地上次同步的 sha 相同 → 只是基线过旧，可用 `base_version = current.version` 重试；否则下载远端最新版本做合并 / 冲突处理后再上传。
- **幂等重试**：同一 `Idempotency-Key` 的重复请求直接返回首次的 201 结果（即使当前版本已前进），不返回 409，也不生成新版本。
- **原子性**：`db` 与 `keyfile` 的变更必须在同一版本号下原子生效；任一步失败则整个版本不可见，不产生半成品。
- 其它错误：404 `vault_not_found`、413、422（如 `replace` 缺 `keyfile`、`remove` 却带了 `keyfile`）、403 `quota_exceeded`。

### 6.7 `GET /vaults/{vault_id}/content`

- 查询参数 `version`（可选，int）：省略 = 当前版本；指定则返回该历史版本（P1，版本不存在或已被清理 → 404 `version_not_found`）。
- 成功 200，响应头：
  - `Content-Type: application/octet-stream`
  - `Content-Length: <size>`
  - `ETag: "<sha256>"`（带双引号）
  - `X-Vault-Version: 8`
  - `X-Content-Sha256: <sha256>`
- 条件请求（推荐支持）：`If-None-Match: "<sha256>"` → 304（无响应体）。
- 错误：404 `vault_not_found` / `version_not_found`。
- 响应体必须是原始 KDBX 字节，不得压缩或改写。

### 6.8 `GET /vaults/{vault_id}/keyfile`

- 查询参数 `version`（可选，int）：省略 = 当前版本。
- 成功 200：`Content-Type: application/octet-stream`、`Content-Length`、`ETag: "<sha256>"`、`X-Vault-Version`、`X-Keyfile-Scheme: master|passphrase`；响应体为 `WPKF` 信封原始字节。
- 同一库不同版本的密钥文件可能不同（换过密钥文件 / 移除过），`?version=` 必须返回该版本快照对应的那一份。
- 错误：该版本无密钥文件 → 404 `keyfile_not_found`；库不存在 / 已删 → 404 `vault_not_found`；版本不存在 → 404 `version_not_found`。

### 6.9 `DELETE /vaults/{vault_id}`

- 软删除：写 `deleted_at`，立即从 `GET /vaults` 消失；30 天后物理删除库记录、全部版本记录与文件（含密钥文件信封）。
- 成功 204（无响应体）。重复删除已删除的库 → 204（幂等）；从未存在或非本人 → 404 `vault_not_found`。
- 删除后该库的所有读写接口均返回 404 `vault_not_found`。

### 6.10 `GET /vaults/{vault_id}/versions`（P1）

- 查询参数：`limit`（默认 20，最大 100）、`before`（可选，版本号游标，只返回 `< before` 的版本）。
- 响应 200：

```json
{
  "versions": [
    {
      "version": 8,
      "db": { "size": 18432, "sha256": "…", "updated_at": "2026-12-24T03:50:00Z" },
      "keyfile": { "size": 148, "sha256": "…", "scheme": "master", "updated_at": "2026-12-24T03:50:00Z" },
      "device_name": "LAPTOP-01",
      "created_at": "2026-12-24T03:50:00Z"
    }
  ]
}
```

按 `version` 倒序；配合 `GET /content?version=` 与 `GET /keyfile?version=` 可还原任意保留版本。

### 6.11 `POST /vaults/{vault_id}/restore`（P1）

请求 JSON：`{ "version": 5, "base_version": 8, "device_name": "…" }`

- 语义：把版本 5 的 `(db, keyfile)` 快照复制为新版本 9（`base_version` 必须等于当前版本 8，否则 409 `version_conflict` + `current`）。
- 成功 201：`{ "vault": Vault }`（version 9）。
- 错误：409、404 `version_not_found` / `vault_not_found`。
- 服务端直接复用历史版本 blob 生成新版本，客户端不需要重新上传文件。

### 6.12 回收站（P1）

- `GET /vaults?include_deleted=1`：列表包含已软删的库（带 `deleted_at`）。
- `POST /vaults/{vault_id}/undelete`：取消软删（在 30 天内有效），成功 200 `{ "vault": Vault }`；超期或已物理删除 → 404 `vault_not_found`。

---

## 7. 典型同步流程（客户端行为，供后端理解语义）

**首次上传（设备 A）**

1. `POST /vaults`（`name`、`db`、可选 `keyfile` + `keyfile_scheme`）→ 得到 `vault.id`、`version = 1`、`db.sha256`。
2. 本地记录：`vault_id`、`last_synced_version = 1`、`last_synced_sha256`。

**新设备拉取（设备 B）**

1. `GET /vaults` → 选择要同步的库；`GET /vaults/{id}` 取 `version` 与 `keyfile.scheme`。
2. 有 `keyfile` → `GET /keyfile` 下载信封，用主密码 / 同步口令解密还原密钥文件。
3. `GET /content` 下载 KDBX 并校验 `sha256`，用主密码（+ 密钥文件）解锁。
4. 记录本地基线版本与 sha。

**日常增量同步**（保存后 / 解锁后 / 定时 / 手动）

1. 拉取元数据（`GET /vaults` 或 `GET /vaults/{id}`）。
2. **远端未变、本地变** → `POST /revisions`，`base_version = 本地基线`；密钥文件有变化时带 `keyfile_action=replace`（+ 新信封）或 `remove`。
3. **远端变、本地未变** → 下载新版本，按 `sha256` 更新基线。
4. **两边都变**：
   - 下载远端最新到临时文件 → 用同一主密码 / 密钥文件打开 → **条目级合并**（按 UUID 合并：字段取 `last_modification` 更新的一方，时间戳相同但内容不同时采用远端并回写远端时间戳；移动按 `location_changed`；删除按 KDBX `DeletedObjects` 墓碑取较晚时间传播；删除后本地未再修改过的条目不会被远端旧版本复活）→ 以 `base_version = remote.version` 上传合并结果；再 409 则重试一轮；
   - 合并失败（远端库用新密钥文件 / 无法打开）：保留本地文件不动，把远端版本另存为 `xxx（远端 v8 冲突副本）.kdbx` 提示用户，不自动覆盖；
5. **密钥文件被其他设备更换**：下载新信封 → 提示输入凭据解密 → 用新密钥文件重新打开库。

**错误与重试**

- 401 → 刷新 token 后重试一次；仍失败 → 提示重新登录。
- 429 / 500 / 503 → 指数退避（1s / 2s / 4s），最多 3 次；上传重试沿用同一 `Idempotency-Key`。
- 409 → 按上面第 4 条处理，不盲目覆盖。
- 离线 → 仅本地保存并标记 dirty，联网后补同步。

**客户端加密说明**

- 密钥文件信封 `WPKF`：用主密码（`scheme=master`）或用户单独设置的同步口令（`scheme=passphrase`，用于纯密钥库）经 Argon2id 派生密钥，XChaCha20-Poly1305 加密原始密钥文件字节；服务端无需解析。
- 纯密钥库（无主密码）必须使用 `passphrase` 方案；客户端需明确提示用户记住同步口令——丢失后密钥文件无法解密，密码库将无法打开。

---

## 8. 与现有后端对接（需要确认 / 提供的事项）

> OnePass 是桌面客户端，没有浏览器 Cookie 会话。接入现有后端前必须对齐以下几点：

1. **登录与令牌**
   - 现有登录接口路径、请求 / 响应格式、账号字段（用户名 / 邮箱 / 手机号）；
   - 是否已有面向客户端的 token（JWT / opaque）？字段名、Header 格式（是否 `Authorization: Bearer`）、access 有效期、刷新接口路径与参数、吊销接口；
   - 若现有后端只有 Web 会话（Cookie），需要新增 / 开放「登录颁发 token、刷新 token、登出吊销」，或在网页端提供「个人访问令牌（PAT）」供用户粘贴到 OnePass。
2. **接口前缀与网关**：`/api/winpass/v1` 是否可用；是否需在统一鉴权中间件 / 网关注册路由；反代上传大小上限与超时（需 ≥ 64 MiB、≥ 60s）。
3. **响应包装与错误格式**：是否统一 `{code, msg, data}` 包装；错误 code 如何映射（客户端按 HTTP 状态码 + `error.code` 判断）。
4. **用户与配额**：用户 ID 类型（int / UUID）；是否需要为 OnePass 存储设置配额；是否已有用户表可外键关联。
5. **存储介质**：服务器本地盘 / 现有对象存储（OSS / S3 / MinIO）；备份策略是否覆盖。
6. **HTTPS**：对外域名与证书（自签名证书客户端不信任）。
7. **可复用能力**：现有后端是否已有通用上传 / 文件 / 版本模块可复用（语义需保持本文档：版本号原子递增、409 冲突、字节透明）。
8. **审计与后台**：是否记录同步操作日志 / 在管理后台展示用量（最小日志：时间、用户、库、版本、大小，不含内容）。

### 8.1 MVP 验收清单（后端自测）

- [ ] 未带 token / 过期 token → 401 `unauthenticated`。
- [ ] 用户 A 访问用户 B 的 `vault_id` → 404 `vault_not_found`（不是 403）。
- [ ] 创建库后 `GET /vaults` 只见自己的库；`GET /content` 字节与上传完全一致（`sha256`、长度相同）。
- [ ] 带 `keyfile` 创建后，`GET /keyfile` 返回同一信封字节，`X-Keyfile-Scheme` 正确。
- [ ] 两个并发 `POST /revisions` 基于同一 `base_version`：一个 201，一个 409 且 `current` 为胜者版本。
- [ ] `keyfile_action=replace` 与 `db` 同版本生效：版本只 +1；`GET /keyfile` 为新信封，`GET /content` 为新库；`keep` 保留旧信封；`remove` 后 `GET /keyfile` 返回 404 `keyfile_not_found`。
- [ ] `Idempotency-Key` 重放：同一 key 的 `POST /revisions` 两次 → 均返回同一 201，版本号不重复递增。
- [ ] 超限（> 50 MiB）→ 413 `payload_too_large`；配额用满 → 403 `quota_exceeded`。
- [ ] 删除后 `GET /vaults` 不再返回；`GET /content` → 404 `vault_not_found`；重复 DELETE → 204。
- [ ] P1：`?version=旧版本` 能取到当时的 db 与 keyfile。
- [ ] 上传文件内容不出现在日志、错误消息中；字节未被转码 / 压缩 / 改写。

---

## 附录 A：密钥文件信封 `WPKF`（客户端加密格式，服务端仅按二进制存取）

| 偏移 | 长度 | 内容 |
| --- | --- | --- |
| 0 | 4 | 魔数 ASCII `WPKF` |
| 4 | 1 | 格式版本 = 1 |
| 5 | 1 | scheme：1 = 主密码派生（`master`）；2 = 同步口令派生（`passphrase`） |
| 6 | 1 | KDF：1 = Argon2id |
| 7 | 1 | 保留（0） |
| 8 | 16 | salt（随机） |
| 24 | 24 | XChaCha20-Poly1305 nonce（随机） |
| 48 | 4 | Argon2id m_cost（KiB，大端） |
| 52 | 2 | Argon2id t_cost（大端） |
| 54 | 1 | Argon2id p_cost |
| 55 | 1 | 保留（0） |
| 56 | n | 密文：原始密钥文件字节 + 16 字节认证标签（AAD = 前 56 字节头部） |

- 默认参数：m_cost = 65536 KiB（64 MiB）、t_cost = 2、p_cost = 1；解密端按头部参数执行，便于以后调参。
- 信封总大小 ≤ 1 MiB；服务端不得解析此格式，本节仅供双方理解「服务端存的是什么」。

---

## 附录 B：变更记录

| 版本 | 日期 | 说明 |
| --- | --- | --- |
| v1 | 2026-12-24 | 初稿：MVP 9 个接口 + P1 3 个接口，零知识约定、密钥文件信封、验收清单 |
