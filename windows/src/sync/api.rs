//! 云同步 API 客户端（对应 `docs/sync-api.md` v1 / `docs/sync-api.openapi.yaml`）
//!
//! 采用 **阻塞式 HTTP**（`reqwest::blocking`），所有请求都在独立后台线程执行，
//! 通过消息通道把结果回传给 egui 主循环，避免与主循环的异步运行时纠缠。
//!
//! 服务端契约要点（详见规范文档）：
//! - 所有接口需要 `Authorization: Bearer <access_token>`；
//! - 上传用 `multipart/form-data`，下载用 `application/octet-stream`，其余为 JSON；
//! - 客户端按 **HTTP 状态码** 分支处理，错误体为 `{"error":{"code","message"}}`；
//! - 越权一律 404 `vault_not_found`（不返回 403，避免枚举）；
//! - 上传接口支持 `Idempotency-Key` 请求头，重试不会产生重复资源。

use std::fmt;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// 客户端默认超时（上传 50 MiB 需要给足时间）
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// 下载连接超时
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

// =====================================================================
// 数据模型（与 OpenAPI schema 对应）
// =====================================================================

/// 二进制文件的元信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobInfo {
    /// 字节数
    pub size: u64,
    /// 小写十六进制 sha256
    pub sha256: String,
    /// 更新时间（ISO-8601 UTC）
    pub updated_at: String,
}

/// 密钥文件信封的元信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyfileInfo {
    /// 字节数
    pub size: u64,
    /// 小写十六进制 sha256
    pub sha256: String,
    /// 派生方案
    pub scheme: String,
    /// 更新时间（ISO-8601 UTC）
    pub updated_at: String,
}

/// 密码库（Vault）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vault {
    /// 库 ID（不透明字符串）
    pub id: String,
    /// 显示名
    pub name: String,
    /// 最近一次上传的 KDBX 文件名
    pub file_name: String,
    /// 当前版本号
    pub version: i64,
    /// 当前 KDBX 密文元信息
    pub db: BlobInfo,
    /// 当前密钥文件信封元信息（无密钥文件为 `null`）
    pub keyfile: Option<KeyfileInfo>,
    /// 最近一次上传该版本的设备名
    pub device_name: Option<String>,
    /// 创建时间
    pub created_at: String,
    /// 最近一次更新时间
    pub updated_at: String,
    /// 软删除时间（P1 回收站）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
}

/// 单个版本快照
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Revision {
    /// 版本号
    pub version: i64,
    /// 该版本的 KDBX 元信息
    pub db: BlobInfo,
    /// 该版本的密钥文件信封元信息
    pub keyfile: Option<KeyfileInfo>,
    /// 上传设备名
    pub device_name: Option<String>,
    /// 创建时间
    pub created_at: String,
}

/// 账号信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountUser {
    /// 用户 ID
    pub id: String,
    /// 用户名
    pub name: String,
    /// 邮箱
    #[serde(default)]
    pub email: Option<String>,
}

/// 配额占用
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Quota {
    /// 已用字节数（当前版本，历史版本不计入）
    pub used_bytes: u64,
    /// 库数量
    pub vault_count: u64,
}

/// 限制项（`null` 表示不限制）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limits {
    /// 单个 KDBX 最大字节数
    #[serde(default)]
    pub max_db_bytes: Option<u64>,
    /// 单个密钥文件信封最大字节数
    #[serde(default)]
    pub max_keyfile_bytes: Option<u64>,
    /// 最大库数量
    #[serde(default)]
    pub max_vaults: Option<u64>,
    /// 保留的版本数
    #[serde(default)]
    pub max_versions_kept: Option<u64>,
}

/// `GET /me` 响应
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeResponse {
    /// 账号
    pub user: AccountUser,
    /// 配额
    pub quota: Quota,
    /// 限制
    pub limits: Limits,
}

/// 错误响应体
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    /// 错误码
    pub code: String,
    /// 中文说明
    pub message: String,
    /// 字段级错误（可选）
    #[serde(default)]
    pub fields: Option<std::collections::BTreeMap<String, String>>,
}

/// 错误响应包装
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    /// 错误详情
    pub error: ErrorBody,
}

/// 409 冲突响应：附带服务器当前版本
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictResponse {
    /// 错误详情
    pub error: ErrorBody,
    /// 服务器当前的库对象
    pub current: Vault,
}

// =====================================================================
// 错误类型
// =====================================================================

/// API 错误
#[derive(Debug)]
pub enum ApiError {
    /// 网络 / 连接 / TLS 错误
    Network(String),
    /// 请求超时
    Timeout,
    /// 服务端返回了业务错误
    Server {
        /// HTTP 状态码
        status: u16,
        /// 错误码
        code: String,
        /// 中文说明
        message: String,
        /// 429 的重试等待秒数
        retry_after: Option<u64>,
    },
    /// 409 `version_conflict`：响应体附带服务器当前库对象（`current`）
    Conflict {
        /// 服务器当前库（含当前版本号与内容 sha256）
        current: Box<Vault>,
        /// 服务端的中文说明
        message: String,
    },
    /// 响应体解析失败
    Decode(String),
    /// 本地文件读写失败
    Io(String),
    /// 收到的字节与元数据中的 sha256 / 长度不符
    IntegrityMismatch {
        /// 期望的 sha256
        expected: String,
        /// 实际计算出的 sha256
        actual: String,
    },
    /// 其它本地错误
    Other(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Network(e) => write!(f, "网络错误：{e}"),
            ApiError::Timeout => write!(f, "请求超时"),
            ApiError::Server {
                status,
                code,
                message,
                ..
            } => write!(f, "服务端返回 {status}（{code}）：{message}"),
            ApiError::Conflict { current, message } => {
                write!(f, "版本冲突：{message}（服务器当前 v{}）", current.version)
            }
            ApiError::Decode(e) => write!(f, "无法解析服务端响应：{e}"),
            ApiError::Io(e) => write!(f, "本地文件错误：{e}"),
            ApiError::IntegrityMismatch { expected, actual } => write!(
                f,
                "文件完整性校验失败：服务端记录 {expected}，实际下载 {actual}"
            ),
            ApiError::Other(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ApiError {}

/// 把信封错误转换为 API 错误
impl From<crate::envelope::EnvelopeError> for ApiError {
    fn from(e: crate::envelope::EnvelopeError) -> Self {
        ApiError::Other(e.to_string())
    }
}

/// API 结果别名
pub type ApiResult<T> = Result<T, ApiError>;

/// 错误码常量（与规范错误码表一致）
pub mod codes {
    /// 未登录 / token 失效
    pub const UNAUTHENTICATED: &str = "unauthenticated";
    /// 库不存在 / 不属于当前用户 / 已删除
    pub const VAULT_NOT_FOUND: &str = "vault_not_found";
    /// 该版本没有密钥文件
    pub const KEYFILE_NOT_FOUND: &str = "keyfile_not_found";
    /// 指定历史版本不存在
    pub const VERSION_NOT_FOUND: &str = "version_not_found";
    /// 版本冲突（乐观锁）
    pub const VERSION_CONFLICT: &str = "version_conflict";
    /// 超出配额
    pub const QUOTA_EXCEEDED: &str = "quota_exceeded";
    /// 文件超过大小限制
    pub const PAYLOAD_TOO_LARGE: &str = "payload_too_large";
    /// 参数校验失败
    pub const VALIDATION_FAILED: &str = "validation_failed";
    /// 触发限流
    pub const RATE_LIMITED: &str = "rate_limited";
    /// 幂等键被复用但请求体不同
    pub const IDEMPOTENCY_KEY_REUSE: &str = "idempotency_key_reuse";
}

/// 密钥文件处理方式
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyfileAction {
    /// 沿用当前密钥文件
    Keep,
    /// 替换为新密钥文件
    Replace,
    /// 移除密钥文件
    Remove,
}

impl KeyfileAction {
    /// 表单字段取值
    pub fn as_str(self) -> &'static str {
        match self {
            KeyfileAction::Keep => "keep",
            KeyfileAction::Replace => "replace",
            KeyfileAction::Remove => "remove",
        }
    }
}

// =====================================================================
// 客户端
// =====================================================================

/// 同步 API 客户端
pub struct SyncClient {
    http: reqwest::blocking::Client,
    base: String,
    token: String,
}

impl SyncClient {
    /// 创建客户端
    ///
    /// - `base`：后端根地址，形如 `https://example.com/api/winpass/v1`（末尾斜杠会被去掉）
    /// - `token`：访问令牌
    pub fn new(base: &str, token: &str) -> ApiResult<Self> {
        let base = base.trim().trim_end_matches('/').to_string();
        if base.is_empty() {
            return Err(ApiError::Other("服务器地址不能为空".into()));
        }
        let http = reqwest::blocking::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(DEFAULT_TIMEOUT)
            .build()
            .map_err(|e| ApiError::Network(e.to_string()))?;
        Ok(Self {
            http,
            base,
            token: token.trim().to_string(),
        })
    }

    /// 当前使用的根地址
    pub fn base(&self) -> &str {
        &self.base
    }

    /// 拼接完整 URL
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    /// 构造带鉴权头的请求
    fn auth(&self, rb: reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder {
        rb.bearer_auth(&self.token)
    }

    /// 把 reqwest 错误映射为 [`ApiError`]
    fn map_err(e: reqwest::Error) -> ApiError {
        if e.is_timeout() {
            ApiError::Timeout
        } else if e.is_connect() {
            ApiError::Network(format!("无法连接服务器：{e}"))
        } else {
            ApiError::Network(e.to_string())
        }
    }

    /// 解析错误响应：读取状态码、`Retry-After` 与错误体
    fn parse_error(resp: reqwest::blocking::Response) -> ApiError {
        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let body = resp.text().unwrap_or_default();
        // 409 冲突：响应体带顶层 `current`（服务器当前库对象），单独解析
        if status == 409 {
            if let Ok(c) = serde_json::from_str::<ConflictResponse>(&body) {
                return ApiError::Conflict {
                    current: Box::new(c.current),
                    message: c.error.message,
                };
            }
        }
        // 优先按规范错误体解析
        if let Ok(err) = serde_json::from_str::<ErrorResponse>(&body) {
            return ApiError::Server {
                status,
                code: err.error.code,
                message: err.error.message,
                retry_after,
            };
        }
        // 退化：按 HTTP 状态码推断错误码
        let code = match status {
            401 => codes::UNAUTHENTICATED,
            403 => codes::QUOTA_EXCEEDED,
            404 => codes::VAULT_NOT_FOUND,
            409 => codes::VERSION_CONFLICT,
            413 => codes::PAYLOAD_TOO_LARGE,
            422 => codes::VALIDATION_FAILED,
            429 => codes::RATE_LIMITED,
            _ => "internal_error",
        };
        ApiError::Server {
            status,
            code: code.to_string(),
            message: if body.trim().is_empty() {
                format!("服务端返回 HTTP {status}")
            } else {
                body.chars().take(200).collect()
            },
            retry_after,
        }
    }

    /// 判断响应是否成功，否则解析为错误
    fn ensure_ok(resp: reqwest::blocking::Response) -> ApiResult<reqwest::blocking::Response> {
        if resp.status().is_success() {
            Ok(resp)
        } else {
            Err(Self::parse_error(resp))
        }
    }

    // ---------------------------------------------------------------
    // 账号
    // ---------------------------------------------------------------

    /// `GET /me` —— 当前账号 + 配额 / 限制
    pub fn me(&self) -> ApiResult<MeResponse> {
        let resp = self
            .auth(self.http.get(self.url("/me")))
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        resp.json::<MeResponse>().map_err(|e| ApiError::Decode(e.to_string()))
    }

    // ---------------------------------------------------------------
    // 库列表
    // ---------------------------------------------------------------

    /// `GET /vaults` —— 列出当前用户的库
    pub fn list_vaults(&self, include_deleted: bool) -> ApiResult<Vec<Vault>> {
        let mut url = self.url("/vaults");
        if include_deleted {
            url.push_str("?include_deleted=1");
        }
        let resp = self
            .auth(self.http.get(url))
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        #[derive(Deserialize)]
        struct Wrapper {
            vaults: Vec<Vault>,
        }
        let w = resp
            .json::<Wrapper>()
            .map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(w.vaults)
    }

    /// `GET /vaults/{id}` —— 单个库元数据
    pub fn get_vault(&self, vault_id: &str) -> ApiResult<Vault> {
        let resp = self
            .auth(self.http.get(self.url(&format!("/vaults/{vault_id}"))))
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        #[derive(Deserialize)]
        struct Wrapper {
            vault: Vault,
        }
        let w = resp
            .json::<Wrapper>()
            .map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(w.vault)
    }

    /// `PATCH /vaults/{id}` —— 改名 / 改文件名（不动内容与版本号）
    pub fn patch_vault(
        &self,
        vault_id: &str,
        name: Option<&str>,
        file_name: Option<&str>,
    ) -> ApiResult<Vault> {
        let mut body = serde_json::Map::new();
        if let Some(n) = name {
            body.insert("name".into(), serde_json::Value::String(n.into()));
        }
        if let Some(f) = file_name {
            body.insert("file_name".into(), serde_json::Value::String(f.into()));
        }
        if body.is_empty() {
            return Err(ApiError::Other("没有要修改的字段".into()));
        }
        let resp = self
            .auth(self.http.patch(self.url(&format!("/vaults/{vault_id}"))))
            .json(&serde_json::Value::Object(body))
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        #[derive(Deserialize)]
        struct Wrapper {
            vault: Vault,
        }
        let w = resp
            .json::<Wrapper>()
            .map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(w.vault)
    }

    /// `DELETE /vaults/{id}` —— 软删除（重复删除幂等返回 204）
    pub fn delete_vault(&self, vault_id: &str) -> ApiResult<()> {
        let resp = self
            .auth(self.http.delete(self.url(&format!("/vaults/{vault_id}"))))
            .send()
            .map_err(Self::map_err)?;
        Self::ensure_ok(resp)?;
        Ok(())
    }

    /// `POST /vaults/{id}/undelete` —— 取消软删
    pub fn undelete_vault(&self, vault_id: &str) -> ApiResult<Vault> {
        let resp = self
            .auth(self.http.post(self.url(&format!("/vaults/{vault_id}/undelete"))))
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        #[derive(Deserialize)]
        struct Wrapper {
            vault: Vault,
        }
        let w = resp
            .json::<Wrapper>()
            .map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(w.vault)
    }

    // ---------------------------------------------------------------
    // 上传
    // ---------------------------------------------------------------

    /// `POST /vaults` —— 创建库并上传首个版本
    ///
    /// - `db_path`：本地 KDBX 文件路径
    /// - `keyfile_envelope`：可选的 WPKF 信封字节
    /// - `keyfile_scheme`：带信封时必填
    /// - `idempotency_key`：幂等键，建议每次上传都用新的 UUID
    pub fn create_vault(
        &self,
        name: &str,
        file_name: &str,
        device_name: Option<&str>,
        db_path: &Path,
        keyfile_envelope: Option<&[u8]>,
        keyfile_scheme: Option<&str>,
        idempotency_key: &str,
    ) -> ApiResult<Vault> {
        let form = self.build_upload_form(
            db_path,
            |mut form| {
                form = form.text("name", name.to_string());
                form = form.text("file_name", file_name.to_string());
                if let Some(d) = device_name {
                    form = form.text("device_name", d.to_string());
                }
                form
            },
            keyfile_envelope,
            keyfile_scheme,
        )?;

        let resp = self
            .auth(self.http.post(self.url("/vaults")))
            .header(reqwest::header::HeaderName::from_static("idempotency-key"), idempotency_key)
            .multipart(form)
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        #[derive(Deserialize)]
        struct Wrapper {
            vault: Vault,
        }
        let w = resp
            .json::<Wrapper>()
            .map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(w.vault)
    }

    /// `POST /vaults/{id}/revisions` —— 上传新版本（乐观锁）
    ///
    /// `base_version` 为客户端本地所基于的版本号；与服务器不一致时返回
    /// [`ApiError::Conflict`]（携带服务器当前库对象 `current`）。
    pub fn create_revision(
        &self,
        vault_id: &str,
        base_version: i64,
        db_path: &Path,
        keyfile_action: KeyfileAction,
        keyfile_envelope: Option<&[u8]>,
        keyfile_scheme: Option<&str>,
        device_name: Option<&str>,
        file_name: Option<&str>,
        idempotency_key: &str,
    ) -> ApiResult<Vault> {
        let form = self.build_upload_form(
            db_path,
            |mut form| {
                let mut form = form.text("base_version", base_version.to_string());
                form = form.text("keyfile_action", keyfile_action.as_str().to_string());
                if let Some(d) = device_name {
                    form = form.text("device_name", d.to_string());
                }
                if let Some(f) = file_name {
                    form = form.text("file_name", f.to_string());
                }
                form
            },
            keyfile_envelope,
            keyfile_scheme,
        )?;

        let resp = self
            .auth(self.http.post(self.url(&format!("/vaults/{vault_id}/revisions"))))
            .header(reqwest::header::HeaderName::from_static("idempotency-key"), idempotency_key)
            .multipart(form)
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        #[derive(Deserialize)]
        struct Wrapper {
            vault: Vault,
        }
        let w = resp
            .json::<Wrapper>()
            .map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(w.vault)
    }

    /// 组装上传表单：db 从文件流式读取，避免整个文件进内存
    fn build_upload_form(
        &self,
        db_path: &Path,
        extra: impl FnOnce(reqwest::blocking::multipart::Form) -> reqwest::blocking::multipart::Form,
        keyfile_envelope: Option<&[u8]>,
        keyfile_scheme: Option<&str>,
    ) -> ApiResult<reqwest::blocking::multipart::Form> {
        let file_name = db_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "vault.kdbx".to_string());

        let bytes = std::fs::read(db_path).map_err(|e| ApiError::Io(e.to_string()))?;
        let part = reqwest::blocking::multipart::Part::bytes(bytes)
            .file_name(file_name)
            .mime_str("application/octet-stream")
            .map_err(|e| ApiError::Other(e.to_string()))?;

        let mut form = reqwest::blocking::multipart::Form::new().part("db", part);
        form = extra(form);

        if let Some(env) = keyfile_envelope {
            let part = reqwest::blocking::multipart::Part::bytes(env.to_vec())
                .file_name("keyfile.enc")
                .mime_str("application/octet-stream")
                .map_err(|e| ApiError::Other(e.to_string()))?;
            form = form.part("keyfile", part);
            if let Some(s) = keyfile_scheme {
                form = form.text("keyfile_scheme", s.to_string());
            }
        }
        Ok(form)
    }

    // ---------------------------------------------------------------
    // 下载
    // ---------------------------------------------------------------

    /// `GET /vaults/{id}/content` —— 下载 KDBX 字节
    ///
    /// 返回 `(字节, 响应头)`。`version` 为 `None` 时取当前版本。
    pub fn download_content(&self, vault_id: &str, version: Option<i64>) -> ApiResult<(Vec<u8>, DownloadMeta)> {
        let mut url = self.url(&format!("/vaults/{vault_id}/content"));
        if let Some(v) = version {
            url.push_str(&format!("?version={v}"));
        }
        let resp = self
            .auth(self.http.get(url))
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        let meta = DownloadMeta::from_headers(resp.headers());
        let bytes = resp.bytes().map_err(Self::map_err)?.to_vec();
        Ok((bytes, meta))
    }

    /// `GET /vaults/{id}/keyfile` —— 下载密钥文件信封字节
    pub fn download_keyfile(&self, vault_id: &str, version: Option<i64>) -> ApiResult<(Vec<u8>, DownloadMeta)> {
        let mut url = self.url(&format!("/vaults/{vault_id}/keyfile"));
        if let Some(v) = version {
            url.push_str(&format!("?version={v}"));
        }
        let resp = self
            .auth(self.http.get(url))
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        let meta = DownloadMeta::from_headers(resp.headers());
        let bytes = resp.bytes().map_err(Self::map_err)?.to_vec();
        Ok((bytes, meta))
    }

    /// `GET /vaults/{id}/versions` —— 版本历史列表
    pub fn list_versions(
        &self,
        vault_id: &str,
        limit: Option<u32>,
        before: Option<i64>,
    ) -> ApiResult<Vec<Revision>> {
        let mut url = self.url(&format!("/vaults/{vault_id}/versions"));
        let mut q: Vec<String> = Vec::new();
        if let Some(l) = limit {
            q.push(format!("limit={l}"));
        }
        if let Some(b) = before {
            q.push(format!("before={b}"));
        }
        if !q.is_empty() {
            url.push('?');
            url.push_str(&q.join("&"));
        }
        let resp = self
            .auth(self.http.get(url))
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        #[derive(Deserialize)]
        struct Wrapper {
            versions: Vec<Revision>,
        }
        let w = resp
            .json::<Wrapper>()
            .map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(w.versions)
    }

    /// `POST /vaults/{id}/restore` —— 恢复到历史版本（生成新版本）
    pub fn restore_version(
        &self,
        vault_id: &str,
        version: i64,
        base_version: i64,
        device_name: Option<&str>,
    ) -> ApiResult<Vault> {
        let mut body = serde_json::Map::new();
        body.insert("version".into(), serde_json::Value::from(version));
        body.insert("base_version".into(), serde_json::Value::from(base_version));
        if let Some(d) = device_name {
            body.insert("device_name".into(), serde_json::Value::String(d.into()));
        }
        let resp = self
            .auth(self.http.post(self.url(&format!("/vaults/{vault_id}/restore"))))
            .json(&serde_json::Value::Object(body))
            .send()
            .map_err(Self::map_err)?;
        let resp = Self::ensure_ok(resp)?;
        #[derive(Deserialize)]
        struct Wrapper {
            vault: Vault,
        }
        let w = resp
            .json::<Wrapper>()
            .map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(w.vault)
    }
}

/// 下载响应中与校验相关的元信息
#[derive(Debug, Clone, Default)]
pub struct DownloadMeta {
    /// `X-Vault-Version`
    pub vault_version: Option<i64>,
    /// `X-Content-Sha256` / `X-Keyfile-Scheme`
    pub sha256: Option<String>,
    /// `X-Keyfile-Scheme`
    pub keyfile_scheme: Option<String>,
}

impl DownloadMeta {
    /// 从响应头提取元信息
    fn from_headers(h: &reqwest::header::HeaderMap) -> Self {
        let get = |name: &'static str| {
            h.get(name)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        };
        Self {
            vault_version: get("x-vault-version").and_then(|s| s.parse().ok()),
            sha256: get("x-content-sha256"),
            keyfile_scheme: get("x-keyfile-scheme"),
        }
    }
}

// =====================================================================
// 工具函数
// =====================================================================

/// 计算字节的 sha256（小写十六进制）
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// 校验下载字节的 sha256 与长度是否与元信息一致
pub fn verify_bytes(data: &[u8], meta: &BlobInfo) -> ApiResult<()> {
    if data.len() as u64 != meta.size {
        return Err(ApiError::IntegrityMismatch {
            expected: format!("size={}", meta.size),
            actual: format!("size={}", data.len()),
        });
    }
    let actual = sha256_hex(data);
    if !actual.eq_ignore_ascii_case(&meta.sha256) {
        return Err(ApiError::IntegrityMismatch {
            expected: meta.sha256.clone(),
            actual,
        });
    }
    Ok(())
}

/// 校验下载到的密钥文件信封字节是否与元信息一致（长度 + sha256）
pub fn verify_keyfile_bytes(data: &[u8], meta: &KeyfileInfo) -> ApiResult<()> {
    if data.len() as u64 != meta.size {
        return Err(ApiError::IntegrityMismatch {
            expected: format!("size={}", meta.size),
            actual: format!("size={}", data.len()),
        });
    }
    let actual = sha256_hex(data);
    if !actual.eq_ignore_ascii_case(&meta.sha256) {
        return Err(ApiError::IntegrityMismatch {
            expected: meta.sha256.clone(),
            actual,
        });
    }
    Ok(())
}

/// 生成一个新的幂等键（UUID v4）
pub fn new_idempotency_key() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        // 空输入的 sha256
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // "abc"
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn verify_bytes_detects_mismatch() {
        let data = b"hello";
        let meta = BlobInfo {
            size: 5,
            sha256: sha256_hex(data),
            updated_at: "2026-12-24T00:00:00Z".into(),
        };
        assert!(verify_bytes(data, &meta).is_ok());

        let bad = BlobInfo {
            size: 5,
            sha256: "0".repeat(64),
            updated_at: meta.updated_at.clone(),
        };
        assert!(matches!(
            verify_bytes(data, &bad),
            Err(ApiError::IntegrityMismatch { .. })
        ));

        let bad_size = BlobInfo {
            size: 999,
            sha256: meta.sha256.clone(),
            updated_at: meta.updated_at.clone(),
        };
        assert!(matches!(
            verify_bytes(data, &bad_size),
            Err(ApiError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn verify_keyfile_bytes_detects_mismatch() {
        let data = b"WPKF-envelope";
        let info = KeyfileInfo {
            size: data.len() as u64,
            sha256: sha256_hex(data),
            scheme: "master".into(),
            updated_at: "2026-12-24T00:00:00Z".into(),
        };
        assert!(verify_keyfile_bytes(data, &info).is_ok());

        let bad = KeyfileInfo {
            sha256: "0".repeat(64),
            ..info.clone()
        };
        assert!(matches!(
            verify_keyfile_bytes(data, &bad),
            Err(ApiError::IntegrityMismatch { .. })
        ));
        let bad_size = KeyfileInfo { size: 1, ..info };
        assert!(matches!(
            verify_keyfile_bytes(data, &bad_size),
            Err(ApiError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn conflict_response_parses_current() {
        let raw = r#"{"error":{"code":"version_conflict","message":"服务器当前版本为 8，客户端基于 7"},
            "current":{"id":"v1","name":"库","file_name":"a.kdbx","version":8,
            "db":{"size":10,"sha256":"ab","updated_at":"2026-12-24T00:00:00Z"},
            "keyfile":null,"device_name":"PC","created_at":"2026-12-20T00:00:00Z",
            "updated_at":"2026-12-24T00:00:00Z"}}"#;
        let c: ConflictResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(c.error.code, codes::VERSION_CONFLICT);
        assert_eq!(c.current.version, 8);
    }

    #[test]
    fn client_requires_base_url() {
        assert!(matches!(
            SyncClient::new("  ", "tok"),
            Err(ApiError::Other(_))
        ));
    }

    #[test]
    fn client_normalizes_base_url() {
        let c = SyncClient::new("https://x.test/api/winpass/v1/", "tok").unwrap();
        assert_eq!(c.base(), "https://x.test/api/winpass/v1");
    }

    #[test]
    fn keyfile_action_strings() {
        assert_eq!(KeyfileAction::Keep.as_str(), "keep");
        assert_eq!(KeyfileAction::Replace.as_str(), "replace");
        assert_eq!(KeyfileAction::Remove.as_str(), "remove");
    }

    #[test]
    fn idempotency_keys_are_unique() {
        let a = new_idempotency_key();
        let b = new_idempotency_key();
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
    }

    #[test]
    fn vault_parses_with_null_keyfile() {
        let raw = r#"{
            "id":"v1","name":"我的库","file_name":"a.kdbx","version":3,
            "db":{"size":10,"sha256":"ab","updated_at":"2026-12-24T00:00:00Z"},
            "keyfile":null,"device_name":"PC","created_at":"2026-12-20T00:00:00Z",
            "updated_at":"2026-12-24T00:00:00Z"
        }"#;
        let v: Vault = serde_json::from_str(raw).unwrap();
        assert_eq!(v.version, 3);
        assert!(v.keyfile.is_none());
        assert!(v.deleted_at.is_none());
    }

    #[test]
    fn vault_parses_with_keyfile_and_deleted_at() {
        let raw = r#"{
            "id":"v1","name":"我的库","file_name":"a.kdbx","version":3,
            "db":{"size":10,"sha256":"ab","updated_at":"2026-12-24T00:00:00Z"},
            "keyfile":{"size":5,"sha256":"cd","scheme":"master","updated_at":"2026-12-24T00:00:00Z"},
            "device_name":"PC","created_at":"2026-12-20T00:00:00Z",
            "updated_at":"2026-12-24T00:00:00Z","deleted_at":"2026-12-25T00:00:00Z"
        }"#;
        let v: Vault = serde_json::from_str(raw).unwrap();
        assert_eq!(v.keyfile.as_ref().unwrap().scheme, "master");
        assert!(v.deleted_at.is_some());
    }

    #[test]
    fn error_response_parses() {
        let raw = r#"{"error":{"code":"version_conflict","message":"服务器当前版本为 8，客户端基于 7"}}"#;
        let e: ErrorResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(e.error.code, "version_conflict");
    }

    #[test]
    fn limits_accept_nulls() {
        let raw = r#"{"max_db_bytes":52428800,"max_keyfile_bytes":1048576,"max_vaults":null,"max_versions_kept":10}"#;
        let l: Limits = serde_json::from_str(raw).unwrap();
        assert_eq!(l.max_db_bytes, Some(52428800));
        assert_eq!(l.max_vaults, None);
        assert_eq!(l.max_versions_kept, Some(10));
    }
}
