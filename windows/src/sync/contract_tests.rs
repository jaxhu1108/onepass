//! 同步 API 客户端的契约测试。
//!
//! 用一个极简的本地 HTTP 服务器（仅用 `std::net::TcpListener` 实现，不引入额外依赖）
//! 模拟后端行为，验证客户端严格遵守 `docs/sync-api.md` 的约定：
//!
//! - 请求路径与方法；
//! - `Authorization: Bearer` 鉴权头；
//! - `Idempotency-Key` 请求头；
//! - multipart 表单字段名；
//! - 下载接口的响应头（`ETag` / `X-Vault-Version` / `X-Content-Sha256`）；
//! - 错误码映射与状态码分支。

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use super::api::{ApiError, KeyfileAction, SyncClient, codes};

/// 记录下来的请求
#[derive(Debug, Clone)]
pub(super) struct CapturedRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: String,
}

impl CapturedRequest {
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// multipart 表单里是否包含某个字段
    pub(super) fn form_has(&self, field: &str) -> bool {
        self.body.contains(&format!("name=\"{field}\""))
    }
}

/// mock 服务器：每个连接读一次请求，按预设响应回复
pub(super) struct MockServer {
    port: u16,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    hit_count: Arc<AtomicUsize>,
}

impl MockServer {
    /// 启动服务器；`responder` 根据请求序号返回响应（字节）
    pub(super) fn start<F>(responder: F) -> MockServer
    where
        F: Fn(usize, &CapturedRequest) -> Vec<u8> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("无法监听本地端口");
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let hit_count = Arc::new(AtomicUsize::new(0));

        let reqs = Arc::clone(&requests);
        let hits = Arc::clone(&hit_count);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let idx = hits.fetch_add(1, Ordering::SeqCst);
                let req = read_request(&mut stream);
                reqs.lock().unwrap().push(req.clone());
                let resp = responder(idx, &req);
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
        });

        MockServer {
            port,
            requests,
            hit_count,
        }
    }

    pub(super) fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}/api/winpass/v1", self.port)
    }

    pub(super) fn requests(&self) -> Vec<CapturedRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub(super) fn count(&self) -> usize {
        self.hit_count.load(Ordering::SeqCst)
    }
}

use std::sync::Mutex;

/// 读取一次 HTTP 请求
fn read_request(stream: &mut TcpStream) -> CapturedRequest {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap_or_default();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).unwrap_or(0) == 0 {
            break;
        }
        let t = h.trim_end();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            let (k, v) = (k.trim().to_string(), v.trim().to_string());
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }

    let mut body = String::new();
    if content_length > 0 {
        let mut buf = vec![0u8; content_length];
        reader.read_exact(&mut buf).ok();
        body = String::from_utf8_lossy(&buf).to_string();
    }

    CapturedRequest {
        method,
        path,
        headers,
        body,
    }
}

/// 构造 JSON 响应
pub(super) fn json_response(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// 构造二进制响应（带自定义头）
pub(super) fn bin_response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "tok_test_123";

    #[test]
    fn get_me_sends_bearer_and_parses_response() {
        let srv = MockServer::start(|_, _| {
            json_response(
                200,
                r#"{"user":{"id":"u_1","name":"jaxhu1108","email":"a@b.c"},
                    "quota":{"used_bytes":22020096,"vault_count":3},
                    "limits":{"max_db_bytes":52428800,"max_keyfile_bytes":1048576,
                              "max_vaults":null,"max_versions_kept":10}}"#,
            )
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        let me = c.me().unwrap();

        assert_eq!(me.user.name, "jaxhu1108");
        assert_eq!(me.quota.vault_count, 3);
        assert_eq!(me.limits.max_db_bytes, Some(52428800));
        assert_eq!(me.limits.max_vaults, None);

        let reqs = srv.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "GET");
        assert_eq!(reqs[0].path, "/api/winpass/v1/me");
        assert_eq!(reqs[0].header("authorization"), Some("Bearer tok_test_123"));
    }

    #[test]
    fn unauthorized_maps_to_401_code() {
        let srv = MockServer::start(|_, _| {
            json_response(
                401,
                r#"{"error":{"code":"unauthenticated","message":"未登录 / token 失效"}}"#,
            )
        });
        let c = SyncClient::new(&srv.base_url(), "bad").unwrap();
        match c.me() {
            Err(ApiError::Server { status, code, .. }) => {
                assert_eq!(status, 401);
                assert_eq!(code, codes::UNAUTHENTICATED);
            }
            other => panic!("期望 401 错误，实际 {other:?}"),
        }
    }

    #[test]
    fn not_found_for_other_users_vault() {
        // 规范要求：越权一律 404 vault_not_found（不是 403）
        let srv = MockServer::start(|_, _| {
            json_response(
                404,
                r#"{"error":{"code":"vault_not_found","message":"库不存在、不属于当前用户、或已删除"}}"#,
            )
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        match c.get_vault("other-user-vault") {
            Err(ApiError::Server { status, code, .. }) => {
                assert_eq!(status, 404);
                assert_eq!(code, codes::VAULT_NOT_FOUND);
            }
            other => panic!("期望 404 vault_not_found，实际 {other:?}"),
        }
    }

    #[test]
    fn list_vaults_parses_and_sorts_by_updated_at() {
        let srv = MockServer::start(|_, _| {
            json_response(
                200,
                r#"{"vaults":[
                    {"id":"v2","name":"B","file_name":"b.kdbx","version":3,
                     "db":{"size":10,"sha256":"bb","updated_at":"2026-12-25T00:00:00Z"},
                     "keyfile":null,"device_name":"PC","created_at":"2026-12-20T00:00:00Z",
                     "updated_at":"2026-12-25T00:00:00Z"},
                    {"id":"v1","name":"A","file_name":"a.kdbx","version":1,
                     "db":{"size":10,"sha256":"aa","updated_at":"2026-12-24T00:00:00Z"},
                     "keyfile":null,"device_name":null,"created_at":"2026-12-20T00:00:00Z",
                     "updated_at":"2026-12-24T00:00:00Z"}]}"#,
            )
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        let vs = c.list_vaults(false).unwrap();
        assert_eq!(vs.len(), 2);
        assert_eq!(vs[0].id, "v2");
        assert_eq!(vs[1].id, "v1");
        assert!(vs[1].device_name.is_none());
    }

    #[test]
    fn include_deleted_query_param() {
        let srv = MockServer::start(|_, _| json_response(200, r#"{"vaults":[]}"#));
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        c.list_vaults(true).unwrap();
        assert_eq!(srv.requests()[0].path, "/api/winpass/v1/vaults?include_deleted=1");
    }

    #[test]
    fn download_content_reads_bytes_and_headers() {
        let payload = b"KDBX-BINARY-CONTENT";
        let sha = super::super::api::sha256_hex(payload);
        let srv = MockServer::start(move |_, _| {
            // 在闭包内重新计算，避免所有权问题
            let s = super::super::api::sha256_hex(payload);
            bin_response(
                200,
                &[
                    ("ETag", &format!("\"{s}\"")),
                    ("X-Vault-Version", "8"),
                    ("X-Content-Sha256", &s),
                ],
                payload,
            )
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        let (bytes, meta) = c.download_content("v1", None).unwrap();
        assert_eq!(bytes, payload);
        assert_eq!(meta.vault_version, Some(8));
        assert_eq!(meta.sha256.as_deref(), Some(sha.as_str()));
    }

    #[test]
    fn download_content_with_version_query() {
        let srv = MockServer::start(|_, _| bin_response(200, &[], b"x"));
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        c.download_content("v1", Some(5)).unwrap();
        assert_eq!(
            srv.requests()[0].path,
            "/api/winpass/v1/vaults/v1/content?version=5"
        );
    }

    #[test]
    fn create_vault_sends_multipart_with_idempotency_key() {
        let srv = MockServer::start(|_, _| {
            json_response(
                201,
                r#"{"vault":{"id":"v-new","name":"我的库","file_name":"a.kdbx","version":1,
                    "db":{"size":10,"sha256":"ab","updated_at":"2026-12-24T00:00:00Z"},
                    "keyfile":null,"device_name":"PC","created_at":"2026-12-24T00:00:00Z",
                    "updated_at":"2026-12-24T00:00:00Z"}}"#,
            )
        });

        // 造一个临时 KDBX 文件
        let dir = std::env::temp_dir().join("onepass-contract-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.kdbx");
        std::fs::write(&path, b"fake-kdbx-bytes").unwrap();

        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        let v = c
            .create_vault(
                "我的库",
                "a.kdbx",
                Some("PC"),
                &path,
                None,
                None,
                "idem-key-001",
            )
            .unwrap();
        assert_eq!(v.id, "v-new");
        assert_eq!(v.version, 1);

        let reqs = srv.requests();
        let r = &reqs[0];
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/api/winpass/v1/vaults");
        assert_eq!(r.header("idempotency-key"), Some("idem-key-001"));
        assert!(
            r.header("content-type").unwrap().starts_with("multipart/form-data"),
            "上传必须用 multipart/form-data"
        );
        // 表单字段
        assert!(r.form_has("name"));
        assert!(r.form_has("file_name"));
        assert!(r.form_has("device_name"));
        assert!(r.form_has("db"));
        // 文件字节应原样出现
        assert!(r.body.contains("fake-kdbx-bytes"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn create_revision_sends_base_version_and_keyfile_action() {
        let srv = MockServer::start(|_, _| {
            json_response(
                201,
                r#"{"vault":{"id":"v1","name":"库","file_name":"a.kdbx","version":8,
                    "db":{"size":10,"sha256":"ab","updated_at":"2026-12-24T00:00:00Z"},
                    "keyfile":null,"device_name":"PC","created_at":"2026-12-20T00:00:00Z",
                    "updated_at":"2026-12-24T00:00:00Z"}}"#,
            )
        });
        let dir = std::env::temp_dir().join("onepass-contract-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rev.kdbx");
        std::fs::write(&path, b"new-kdbx").unwrap();

        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        let v = c
            .create_revision(
                "v1",
                7,
                &path,
                KeyfileAction::Replace,
                Some(b"WPKF-ENVELOPE-BYTES"),
                Some("master"),
                Some("PC"),
                None,
                "idem-rev-001",
            )
            .unwrap();
        assert_eq!(v.version, 8);

        let reqs = srv.requests();
        let r = &reqs[0];
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/api/winpass/v1/vaults/v1/revisions");
        assert_eq!(r.header("idempotency-key"), Some("idem-rev-001"));
        assert!(r.form_has("base_version"));
        assert!(r.form_has("keyfile_action"));
        assert!(r.form_has("keyfile"));
        assert!(r.form_has("keyfile_scheme"));
        assert!(r.body.contains("new-kdbx"));
        assert!(r.body.contains("WPKF-ENVELOPE-BYTES"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn version_conflict_is_detected() {
        let srv = MockServer::start(|_, _| {
            json_response(
                409,
                r#"{"error":{"code":"version_conflict","message":"服务器当前版本为 8，客户端基于 7"},
                    "current":{"id":"v1","name":"库","file_name":"a.kdbx","version":8,
                    "db":{"size":10,"sha256":"ab","updated_at":"2026-12-24T00:00:00Z"},
                    "keyfile":null,"device_name":"PC","created_at":"2026-12-20T00:00:00Z",
                    "updated_at":"2026-12-24T00:00:00Z"}}"#,
            )
        });
        let dir = std::env::temp_dir().join("onepass-contract-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("conflict.kdbx");
        std::fs::write(&path, b"x").unwrap();

        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        let err = c
            .create_revision(
                "v1",
                7,
                &path,
                KeyfileAction::Keep,
                None,
                None,
                None,
                None,
                "idem-c-001",
            )
            .unwrap_err();
        match err {
            ApiError::Conflict { current, message } => {
                assert_eq!(current.version, 8, "409 响应应携带服务器当前版本");
                assert_eq!(current.id, "v1");
                assert!(message.contains("8"));
            }
            other => panic!("期望 409 version_conflict（带 current），实际 {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn conflict_without_current_falls_back_to_server_error() {
        let srv = MockServer::start(|_, _| {
            json_response(
                409,
                r#"{"error":{"code":"version_conflict","message":"服务器当前版本为 8"}}"#,
            )
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        match c.me() {
            Err(ApiError::Server { status, code, .. }) => {
                assert_eq!(status, 409);
                assert_eq!(code, codes::VERSION_CONFLICT);
            }
            other => panic!("期望退回 ApiError::Server，实际 {other:?}"),
        }
    }

    #[test]
    fn rate_limit_carries_retry_after() {
        let srv = MockServer::start(|_, _| {
            let mut resp = format!(
                "HTTP/1.1 429 X\r\nContent-Type: application/json\r\nRetry-After: 12\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                r#"{"error":{"code":"rate_limited","message":"触发限流"}}"#.len()
            )
            .into_bytes();
            resp.extend_from_slice(
                r#"{"error":{"code":"rate_limited","message":"触发限流"}}"#.as_bytes(),
            );
            resp
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        match c.me() {
            Err(ApiError::Server {
                status,
                code,
                retry_after,
                ..
            }) => {
                assert_eq!(status, 429);
                assert_eq!(code, codes::RATE_LIMITED);
                assert_eq!(retry_after, Some(12));
            }
            other => panic!("期望 429，实际 {other:?}"),
        }
    }

    #[test]
    fn delete_vault_returns_ok_on_204() {
        let srv = MockServer::start(|_, _| {
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec()
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        c.delete_vault("v1").unwrap();
        let reqs = srv.requests();
        assert_eq!(reqs[0].method, "DELETE");
        assert_eq!(reqs[0].path, "/api/winpass/v1/vaults/v1");
    }

    #[test]
    fn list_versions_sends_pagination_params() {
        let srv = MockServer::start(|_, _| {
            json_response(
                200,
                r#"{"versions":[{"version":8,
                    "db":{"size":10,"sha256":"ab","updated_at":"2026-12-24T00:00:00Z"},
                    "keyfile":null,"device_name":"PC","created_at":"2026-12-24T00:00:00Z"}]}"#,
            )
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        let vs = c.list_versions("v1", Some(20), Some(9)).unwrap();
        assert_eq!(vs.len(), 1);
        assert_eq!(vs[0].version, 8);
        assert_eq!(
            srv.requests()[0].path,
            "/api/winpass/v1/vaults/v1/versions?limit=20&before=9"
        );
    }

    #[test]
    fn restore_sends_version_and_base_version() {
        let srv = MockServer::start(|_, _| {
            json_response(
                201,
                r#"{"vault":{"id":"v1","name":"库","file_name":"a.kdbx","version":9,
                    "db":{"size":10,"sha256":"ab","updated_at":"2026-12-24T00:00:00Z"},
                    "keyfile":null,"device_name":"PC","created_at":"2026-12-20T00:00:00Z",
                    "updated_at":"2026-12-24T00:00:00Z"}}"#,
            )
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        let v = c.restore_version("v1", 5, 8, Some("PC")).unwrap();
        assert_eq!(v.version, 9);
        let r = &srv.requests()[0];
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/api/winpass/v1/vaults/v1/restore");
        assert!(r.body.contains("\"version\":5"));
        assert!(r.body.contains("\"base_version\":8"));
    }

    #[test]
    fn patch_vault_sends_json_body() {
        let srv = MockServer::start(|_, _| {
            json_response(
                200,
                r#"{"vault":{"id":"v1","name":"新名字","file_name":"a.kdbx","version":3,
                    "db":{"size":10,"sha256":"ab","updated_at":"2026-12-24T00:00:00Z"},
                    "keyfile":null,"device_name":"PC","created_at":"2026-12-20T00:00:00Z",
                    "updated_at":"2026-12-24T00:00:00Z"}}"#,
            )
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        let v = c.patch_vault("v1", Some("新名字"), None).unwrap();
        assert_eq!(v.name, "新名字");
        assert_eq!(v.version, 3, "改名不影响版本号");
        let r = &srv.requests()[0];
        assert_eq!(r.method, "PATCH");
        assert!(r.body.contains("新名字"));
    }

    #[test]
    fn non_json_error_body_still_maps_to_status_code() {
        let srv = MockServer::start(|_, _| {
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\nContent-Length: 5\r\nConnection: close\r\n\r\n<html>".to_vec()
        });
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        match c.me() {
            Err(ApiError::Server { status, .. }) => assert_eq!(status, 503),
            other => panic!("期望 503，实际 {other:?}"),
        }
    }

    #[test]
    fn server_count_matches_requests() {
        let srv = MockServer::start(|_, _| json_response(200, r#"{"user":{"id":"u","name":"n"},"quota":{"used_bytes":0,"vault_count":0},"limits":{}}"#));
        let c = SyncClient::new(&srv.base_url(), TOKEN).unwrap();
        c.me().unwrap();
        c.me().unwrap();
        assert_eq!(srv.count(), 2);
        assert_eq!(srv.requests().len(), 2);
    }
}
