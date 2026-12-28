//! 云同步模块
//!
//! - [`api`]：与后端交互的 HTTP 客户端与数据模型（对应 `docs/sync-api.openapi.yaml`）；
//! - [`engine`]：同步流程与条目级合并算法（对应 `docs/sync-api.md` §7）；
//! - 本模块：后台线程调度器，负责把同步任务串行化并把结果回传给 UI 主循环。

pub mod api;
pub mod engine;

#[cfg(test)]
mod contract_tests;

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use api::{ApiError, ApiResult, MeResponse, Revision, Vault};
use engine::{DownloadOutcome, SyncEngine, SyncEvent, SyncSettings, SyncState};

/// 后台线程向 UI 发送的消息
#[derive(Debug)]
pub enum SyncMessage {
    /// 同步事件（进度 / 结果 / 错误）
    Event(SyncEvent),
    /// 账号信息更新
    Account(MeResponse),
    /// 库列表更新
    Vaults(Vec<Vault>),
    /// 状态变化
    State(SyncState),
    /// 单个库元数据更新（改名 / 恢复 / 删除后恢复等）
    VaultUpdated(Vault),
    /// 单个库已删除（软删）——从列表移除并解除本地绑定
    VaultDeleted(String),
    /// 版本历史列表
    Versions {
        /// 库 ID
        vault_id: String,
        /// 版本快照（按版本倒序）
        versions: Vec<Revision>,
    },
    /// 一次性提示消息
    Notice(String),
}

/// 后台线程执行的命令
#[derive(Debug)]
pub enum SyncCommand {
    /// 拉取账号信息
    FetchAccount,
    /// 拉取库列表
    FetchVaults {
        /// 是否包含已软删除的库
        include_deleted: bool,
    },
    /// 首次上传（创建库）
    CreateVault {
        /// 库名
        name: String,
        /// 本地 KDBX 路径
        db_path: PathBuf,
        /// 原始密钥文件内容
        keyfile: Option<Vec<u8>>,
        /// 派生方案
        scheme: crate::envelope::Scheme,
        /// 主密码（纯密钥库为空）
        password: String,
        /// 同步口令（`passphrase` 方案使用）
        passphrase: String,
    },
    /// 上传新版本
    UploadRevision {
        /// 库 ID
        vault_id: String,
        /// 基线版本
        base_version: i64,
        /// 上次同步时远端内容的 sha256（用于区分「基线过旧」与「真冲突」）
        base_sha256: String,
        /// 本地 KDBX 路径
        db_path: PathBuf,
        /// 密钥文件操作
        action: api::KeyfileAction,
        /// 原始密钥文件内容
        keyfile: Option<Vec<u8>>,
        /// 本地密钥文件路径
        keyfile_path: Option<PathBuf>,
        /// 信封派生方案（`Replace` 时必填）
        scheme: Option<crate::envelope::Scheme>,
        /// 主密码（纯密钥库为空）
        password: String,
        /// 同步口令（`passphrase` 方案 / 纯密钥库使用）
        passphrase: String,
    },
    /// 下载远端版本并应用本地（合并 / 覆盖 / 新建）
    DownloadRemote {
        /// 库 ID
        vault_id: String,
        /// 本地目标路径（`None` = 只下载不落盘）
        target: Option<PathBuf>,
        /// 主密码（纯密钥库为空）
        password: String,
        /// 本地密钥文件路径（也是还原新密钥文件时的目标路径）
        keyfile_path: Option<PathBuf>,
        /// 是否解密并还原密钥文件
        with_keyfile: bool,
        /// 同步口令（解开 `passphrase` 方案信封）
        passphrase: String,
        /// 是否直接覆盖本地文件（恢复历史版本用；`false` = 条目级合并）
        overwrite: bool,
    },
    /// 修改库名 / 文件名（不动内容与版本号）
    PatchVault {
        /// 库 ID
        vault_id: String,
        /// 新名称
        name: Option<String>,
    },
    /// 删除库（软删）
    DeleteVault {
        /// 库 ID
        vault_id: String,
    },
    /// 取消软删
    UndeleteVault {
        /// 库 ID
        vault_id: String,
    },
    /// 拉取版本历史列表
    ListVersions {
        /// 库 ID
        vault_id: String,
        /// 每页数量
        limit: Option<u32>,
        /// 版本号游标（只返回 `< before`）
        before: Option<i64>,
    },
    /// 恢复到历史版本（服务端生成新版本，并同步覆盖本地）
    RestoreVersion {
        /// 库 ID
        vault_id: String,
        /// 要恢复到的历史版本号
        version: i64,
        /// 本地已知的当前版本号（乐观锁基线）
        base_version: i64,
        /// 本地 KDBX 路径
        db_path: PathBuf,
        /// 主密码
        password: String,
        /// 本地密钥文件路径
        keyfile_path: Option<PathBuf>,
        /// 是否还原密钥文件
        with_keyfile: bool,
        /// 同步口令
        passphrase: String,
    },
    /// 停止线程
    Shutdown,
}

/// 同步调度器
///
/// 持有后台线程的发送端；UI 主循环通过 [`SyncHandle::poll`] 取回消息。
pub struct SyncHandle {
    tx: Sender<SyncCommand>,
    rx: Receiver<SyncMessage>,
    state: Arc<Mutex<SyncState>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl SyncHandle {
    /// 启动后台同步线程
    pub fn start(settings: SyncSettings) -> Self {
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<SyncCommand>();
        let (msg_tx, msg_rx) = std::sync::mpsc::channel::<SyncMessage>();
        let state = Arc::new(Mutex::new(SyncState::Disabled));

        let state_for_thread = Arc::clone(&state);
        let worker = thread::Builder::new()
            .name("onepass-sync".into())
            .spawn(move || {
                let mut engine: Option<SyncEngine> = match SyncEngine::new(settings) {
                    Ok(e) => Some(e),
                    Err(e) => {
                        let _ = msg_tx.send(SyncMessage::Event(SyncEvent::Failed {
                            message: e.to_string(),
                            retryable: false,
                        }));
                        None
                    }
                };

                while let Ok(cmd) = cmd_rx.recv() {
                    if matches!(cmd, SyncCommand::Shutdown) {
                        break;
                    }
                    let Some(engine_ref) = engine.as_mut() else {
                        let _ = msg_tx.send(SyncMessage::Event(SyncEvent::Failed {
                            message: "同步引擎未初始化，请检查服务器地址与令牌".into(),
                            retryable: false,
                        }));
                        continue;
                    };

                    set_state(
                        &state_for_thread,
                        SyncState::Busy("处理中".into()),
                        &msg_tx,
                    );
                    handle_command(engine_ref, cmd, &msg_tx);
                    let cur = state_for_thread.lock().unwrap().clone();
                    if !cur.is_busy() {
                        set_state(&state_for_thread, SyncState::Idle, &msg_tx);
                    }
                }
            })
            .expect("无法启动同步线程");

        Self {
            tx: cmd_tx,
            rx: msg_rx,
            state,
            worker: Some(worker),
        }
    }

    /// 投递一个命令（不阻塞）
    pub fn send(&self, cmd: SyncCommand) {
        let _ = self.tx.send(cmd);
    }

    /// 取回待处理的消息（非阻塞）
    pub fn poll(&self) -> Vec<SyncMessage> {
        let mut out = Vec::new();
        while let Ok(msg) = self.rx.try_recv() {
            out.push(msg);
        }
        out
    }

    /// 当前同步状态
    pub fn state(&self) -> SyncState {
        self.state.lock().map(|s| s.clone()).unwrap_or(SyncState::Disabled)
    }

    /// 标记状态（供 UI 侧直接更新，例如手动置为 Failed）
    pub fn set_state(&self, s: SyncState) {
        if let Ok(mut g) = self.state.lock() {
            *g = s;
        }
    }
}

impl Drop for SyncHandle {
    fn drop(&mut self) {
        let _ = self.tx.send(SyncCommand::Shutdown);
        // 不 join：worker 可能正阻塞在网络请求上（默认超时 120s），等待会冻结界面线程。
        // 发出 Shutdown 后让它在中止当前命令或下一次 recv 时自行退出。
        drop(self.worker.take());
    }
}

/// 更新共享状态并广播
fn set_state(state: &Arc<Mutex<SyncState>>, s: SyncState, tx: &Sender<SyncMessage>) {
    if let Ok(mut g) = state.lock() {
        *g = s.clone();
    }
    let _ = tx.send(SyncMessage::State(s));
}

/// 构造一个最小 Vault（只需 id / version 作为上传基线与快照）
fn stub_vault(vault_id: &str, version: i64) -> Vault {
    Vault {
        id: vault_id.to_string(),
        name: String::new(),
        file_name: String::new(),
        version,
        db: api::BlobInfo {
            size: 0,
            sha256: String::new(),
            updated_at: String::new(),
        },
        keyfile: None,
        device_name: None,
        created_at: String::new(),
        updated_at: String::new(),
        deleted_at: None,
    }
}

/// 发送「同步成功」事件
fn emit_synced(
    tx: &Sender<SyncMessage>,
    vault: Vault,
    changed: bool,
    db_path: Option<PathBuf>,
    message: impl Into<String>,
) {
    let _ = tx.send(SyncMessage::Event(SyncEvent::Synced {
        vault,
        changed,
        db_path,
        message: message.into(),
    }));
}

/// 发送「冲突」事件
fn emit_conflict(
    tx: &Sender<SyncMessage>,
    vault_id: &str,
    remote_version: i64,
    merged: bool,
    message: String,
    conflict_copy: Option<PathBuf>,
) {
    let _ = tx.send(SyncMessage::Event(SyncEvent::Conflict {
        vault_id: vault_id.to_string(),
        remote_version,
        merged,
        message,
        conflict_copy,
    }));
}

/// 发送「本地文件已改写，需要重新载入」事件
fn emit_reloaded(
    tx: &Sender<SyncMessage>,
    vault_id: &str,
    db_path: PathBuf,
    keyfile_path: Option<PathBuf>,
    message: String,
) {
    let _ = tx.send(SyncMessage::Event(SyncEvent::Reloaded {
        vault_id: vault_id.to_string(),
        db_path,
        keyfile_path,
        message,
    }));
}

/// 处理一条命令
fn handle_command(engine: &mut SyncEngine, cmd: SyncCommand, tx: &Sender<SyncMessage>) {
    match cmd {
        SyncCommand::FetchAccount => {
            let _ = tx.send(SyncMessage::Event(SyncEvent::Busy {
                stage: "获取账号信息".into(),
            }));
            match engine.fetch_account() {
                Ok(me) => {
                    let _ = tx.send(SyncMessage::Account(me));
                    let _ = tx.send(SyncMessage::Event(SyncEvent::Idle));
                }
                Err(e) => send_error(tx, e),
            }
        }
        SyncCommand::FetchVaults { include_deleted } => {
            let _ = tx.send(SyncMessage::Event(SyncEvent::Busy {
                stage: "获取密码库列表".into(),
            }));
            match engine.fetch_vaults(include_deleted) {
                Ok(vs) => {
                    let _ = tx.send(SyncMessage::Vaults(vs));
                    let _ = tx.send(SyncMessage::Event(SyncEvent::Idle));
                }
                Err(e) => send_error(tx, e),
            }
        }
        SyncCommand::CreateVault {
            name,
            db_path,
            keyfile,
            scheme,
            password,
            passphrase,
        } => {
            let _ = tx.send(SyncMessage::Event(SyncEvent::Busy {
                stage: "创建密码库并上传".into(),
            }));
            match engine.create_vault(
                &name,
                &db_path,
                keyfile.as_deref(),
                scheme,
                &password,
                &passphrase,
            ) {
                Ok(v) => {
                    emit_synced(
                        tx,
                        v,
                        true,
                        Some(db_path),
                        "已创建并上传密码库",
                    );
                }
                Err(e) => send_error(tx, e),
            }
        }
        SyncCommand::UploadRevision {
            vault_id,
            base_version,
            base_sha256,
            db_path,
            action,
            keyfile,
            keyfile_path,
            scheme,
            password,
            passphrase,
        } => {
            let _ = tx.send(SyncMessage::Event(SyncEvent::Busy {
                stage: "上传新版本".into(),
            }));

            let first = engine.upload_revision(
                &stub_vault(&vault_id, base_version),
                &db_path,
                keyfile.as_deref(),
                scheme,
                &password,
                &passphrase,
                action,
            );
            match first {
                Ok(v) => {
                    let msg = format!("已上传新版本 v{}", v.version);
                    emit_synced(tx, v, true, Some(db_path), msg);
                }
                Err(ApiError::Conflict { current, .. }) => {
                    // 409：用响应里的 current（服务器当前库对象）判断是基线过旧还是真冲突
                    let baseline_stale = !base_sha256.is_empty()
                        && current.db.sha256.eq_ignore_ascii_case(&base_sha256);
                    if baseline_stale {
                        // 服务器内容就是上次同步的内容，只是本地版本号过旧：用 current.version 重试
                        match engine.upload_revision(
                            &stub_vault(&vault_id, current.version),
                            &db_path,
                            keyfile.as_deref(),
                            scheme,
                            &password,
                            &passphrase,
                            action,
                        ) {
                            Ok(v) => {
                                let msg = format!(
                                    "已上传新版本 v{}（本地基线过旧，已自动对齐服务器 v{}）",
                                    v.version, current.version
                                );
                                emit_synced(tx, v, true, Some(db_path), msg);
                            }
                            Err(ApiError::Conflict { current: cur2, .. }) => emit_conflict(
                                tx,
                                &vault_id,
                                cur2.version,
                                false,
                                "服务器又出现了更新版本，请先拉取远端合并后再上传".into(),
                                None,
                            ),
                            Err(e) => send_error(tx, e),
                        }
                    } else {
                        // 真冲突（两边都变）：先下载远端并条目级合并，再以远端版本为基线上传
                        let merged = engine.download_remote(
                            &vault_id,
                            Some(&db_path),
                            &password,
                            keyfile_path.as_deref(),
                            true,
                            &passphrase,
                            false,
                        );
                        match merged {
                            Ok(DownloadOutcome::Applied {
                                vault: merged_vault,
                                db_path: merged_path,
                                needs_reload,
                                merged: did_merge,
                                added,
                                conflicts,
                                moved,
                                removed,
                                keyfile_path: kf_restored,
                                message,
                            }) => {
                                if needs_reload {
                                    emit_reloaded(
                                        tx,
                                        &vault_id,
                                        merged_path.clone(),
                                        kf_restored.clone(),
                                        message.clone(),
                                    );
                                }
                                // 本地文件已与远端字节完全一致（409 只是因为本地基线版本号过旧）：
                                // 再上传只会多出一个内容相同的新版本，直接把基线对齐到远端即可
                                let already_same = !did_merge
                                    && std::fs::read(&merged_path)
                                        .map(|b| {
                                            api::sha256_hex(&b)
                                                .eq_ignore_ascii_case(&merged_vault.db.sha256)
                                        })
                                        .unwrap_or(false);
                                if already_same {
                                    let msg = format!(
                                        "本地已与远端 v{} 一致，已对齐基线（无需上传）",
                                        merged_vault.version
                                    );
                                    emit_synced(tx, merged_vault, false, Some(merged_path), msg);
                                    return;
                                }
                                // 合并后本地密钥文件可能已被远端更换，重新读取
                                let kf_now_path = kf_restored.clone().or_else(|| keyfile_path.clone());
                                let kf_now = kf_now_path
                                    .as_ref()
                                    .and_then(|p| std::fs::read(p).ok());
                                let (retry_action, retry_scheme) =
                                    match (&kf_now, merged_vault.keyfile.is_some()) {
                                        (Some(_), false) => (
                                            api::KeyfileAction::Replace,
                                            engine::keyfile_scheme_for(true, !password.is_empty()),
                                        ),
                                        (None, true) => (api::KeyfileAction::Remove, None),
                                        _ => (api::KeyfileAction::Keep, None),
                                    };
                                let base = merged_vault.version;
                                match engine.upload_revision(
                                    &stub_vault(&vault_id, base),
                                    &db_path,
                                    kf_now.as_deref(),
                                    retry_scheme,
                                    &password,
                                    &passphrase,
                                    retry_action,
                                ) {
                                    Ok(v) => {
                                        let head = if did_merge { "合并" } else { "本地已一致" };
                                        let msg = format!(
                                            "已合并远端 v{} 并上传为 v{}（{head}：{}）",
                                            current.version,
                                            v.version,
                                            engine::merge_summary(added, conflicts, moved, removed),
                                        );
                                        emit_synced(tx, v, true, Some(db_path), msg);
                                    }
                                    Err(ApiError::Conflict { current: cur2, .. }) => emit_conflict(
                                        tx,
                                        &vault_id,
                                        cur2.version,
                                        false,
                                        "合并后再次发生冲突，请先拉取远端合并后再上传".into(),
                                        None,
                                    ),
                                    Err(e) => send_error(tx, e),
                                }
                            }
                            Ok(DownloadOutcome::ConflictCopy {
                                vault: v,
                                copy_path,
                                message,
                            }) => emit_conflict(
                                tx,
                                &vault_id,
                                v.version,
                                false,
                                message,
                                Some(copy_path),
                            ),
                            Err(e) => send_error(tx, e),
                        }
                    }
                }
                Err(e) => send_error(tx, e),
            }
        }
        SyncCommand::DownloadRemote {
            vault_id,
            target,
            password,
            keyfile_path,
            with_keyfile,
            passphrase,
            overwrite,
        } => {
            let _ = tx.send(SyncMessage::Event(SyncEvent::Busy {
                stage: "下载远端版本".into(),
            }));
            match engine.download_remote(
                &vault_id,
                target.as_deref(),
                &password,
                keyfile_path.as_deref(),
                with_keyfile,
                &passphrase,
                overwrite,
            ) {
                Ok(DownloadOutcome::Applied {
                    vault,
                    db_path,
                    needs_reload,
                    keyfile_path: kf,
                    message,
                    ..
                }) => {
                    let recorded_path = if db_path.as_os_str().is_empty() {
                        target.clone()
                    } else {
                        Some(db_path.clone())
                    };
                    emit_synced(tx, vault, needs_reload, recorded_path, message.clone());
                    if needs_reload && !db_path.as_os_str().is_empty() {
                        emit_reloaded(tx, &vault_id, db_path, kf, message);
                    }
                }
                Ok(DownloadOutcome::ConflictCopy {
                    vault,
                    copy_path,
                    message,
                }) => emit_conflict(tx, &vault_id, vault.version, false, message, Some(copy_path)),
                Err(e) => send_error(tx, e),
            }
        }
        SyncCommand::PatchVault { vault_id, name } => {
            match engine.patch_vault(&vault_id, name.as_deref(), None) {
                Ok(v) => {
                    let _ = tx.send(SyncMessage::VaultUpdated(v));
                    let _ = tx.send(SyncMessage::Notice("已更新云端库设置".into()));
                }
                Err(e) => send_error(tx, e),
            }
        }
        SyncCommand::DeleteVault { vault_id } => {
            match engine.delete_vault(&vault_id) {
                Ok(()) => {
                    let _ = tx.send(SyncMessage::VaultDeleted(vault_id));
                    let _ = tx.send(SyncMessage::Notice("已删除云端库（30 天内可在回收站恢复）".into()));
                }
                Err(e) => send_error(tx, e),
            }
        }
        SyncCommand::UndeleteVault { vault_id } => {
            match engine.undelete_vault(&vault_id) {
                Ok(v) => {
                    let _ = tx.send(SyncMessage::VaultUpdated(v));
                    let _ = tx.send(SyncMessage::Notice("已从回收站恢复云端库".into()));
                }
                Err(e) => send_error(tx, e),
            }
        }
        SyncCommand::ListVersions {
            vault_id,
            limit,
            before,
        } => {
            match engine.list_versions(&vault_id, limit, before) {
                Ok(versions) => {
                    let _ = tx.send(SyncMessage::Versions { vault_id, versions });
                }
                Err(e) => send_error(tx, e),
            }
        }
        SyncCommand::RestoreVersion {
            vault_id,
            version,
            base_version,
            db_path,
            password,
            keyfile_path,
            with_keyfile,
            passphrase,
        } => {
            let _ = tx.send(SyncMessage::Event(SyncEvent::Busy {
                stage: "恢复到历史版本".into(),
            }));
            match engine.restore_version(&vault_id, version, base_version) {
                Ok(v) => {
                    let new_version = v.version;
                    let _ = tx.send(SyncMessage::VaultUpdated(v));
                    match engine.download_remote(
                        &vault_id,
                        Some(&db_path),
                        &password,
                        keyfile_path.as_deref(),
                        with_keyfile,
                        &passphrase,
                        true,
                    ) {
                        Ok(DownloadOutcome::Applied {
                            vault,
                            db_path,
                            needs_reload,
                            keyfile_path: kf,
                            message,
                            ..
                        }) => {
                            let msg = format!(
                                "已恢复到 v{version}（服务端生成 v{new_version}）；{message}"
                            );
                            emit_synced(tx, vault, true, Some(db_path.clone()), msg.clone());
                            if needs_reload {
                                emit_reloaded(tx, &vault_id, db_path, kf, message);
                            }
                        }
                        Ok(DownloadOutcome::ConflictCopy { message, .. }) => {
                            send_error(tx, ApiError::Other(message));
                        }
                        Err(e) => send_error(tx, e),
                    }
                }
                Err(ApiError::Conflict { current, .. }) => emit_conflict(
                    tx,
                    &vault_id,
                    current.version,
                    false,
                    "服务器已有更新版本，请刷新版本列表后再恢复".into(),
                    None,
                ),
                Err(e) => send_error(tx, e),
            }
        }
        SyncCommand::Shutdown => {}
    }
}

/// 把错误转成事件
fn send_error(tx: &Sender<SyncMessage>, e: ApiError) {
    let retryable = match &e {
        ApiError::Network(_) | ApiError::Timeout => true,
        ApiError::Server { status, .. } => *status == 429 || *status >= 500,
        _ => false,
    };
    let _ = tx.send(SyncMessage::Event(SyncEvent::Failed {
        message: e.to_string(),
        retryable,
    }));
}

/// 结果类型别名（便于外部引用）
pub type SyncResult<T> = ApiResult<T>;


#[cfg(test)]
mod flow_tests {
    //! 同步流程集成测试：用本地 mock 服务器验证 409 重试 / 冲突合并 / 下载合并 / 创建库事件。
    use super::*;
    use super::contract_tests::{bin_response, json_response, MockServer};
    use std::sync::mpsc;

    const TOKEN: &str = "tok_flow";

    fn engine_for(url: &str) -> SyncEngine {
        SyncEngine::new(SyncSettings {
            base_url: url.to_string(),
            token: TOKEN.to_string(),
            enabled: true,
            device_name: "PC".into(),
            baselines: Default::default(),
        })
        .unwrap()
    }

    fn vault_json(version: i64, sha: &str, size: usize) -> String {
        format!(
            r#"{{"id":"v1","name":"流程测试库","file_name":"flow.kdbx","version":{version},"db":{{"size":{size},"sha256":"{sha}","updated_at":"2026-12-24T00:00:00Z"}},"keyfile":null,"device_name":"PC","created_at":"2026-12-20T00:00:00Z","updated_at":"2026-12-24T00:00:00Z"}}"#
        )
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "onepass-flow-{tag}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_kdbx(path: &std::path::Path, titles: &[&str]) {
        let mut db = crate::kdbx::new_database("流程测试库");
        let root = db.root().id();
        for t in titles {
            let Some(mut g) = db.group_mut(root) else {
                continue;
            };
            let mut e = g.add_entry();
            e.set(
                keepass::db::fields::TITLE,
                keepass::db::Value::unprotected(*t),
            );
            e.set(
                keepass::db::fields::USERNAME,
                keepass::db::Value::unprotected("user"),
            );
            e.set(
                keepass::db::fields::PASSWORD,
                keepass::db::Value::protected("pass"),
            );
        }
        crate::kdbx::save_database(&mut db, path, "pw", None).unwrap();
    }

    fn collect(rx: &mpsc::Receiver<SyncMessage>) -> Vec<SyncMessage> {
        rx.try_iter().collect()
    }

    fn find_synced(msgs: &[SyncMessage]) -> Option<&Vault> {
        msgs.iter().find_map(|m| match m {
            SyncMessage::Event(SyncEvent::Synced { vault, .. }) => Some(vault),
            _ => None,
        })
    }

    fn has_reloaded(msgs: &[SyncMessage]) -> bool {
        msgs.iter()
            .any(|m| matches!(m, SyncMessage::Event(SyncEvent::Reloaded { .. })))
    }

    #[test]
    fn upload_conflict_with_stale_baseline_retries_using_current_version() {
        let baseline_sha = "a".repeat(64);
        let srv_sha = baseline_sha.clone();
        let srv = MockServer::start(move |idx, _| match idx {
            0 => {
                let body = format!(
                    r#"{{"error":{{"code":"version_conflict","message":"服务器当前版本为 8"}},"current":{}}}"#,
                    vault_json(8, &srv_sha, 10)
                );
                json_response(409, &body)
            }
            _ => {
                let body = format!(
                    r#"{{"vault":{}}}"#,
                    vault_json(9, &"b".repeat(64), 10)
                );
                json_response(201, &body)
            }
        });
        let dir = temp_dir("stale");
        let db_path = dir.join("flow.kdbx");
        std::fs::write(&db_path, b"db-bytes").unwrap();

        let mut engine = engine_for(&srv.base_url());
        let (tx, rx) = mpsc::channel();
        handle_command(
            &mut engine,
            SyncCommand::UploadRevision {
                vault_id: "v1".into(),
                base_version: 7,
                base_sha256: baseline_sha,
                db_path: db_path.clone(),
                action: api::KeyfileAction::Keep,
                keyfile: None,
                keyfile_path: None,
                scheme: None,
                password: "pw".into(),
                passphrase: String::new(),
            },
            &tx,
        );

        // 服务器当前内容与本地基线一致 → 只是基线过旧，应自动以 current.version 重试并成功
        let reqs = srv.requests();
        assert_eq!(reqs.len(), 2, "应重试一次，共两次上传请求");
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[1].path, "/api/winpass/v1/vaults/v1/revisions");
        assert!(
            reqs[1].body.contains("name=\"base_version\"")
                && reqs[1].body.contains("\r\n\r\n8\r\n"),
            "第二次上传的 base_version 应为服务器当前版本 8"
        );

        let msgs = collect(&rx);
        let synced = find_synced(&msgs).expect("应收到 Synced 事件");
        assert_eq!(synced.version, 9);
        assert!(msgs.iter().all(|m| !matches!(m, SyncMessage::Event(SyncEvent::Conflict { .. }))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upload_conflict_merges_remote_then_uploads() {
        let dir = temp_dir("trueconflict");
        let local_path = dir.join("flow.kdbx");
        let remote_path = dir.join("remote.kdbx");
        make_kdbx(&local_path, &["本地条目"]);
        make_kdbx(&remote_path, &["远端条目"]);
        let remote_bytes = std::fs::read(&remote_path).unwrap();
        let remote_sha = api::sha256_hex(&remote_bytes);
        let remote_len = remote_bytes.len();

        let srv_bytes = remote_bytes.clone();
        let srv_sha = remote_sha.clone();
        let srv = MockServer::start(move |idx, _| match idx {
            0 => {
                let body = format!(
                    r#"{{"error":{{"code":"version_conflict","message":"服务器当前版本为 5"}},"current":{}}}"#,
                    vault_json(5, &srv_sha, remote_len)
                );
                json_response(409, &body)
            }
            1 => json_response(
                200,
                &format!(r#"{{"vault":{}}}"#, vault_json(5, &srv_sha, remote_len)),
            ),
            2 => bin_response(
                200,
                &[
                    ("X-Vault-Version", "5"),
                    ("X-Content-Sha256", srv_sha.as_str()),
                ],
                &srv_bytes,
            ),
            _ => json_response(
                201,
                &format!(
                    r#"{{"vault":{}}}"#,
                    vault_json(6, &"c".repeat(64), 20)
                ),
            ),
        });
        let mut engine = engine_for(&srv.base_url());
        let (tx, rx) = mpsc::channel();
        handle_command(
            &mut engine,
            SyncCommand::UploadRevision {
                vault_id: "v1".into(),
                base_version: 2,
                base_sha256: "0".repeat(64),
                db_path: local_path.clone(),
                action: api::KeyfileAction::Keep,
                keyfile: None,
                keyfile_path: None,
                scheme: None,
                password: "pw".into(),
                passphrase: String::new(),
            },
            &tx,
        );

        let msgs = collect(&rx);
        assert!(has_reloaded(&msgs), "合并后应通知界面重新载入：{msgs:?}");
        let synced = find_synced(&msgs).expect("合并后应上传成功");
        assert_eq!(synced.version, 6);

        // 本地文件已被条目级合并：两侧条目都在
        let merged = crate::kdbx::open_database(&local_path, "pw", None).unwrap();
        let titles: Vec<String> = merged
            .iter_all_entries()
            .filter_map(|e| e.get_title().map(|s| s.to_string()))
            .collect();
        assert!(titles.contains(&"本地条目".to_string()));
        assert!(titles.contains(&"远端条目".to_string()));

        let reqs = srv.requests();
        assert_eq!(reqs.len(), 4, "409 → GET 库 → GET 内容 → 上传合并结果");
        assert_eq!(reqs[0].path, "/api/winpass/v1/vaults/v1/revisions");
        assert_eq!(reqs[1].path, "/api/winpass/v1/vaults/v1");
        assert_eq!(reqs[2].path, "/api/winpass/v1/vaults/v1/content");
        assert_eq!(reqs[3].path, "/api/winpass/v1/vaults/v1/revisions");
        assert!(
            reqs[3].body.contains("\r\n\r\n5\r\n"),
            "合并后应以服务器版本 5 为基线上传"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_remote_merges_into_open_database() {
        let dir = temp_dir("download");
        let local_path = dir.join("flow.kdbx");
        let remote_path = dir.join("remote.kdbx");
        make_kdbx(&local_path, &["本地条目"]);
        make_kdbx(&remote_path, &["远端条目"]);
        let remote_bytes = std::fs::read(&remote_path).unwrap();
        let remote_sha = api::sha256_hex(&remote_bytes);
        let remote_len = remote_bytes.len();

        let srv_bytes = remote_bytes.clone();
        let srv_sha = remote_sha.clone();
        let srv = MockServer::start(move |idx, _| match idx {
            0 => json_response(
                200,
                &format!(r#"{{"vault":{}}}"#, vault_json(5, &srv_sha, remote_len)),
            ),
            _ => bin_response(
                200,
                &[
                    ("X-Vault-Version", "5"),
                    ("X-Content-Sha256", srv_sha.as_str()),
                ],
                &srv_bytes,
            ),
        });
        let mut engine = engine_for(&srv.base_url());
        let (tx, rx) = mpsc::channel();
        handle_command(
            &mut engine,
            SyncCommand::DownloadRemote {
                vault_id: "v1".into(),
                target: Some(local_path.clone()),
                password: "pw".into(),
                keyfile_path: None,
                with_keyfile: true,
                passphrase: String::new(),
                overwrite: false,
            },
            &tx,
        );

        let msgs = collect(&rx);
        assert!(has_reloaded(&msgs), "应通知界面重载：{msgs:?}");
        let synced = find_synced(&msgs).expect("应收到 Synced");
        assert_eq!(synced.version, 5);
        // 基线记录在事件携带的本地文件路径上
        if let Some(SyncMessage::Event(SyncEvent::Synced { db_path, .. })) = msgs
            .iter()
            .find(|m| matches!(m, SyncMessage::Event(SyncEvent::Synced { .. })))
        {
            assert_eq!(db_path.as_deref(), Some(local_path.as_path()));
        }

        let merged = crate::kdbx::open_database(&local_path, "pw", None).unwrap();
        let titles: Vec<String> = merged
            .iter_all_entries()
            .filter_map(|e| e.get_title().map(|s| s.to_string()))
            .collect();
        assert!(titles.contains(&"本地条目".to_string()));
        assert!(titles.contains(&"远端条目".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_remote_writes_conflict_copy_on_merge_failure() {
        let dir = temp_dir("dlconflict");
        let local_path = dir.join("flow.kdbx");
        std::fs::write(&local_path, b"broken-local-db").unwrap();
        let remote_path = dir.join("remote.kdbx");
        make_kdbx(&remote_path, &["远端条目"]);
        let remote_bytes = std::fs::read(&remote_path).unwrap();
        let remote_sha = api::sha256_hex(&remote_bytes);
        let remote_len = remote_bytes.len();

        let srv_bytes = remote_bytes.clone();
        let srv_sha = remote_sha.clone();
        let srv = MockServer::start(move |idx, _| match idx {
            0 => json_response(
                200,
                &format!(r#"{{"vault":{}}}"#, vault_json(7, &srv_sha, remote_len)),
            ),
            _ => bin_response(
                200,
                &[
                    ("X-Vault-Version", "7"),
                    ("X-Content-Sha256", srv_sha.as_str()),
                ],
                &srv_bytes,
            ),
        });
        let mut engine = engine_for(&srv.base_url());
        let (tx, rx) = mpsc::channel();
        handle_command(
            &mut engine,
            SyncCommand::DownloadRemote {
                vault_id: "v1".into(),
                target: Some(local_path.clone()),
                password: "pw".into(),
                keyfile_path: None,
                with_keyfile: true,
                passphrase: String::new(),
                overwrite: false,
            },
            &tx,
        );

        let msgs = collect(&rx);
        let conflict = msgs.iter().find_map(|m| match m {
            SyncMessage::Event(SyncEvent::Conflict {
                remote_version,
                conflict_copy,
                ..
            }) => Some((*remote_version, conflict_copy.clone())),
            _ => None,
        });
        let (ver, copy) = conflict.expect("应收到 Conflict 事件");
        assert_eq!(ver, 7);
        let copy = copy.expect("应携带冲突副本路径");
        assert!(copy.exists());
        assert_eq!(std::fs::read(&copy).unwrap(), remote_bytes);
        // 本地文件保持不动
        assert_eq!(std::fs::read(&local_path).unwrap(), b"broken-local-db");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_vault_event_carries_vault_and_local_path_for_binding() {
        let dir = temp_dir("create");
        let db_path = dir.join("flow.kdbx");
        make_kdbx(&db_path, &["条目"]);
        let srv = MockServer::start(move |_, _| {
            json_response(
                201,
                &format!(
                    r#"{{"vault":{}}}"#,
                    vault_json(1, &"d".repeat(64), 123)
                ),
            )
        });
        let mut engine = engine_for(&srv.base_url());
        let (tx, rx) = mpsc::channel();
        handle_command(
            &mut engine,
            SyncCommand::CreateVault {
                name: "新库".into(),
                db_path: db_path.clone(),
                keyfile: None,
                scheme: crate::envelope::Scheme::Master,
                password: "pw".into(),
                passphrase: String::new(),
            },
            &tx,
        );
        let msgs = collect(&rx);
        let synced = msgs.iter().find_map(|m| match m {
            SyncMessage::Event(SyncEvent::Synced {
                vault, db_path: p, ..
            }) => Some((vault.clone(), p.clone())),
            _ => None,
        });
        let (vault, path) = synced.expect("应收到 Synced");
        assert_eq!(vault.id, "v1", "Synced 携带服务端返回的 vault.id，界面据此直接绑定");
        assert_eq!(vault.version, 1);
        assert_eq!(path.as_deref(), Some(db_path.as_path()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
