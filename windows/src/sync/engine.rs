//! 云同步引擎
//!
//! 实现 `docs/sync-api.md` §7 的同步流程：
//!
//! - **首次上传**：`POST /vaults` 创建库并上传首个版本；
//! - **新设备拉取**：`GET /vaults` → 下载信封与 KDBX → 校验 sha256 → 解锁；
//! - **日常增量**：远端未变本地变 → 上传新版本；远端变本地未变 → 下载；
//! - **两边都变**：下载远端 → 按 UUID 条目级合并（冲突字段取最近修改时间）→ 以远端版本号为基线上传；
//! - **合并失败**：保留本地文件不动，把远端另存为冲突副本提示用户。
//!
//! 引擎本身不碰 UI：所有网络与磁盘操作在后台线程完成，
//! 通过 [`SyncEvent`] 消息把结果回传给主循环。

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use keepass::db::{CustomDataItem, Database, EntryId, GroupId};

use super::api::{
    self, ApiError, ApiResult, BlobInfo, KeyfileAction, MeResponse, Revision, SyncClient, Vault,
};
use crate::envelope::{self, Scheme};
use crate::kdbx;

/// 同步事件（后台线程 → UI 主循环）
#[derive(Debug)]
pub enum SyncEvent {
    /// 正在执行某个阶段
    Busy {
        /// 阶段描述
        stage: String,
    },
    /// 账号与配额信息
    Account(MeResponse),
    /// 库列表
    Vaults(Vec<Vault>),
    /// 同步成功
    Synced {
        /// 同步后的库对象（id / version / db.sha256 / keyfile）
        vault: Vault,
        /// 是否发生了内容变化
        changed: bool,
        /// 对应的本地文件路径（用于更新绑定与基线；`None` 表示当前打开的数据库）
        db_path: Option<PathBuf>,
        /// 提示信息
        message: String,
    },
    /// 本地数据库文件已被同步流程改写（下载合并 / 覆盖恢复），界面需要重新载入
    Reloaded {
        /// 库 ID
        vault_id: String,
        /// 被改写的本地文件
        db_path: PathBuf,
        /// 新还原 / 变更的密钥文件路径
        keyfile_path: Option<PathBuf>,
        /// 提示信息
        message: String,
    },
    /// 需要上传（本地有未同步的修改）
    NeedsUpload {
        /// 库 ID
        vault_id: String,
        /// 提示
        message: String,
    },
    /// 冲突：本地与远端都变了，已尝试合并
    Conflict {
        /// 库 ID
        vault_id: String,
        /// 远端当前版本
        remote_version: i64,
        /// 合并后需要上传（true）或仅需用户处理（false）
        merged: bool,
        /// 说明
        message: String,
        /// 合并冲突的远端副本路径（合并失败时）
        conflict_copy: Option<PathBuf>,
    },
    /// 出错
    Failed {
        /// 错误描述
        message: String,
        /// 是否可重试
        retryable: bool,
    },
    /// 已完成（空闲）
    Idle,
}

/// 同步状态
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncState {
    /// 未启用
    Disabled,
    /// 空闲
    Idle,
    /// 正在同步
    Busy(String),
    /// 上次同步成功
    Synced {
        /// 版本号
        version: i64,
        /// 同步时刻（UNIX 秒）
        at: u64,
    },
    /// 上次同步失败
    Failed(String),
}

impl SyncState {
    /// 状态的中文描述
    pub fn label(&self) -> String {
        match self {
            SyncState::Disabled => "未启用".into(),
            SyncState::Idle => "空闲".into(),
            SyncState::Busy(s) => format!("同步中：{s}"),
            SyncState::Synced { version, .. } => format!("已同步（v{version}）"),
            SyncState::Failed(e) => format!("失败：{e}"),
        }
    }

    /// 是否正在同步
    pub fn is_busy(&self) -> bool {
        matches!(self, SyncState::Busy(_))
    }
}

/// 单个库的本地同步基线
#[derive(Debug, Clone)]
pub struct VaultBaseline {
    /// 库 ID
    pub vault_id: String,
    /// 本地已同步到的版本号
    pub last_synced_version: i64,
    /// 本地已同步版本的 sha256（用于区分「仅基线过旧」与「真冲突」）
    pub last_synced_sha256: String,
    /// 远端版本对应的密钥文件信封 sha256（用于判断密钥文件是否被换过）
    #[allow(dead_code)]
    pub last_synced_keyfile_sha256: Option<String>,
}

/// 同步配置
#[derive(Debug, Clone)]
pub struct SyncSettings {
    /// 后端根地址
    pub base_url: String,
    /// 访问令牌
    pub token: String,
    /// 是否启用同步
    pub enabled: bool,
    /// 设备名（上报给服务端，仅展示）
    pub device_name: String,
    /// 本地基线表：库 ID → 基线
    pub baselines: HashMap<String, VaultBaseline>,
}

impl Default for SyncSettings {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            token: String::new(),
            enabled: false,
            device_name: default_device_name(),
            baselines: HashMap::new(),
        }
    }
}

/// 取本机名作为默认设备名
fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "PC".to_string())
}

/// 根据「是否有密钥文件」与「是否有主密码」选择 WPKF 信封派生方案
///
/// 规范 §7：主密码 + 密钥文件 → `Master`；纯密钥库（无主密码）→ `Passphrase`。
pub fn keyfile_scheme_for(has_keyfile: bool, has_master_password: bool) -> Option<Scheme> {
    if !has_keyfile {
        None
    } else if has_master_password {
        Some(Scheme::Master)
    } else {
        Some(Scheme::Passphrase)
    }
}

/// 根据本地与远端密钥文件状态决定上传时的 `keyfile_action`
///
/// - 本地有、远端无 → `Replace`（首次把密钥文件同步到云端）
/// - 本地无、远端有 → `Remove`
/// - 两侧都有，且原始密钥文件内容与上次同步基线不同（或基线未知）→ `Replace`
/// - 其余 → `Keep`
pub fn keyfile_action_for(
    local_keyfile: Option<&[u8]>,
    remote_has_keyfile: bool,
    baseline_keyfile_sha256: Option<&str>,
) -> KeyfileAction {
    match (local_keyfile, remote_has_keyfile) {
        (Some(raw), true) => {
            let cur = api::sha256_hex(raw);
            match baseline_keyfile_sha256 {
                Some(b) if b.eq_ignore_ascii_case(&cur) => KeyfileAction::Keep,
                _ => KeyfileAction::Replace,
            }
        }
        (Some(_), false) => KeyfileAction::Replace,
        (None, true) => KeyfileAction::Remove,
        (None, false) => KeyfileAction::Keep,
    }
}

/// 缺省的新密钥文件保存路径（与数据库同目录、同文件名的主干 + `.key`）
pub fn default_keyfile_path(db_path: &Path) -> PathBuf {
    let stem = db_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "vault".into());
    db_path.with_file_name(format!("{stem}.key"))
}

/// 取封装 `WPKF` 信封所用的口令
///
/// - `Master` 方案：主密码；
/// - `Passphrase` 方案（纯密钥库）：同步口令，必须单独设置。
fn envelope_key<'a>(scheme: Scheme, password: &'a str, passphrase: &'a str) -> ApiResult<&'a str> {
    match scheme {
        Scheme::Master => {
            if password.is_empty() {
                Err(ApiError::Other("主密码为空，无法用主密码派生信封密钥".into()))
            } else {
                Ok(password)
            }
        }
        Scheme::Passphrase => {
            if passphrase.is_empty() {
                Err(ApiError::Other(
                    "纯密钥库必须设置同步口令（用于保护密钥文件信封）".into(),
                ))
            } else {
                Ok(passphrase)
            }
        }
    }
}

/// 远端下载 + 本地处理的结果
#[derive(Debug, Clone)]
pub enum DownloadOutcome {
    /// 已应用到本地（条目级合并 / 覆盖恢复 / 新文件落盘）
    Applied {
        /// 远端库对象（含版本号与 db.sha256）
        vault: Vault,
        /// 本地目标路径
        db_path: PathBuf,
        /// 本地文件是否被改写（界面需要重新载入数据库）
        needs_reload: bool,
        /// 是否执行了条目级合并
        merged: bool,
        /// 合并新增的远端独有条目数
        added: usize,
        /// 合并时采用远端值的字段数
        conflicts: usize,
        /// 合并时跟随远端移动到其它分组的条目数
        moved: usize,
        /// 合并时因远端删除记录而删除的本地条目数
        removed: usize,
        /// 新还原的密钥文件路径
        keyfile_path: Option<PathBuf>,
        /// 提示信息
        message: String,
    },
    /// 无法合并：本地文件保持不动，远端版本另存为冲突副本
    ConflictCopy {
        /// 远端库对象
        vault: Vault,
        /// 冲突副本路径
        copy_path: PathBuf,
        /// 提示信息
        message: String,
    },
}

/// 条目级合并的结果
#[derive(Debug, Clone)]
pub struct MergeOutcome {
    /// 合并后的数据库
    pub db: Database,
    /// 合并的条目总数
    pub total: usize,
    /// 发生字段差异并采用了远端值的字段数
    pub conflicts: usize,
    /// 只存在于远端的条目数
    pub added: usize,
    /// 跟随远端移动到其它分组的条目数
    pub moved: usize,
    /// 因远端删除记录而删除的本地条目数
    pub removed: usize,
    /// 只存在于本地的条目数
    pub kept_local: usize,
    /// 合并是否给本地带来了任何内容变化（字段 / 新增 / 移动 / 删除 / 分组名 / custom_data）
    pub changed: bool,
}

/// 合并条目时使用的字段
const MERGE_FIELDS: &[&str] = &[
    keepass::db::fields::TITLE,
    keepass::db::fields::USERNAME,
    keepass::db::fields::PASSWORD,
    keepass::db::fields::URL,
    keepass::db::fields::NOTES,
];

/// 同步时参与合并的条目字段：5 个标准字段 + 所有自定义字段（如 TOTP 的 `otp`）
fn entry_field_pairs(e: &keepass::db::Entry) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = MERGE_FIELDS
        .iter()
        .map(|f| (f.to_string(), e.get(f).unwrap_or("").to_string()))
        .collect();
    let mut extra: Vec<&String> = e
        .fields
        .keys()
        .filter(|k| !MERGE_FIELDS.contains(&k.as_str()))
        .collect();
    extra.sort();
    for k in extra {
        out.push((k.clone(), e.get(k).unwrap_or("").to_string()));
    }
    out
}

/// 合并写回时用受保护存储的字段（密码与 TOTP 密钥）
fn merged_field_is_protected(field: &str) -> bool {
    field == keepass::db::fields::PASSWORD || field == crate::totp::FIELD_OTP
}

/// 合并结果的简短摘要（用于同步提示文案）
pub fn merge_summary(added: usize, conflicts: usize, moved: usize, removed: usize) -> String {
    let mut parts = vec![
        format!("新增 {added} 条"),
        format!("采用远端字段 {conflicts} 处"),
    ];
    if moved > 0 {
        parts.push(format!("移动 {moved} 条"));
    }
    if removed > 0 {
        parts.push(format!("删除 {removed} 条"));
    }
    parts.join("，")
}

/// 取 `Times` 的（最后修改时间, 最后移动时间），单位毫秒；缺失按 0 处理
fn times_ms(t: &keepass::db::Times) -> (i64, i64) {
    (
        t.last_modification
            .map(|x| x.and_utc().timestamp_millis())
            .unwrap_or(0),
        t.location_changed
            .map(|x| x.and_utc().timestamp_millis())
            .unwrap_or(0),
    )
}

/// 统计分组子树内的条目数
fn count_entries_in_group(g: keepass::db::GroupRef<'_>) -> usize {
    g.entries().count() + g.groups().map(count_entries_in_group).sum::<usize>()
}

/// 合并 `custom_data`（条目 / 分组）映射，返回是否应用了变化
///
/// 规则（保守并集，绝不删除本地独有的键）：
/// - **远端独有的键**：无条件加入。远端版本可能较旧，无法区分「远端删除了该键」与
///   「远端根本不知道这个键」，因此不做删除传播，只做并集。
/// - **两侧同值的项**：不视为差异（连 `last_modification_time` 都相同则完全跳过）。
/// - **两侧都有且不同的键**：远端实体不旧于本地时采用远端项，即分组用
///   `rg.time_ms >= local_time`、条目用 `re.modified >= local_modified`（与字段 / 改名规则一致，
///   时间戳相同但内容不同时也采用远端）。若远端实体更旧，则仅当两侧项都带
///   `last_modification_time` 且远端项严格更新时才采用远端；本地项较新或缺少可比时间戳时保留本地。
/// - **本地独有的键**：始终保留（不因远端版本较旧而删除）。
///
/// 自动输入方案（`WinPass.AutoTypeScheme`）与它的删除墓碑（`WinPass.AutoTypeScheme.DeletedAt`，
/// 由「恢复跟随上层 / 恢复默认」写入）是例外，单独合并，避免「恢复跟随后又被远端旧方案复活」：
/// - 本地有墓碑、远端只有旧方案：墓碑是删除记录，远端方案不加入（幽灵键不复活）；
///   只有**远端方案的项时间戳晚于墓碑**（严格更新）时，才视为墓碑之后重新保存的方案，替换墓碑；
///   任一侧缺少项时间戳时保留本地墓碑（不冒复活风险）。
/// - 本地有方案、远端有墓碑：远端删除时间不早于本地方案保存时间（或时间不可比且远端实体不旧于本地）
///   时采用远端删除（删方案、记墓碑）；否则保留本地较新的方案。
/// - 两侧都有墓碑：保留删除时间更晚的墓碑；两侧都有方案：按上面的通用冲突规则合并。
/// - 同一侧同时带着方案与墓碑（不一致状态）：以墓碑为准（视为已删除）。
/// - 其余 `custom_data` 键（如 `OnePass.LocalOnly` / 其它应用写入的键）仍完全按上面的保守并集规则。
///
/// `entity_remote_wins` 由调用方按实体级时间戳算好传入：分组为 `rg.time_ms >= local_time`，
/// 条目为 `re.modified >= local_modified`。
fn merge_custom_data(
    local: &mut HashMap<String, CustomDataItem>,
    remote: &HashMap<String, CustomDataItem>,
    entity_remote_wins: bool,
) -> bool {
    use crate::scheme::{
        CUSTOM_DATA_KEY as SCHEME_KEY, CUSTOM_DATA_TOMBSTONE_KEY as TOMB_KEY,
    };
    let mut changed = false;
    // 按 key 排序，保证合并顺序稳定
    let mut keys: Vec<&String> = remote.keys().collect();
    keys.sort();
    for key in keys {
        // 方案键 / 墓碑键不参与通用并集，下面单独合并
        if key == SCHEME_KEY || key == TOMB_KEY {
            continue;
        }
        let Some(remote_item) = remote.get(key) else {
            continue;
        };
        let Some(local_item) = local.get(key) else {
            // 远端独有：直接加入（并集，不删除本地独有键）
            local.insert(key.clone(), remote_item.clone());
            changed = true;
            continue;
        };
        if local_item == remote_item {
            continue;
        }
        // 实体级时间戳远端不旧于本地 → 采用远端；否则仅在两侧项都带更精确的
        // `last_modification_time` 且远端严格更新时采用远端（本地较新 / 不可比 → 保留本地）。
        let item_remote_newer = match (
            local_item.last_modification_time,
            remote_item.last_modification_time,
        ) {
            (Some(lt), Some(rt)) => rt > lt,
            _ => false,
        };
        if entity_remote_wins || item_remote_newer {
            local.insert(key.clone(), remote_item.clone());
            changed = true;
        }
    }

    // ---------- 自动输入方案键 + 删除墓碑 ----------
    // 项级时间戳（Unix 秒）；墓碑优先用项自身的 last_modification_time，
    // 没有时退回墓碑内容里的 Unix 秒。
    fn item_secs(item: &CustomDataItem) -> Option<i64> {
        item.last_modification_time.map(|t| t.and_utc().timestamp())
    }
    fn tombstone_secs(item: &CustomDataItem) -> Option<i64> {
        item_secs(item).or_else(|| match &item.value {
            Some(keepass::db::CustomDataValue::String(raw)) => raw.trim().parse::<i64>().ok(),
            _ => None,
        })
    }

    // 同一侧同时存在方案与墓碑 → 以墓碑（已删除）为准
    if local.contains_key(SCHEME_KEY) && local.contains_key(TOMB_KEY) {
        local.remove(SCHEME_KEY);
        changed = true;
    }
    let remote_tomb = remote.get(TOMB_KEY).cloned();
    // 远端同侧两者都有时同样以墓碑为准，不采用其方案
    let remote_scheme = if remote_tomb.is_some() {
        None
    } else {
        remote.get(SCHEME_KEY).cloned()
    };
    let local_tomb = local.get(TOMB_KEY).cloned();
    let local_scheme = local.get(SCHEME_KEY).cloned();

    match (local_tomb, local_scheme) {
        // 本地既没有方案也没有墓碑（新设备 / 首次同步）
        (None, None) => {
            if let Some(rt) = remote_tomb {
                local.insert(TOMB_KEY.to_string(), rt);
                changed = true;
            } else if let Some(rs) = remote_scheme {
                local.insert(SCHEME_KEY.to_string(), rs);
                changed = true;
            }
        }
        // 本地有墓碑（已恢复跟随 / 恢复默认）：远端旧方案不得复活
        (Some(lt), None) => {
            let lt_secs = tombstone_secs(&lt);
            if let Some(rt) = remote_tomb {
                // 两侧都删过：保留删除时间更晚的墓碑
                let rt_secs = tombstone_secs(&rt);
                let remote_newer = match (lt_secs, rt_secs) {
                    (Some(l), Some(r)) => r > l,
                    _ => entity_remote_wins,
                };
                if remote_newer && rt != lt {
                    local.insert(TOMB_KEY.to_string(), rt);
                    changed = true;
                }
            } else if let Some(rs) = remote_scheme {
                // 只有墓碑之后重新保存的方案（项时间戳严格更新）才替换墓碑；
                // 缺少可比时间戳时保留本地墓碑，不冒把旧方案加回来的风险。
                let rs_secs = item_secs(&rs);
                let scheme_newer = match (rs_secs, lt_secs) {
                    (Some(s), Some(t)) => s > t,
                    _ => false,
                };
                if scheme_newer {
                    local.remove(TOMB_KEY);
                    local.insert(SCHEME_KEY.to_string(), rs);
                    changed = true;
                }
            }
        }
        // 本地有方案：远端若带来更晚的删除墓碑则采用删除，否则按通用冲突规则合并方案
        (None, Some(ls)) => {
            if let Some(rt) = remote_tomb {
                let ls_secs = item_secs(&ls);
                let rt_secs = tombstone_secs(&rt);
                let deletion_wins = match (ls_secs, rt_secs) {
                    (Some(s), Some(t)) => t >= s,
                    _ => entity_remote_wins,
                };
                if deletion_wins {
                    local.remove(SCHEME_KEY);
                    local.insert(TOMB_KEY.to_string(), rt);
                    changed = true;
                }
            } else if let Some(rs) = remote_scheme {
                if local.get(SCHEME_KEY) != Some(&rs) {
                    let l_secs = item_secs(&ls);
                    let r_secs = item_secs(&rs);
                    let item_remote_newer = match (l_secs, r_secs) {
                        (Some(l), Some(r)) => r > l,
                        _ => false,
                    };
                    if entity_remote_wins || item_remote_newer {
                        local.insert(SCHEME_KEY.to_string(), rs);
                        changed = true;
                    }
                }
            }
        }
        // 上面的清理已保证本地不会同时有墓碑与方案
        (Some(_), Some(_)) => {}
    }
    changed
}

/// 按 UUID 合并两个数据库
///
/// 规则（对应规范 §7 第 4 条）：
/// - 仅存在于一侧的条目直接保留（远端独有的用原 UUID 复制进来，保证后续同步不再重复）；
///   但本地已删除（墓碑时间不早于远端最后修改）的条目不会被远端旧版本「复活」；
/// - 两侧都有的条目：**逐字段**比较，取 `last_modification` 更新的一方；
///   时间戳相同但内容不同（旧版本编辑时不更新时间戳，或同一秒内两边都改过）时**采用远端**，
///   并把远端的时间戳回写到合并结果（否则再次上传后其它设备仍会把它当旧数据）；
/// - 位置：`location_changed` 更晚的一方决定条目所在分组（跨设备移动 / 移入回收站）；
/// - 删除：KDBX `DeletedObjects` 墓碑取较晚时间传播，本地此后未再修改过的条目会被删除。
/// - `custom_data`（如 `WinPass.AutoTypeScheme` 的 JSON 方案、未来其它键）：分组与条目都按 key
///   做保守并集，本地独有键保留；冲突项在远端实体不旧于本地（分组 `rg.time_ms >= local_time`、
///   条目 `re.modified >= local_modified`）或远端项自身 `last_modification_time` 严格更新时
///   采用远端。自动输入方案键与删除墓碑（`WinPass.AutoTypeScheme.DeletedAt`，恢复跟随时写入）
///   例外：墓碑会挡住远端更早的旧方案，避免「恢复跟随后又被同步复活」；只有墓碑之后保存的
///   方案或更晚的删除才生效（详见 [`merge_custom_data`]）。远端独有分组 / 条目复制时原样带上其 `custom_data`。
pub fn merge_databases(local: &Database, remote: &Database) -> MergeOutcome {
    let mut merged = local.clone();
    let mut conflicts = 0usize;
    let mut added = 0usize;
    let mut moved = 0usize;
    let mut removed = 0usize;
    let mut groups_changed = false;
    let mut custom_changed = false;

    // 读取墓碑时间（毫秒；无墓碑 / 无时间返回 0）
    let tomb_ms = |db: &Database, u: &uuid::Uuid| -> i64 {
        db.deleted_objects
            .get(u)
            .and_then(|o| *o)
            .map(|t| t.and_utc().timestamp_millis())
            .unwrap_or(0)
    };

    // ---- 建立远端分组 / 条目索引 ----
    struct RemoteGroup {
        parent: uuid::Uuid,
        parent_is_root: bool,
        name: String,
        times: keepass::db::Times,
        /// 分组最后更新时间（修改 / 移动的较大者）
        time_ms: i64,
        /// 分组 custom_data（如 `WinPass.AutoTypeScheme`）
        custom_data: HashMap<String, CustomDataItem>,
    }
    struct RemoteEntry {
        parent: uuid::Uuid,
        parent_is_root: bool,
        /// 参与合并的字段（缺失视为空串，远端删掉的字段会清空本地值）
        fields: Vec<(String, String)>,
        times: keepass::db::Times,
        modified: i64,
        moved: i64,
        /// 条目 custom_data（如 `WinPass.AutoTypeScheme`）
        custom_data: HashMap<String, CustomDataItem>,
    }

    let remote_root_uuid = remote.root().id().uuid();
    let mut remote_groups: HashMap<uuid::Uuid, RemoteGroup> = HashMap::new();
    for g in remote.iter_all_groups() {
        if g.id() == remote.root().id() {
            continue;
        }
        let (modified, location_changed) = times_ms(&g.times);
        let parent_is_root = g
            .parent()
            .map(|p| p.id().uuid() == remote_root_uuid)
            .unwrap_or(true);
        let parent = g
            .parent()
            .map(|p| p.id().uuid())
            .unwrap_or(remote_root_uuid);
        remote_groups.insert(
            g.id().uuid(),
            RemoteGroup {
                parent,
                parent_is_root,
                name: g.name.clone(),
                times: g.times.clone(),
                time_ms: modified.max(location_changed),
                custom_data: g.custom_data.clone(),
            },
        );
    }

    let mut remote_entries: HashMap<uuid::Uuid, RemoteEntry> = HashMap::new();
    for e in remote.iter_all_entries() {
        let uuid = e.id().uuid();
        let fields = entry_field_pairs(&e);
        let (modified, moved) = times_ms(&e.times);
        remote_entries.insert(
            uuid,
            RemoteEntry {
                parent: e.parent().id().uuid(),
                parent_is_root: e.parent().id() == remote.root().id(),
                fields,
                times: e.times.clone(),
                modified,
                moved,
                custom_data: e.custom_data.clone(),
            },
        );
    }

    // ---- 1. 合并分组：更新本地已有分组（远端改名且不更旧），复制远端独有分组 ----
    let local_group_uuids: Vec<uuid::Uuid> = merged.iter_all_groups().map(|g| g.id().uuid()).collect();
    let mut remote_group_order: Vec<uuid::Uuid> = remote_groups.keys().copied().collect();
    remote_group_order.sort();
    for guuid in &remote_group_order {
        let Some(rg) = remote_groups.get(guuid) else {
            continue;
        };
        if !local_group_uuids.contains(guuid) {
            continue;
        }
        let Some(gid) = merged.group_id_by_uuid(*guuid) else {
            continue;
        };
        let Some(g) = merged.group(gid) else {
            continue;
        };
        let (lmod, lmov) = times_ms(&g.times);
        let local_time = lmod.max(lmov);
        let gname = g.name.clone();
        let rename = gname != rg.name && rg.time_ms >= local_time;
        let refresh_time = rg.time_ms > local_time;
        // custom_data：保守并集，本地独有的键保留；冲突项在远端分组不旧于本地
        // （`rg.time_ms >= local_time`，与改名规则一致）或远端项自身时间戳严格更新时采用远端。
        let custom_remote_wins = rg.time_ms >= local_time;
        if rename || refresh_time || !rg.custom_data.is_empty() {
            if let Some(mut gm) = merged.group_mut(gid) {
                if rename {
                    gm.name = rg.name.clone();
                    groups_changed = true;
                }
                if rename || refresh_time {
                    gm.times.last_modification = rg.times.last_modification;
                    gm.times.location_changed = rg.times.location_changed;
                }
                if merge_custom_data(&mut gm.custom_data, &rg.custom_data, custom_remote_wins) {
                    custom_changed = true;
                }
            }
        }
        // 本地仍保留该分组（远端也还有）：撤销可能残留的本地墓碑
        merged.deleted_objects.remove(guuid);
    }

    // 复制远端独有的分组（多轮处理，保证任意深度的嵌套都能建好，父分组必须先存在）
    let mut pending: Vec<(uuid::Uuid, RemoteGroup)> = remote_group_order
        .iter()
        .filter(|u| !local_group_uuids.contains(u))
        .filter_map(|u| remote_groups.remove(u).map(|rg| (*u, rg)))
        .collect();
    loop {
        if pending.is_empty() {
            break;
        }
        let mut rest = Vec::new();
        let mut progressed = false;
        for (guuid, rg) in pending {
            if merged.group_id_by_uuid(guuid).is_some() {
                progressed = true;
                continue;
            }
            // 本地已删除且删除时间不早于远端最后变更：不复活
            let tomb = tomb_ms(&merged, &guuid);
            if tomb > 0 && tomb >= rg.time_ms {
                continue;
            }
            let local_parent = if rg.parent_is_root {
                Some(merged.root().id())
            } else {
                merged.group_id_by_uuid(rg.parent)
            };
            let Some(local_parent) = local_parent else {
                rest.push((guuid, rg));
                continue;
            };
            let created = match merged.group_mut(local_parent) {
                Some(mut parent_mut) => match parent_mut.add_group_with_id(GroupId::from_uuid(guuid)) {
                    Ok(mut ng) => {
                        ng.name = rg.name.clone();
                        ng.times = rg.times.clone();
                        ng.custom_data = rg.custom_data.clone();
                        true
                    }
                    Err(_) => false,
                },
                None => false,
            };
            if created {
                merged.deleted_objects.remove(&guuid);
                groups_changed = true;
                progressed = true;
            } else {
                rest.push((guuid, rg));
            }
        }
        pending = rest;
        if !progressed {
            // 剩下的父分组在本地不存在（例如本地没有该分组树），放弃复制
            break;
        }
    }

    // ---- 2. 两侧都有的条目：字段 / 位置取较新的一方；时间相同但内容不同时采用远端 ----
    let local_uuids: Vec<uuid::Uuid> = merged.iter_all_entries().map(|e| e.id().uuid()).collect();
    for uuid in &local_uuids {
        let Some(re) = remote_entries.get(uuid) else {
            continue;
        };
        let Some(local_id) = merged.entry_id_by_uuid(*uuid) else {
            continue;
        };
        // 先取快照再修改，避免同时持有不可变与可变借用
        let (local_modified, local_moved, local_parent, local_values, local_custom) = {
            let Some(e) = merged.entry(local_id) else {
                continue;
            };
            let (lm, lmv) = times_ms(&e.times);
            let vals: Vec<(String, String)> = entry_field_pairs(&e);
            (lm, lmv, e.parent().id().uuid(), vals, e.custom_data.clone())
        };

        // 2.1 字段：远端严格更新 → 采用远端；时间相同但内容不同 → 也采用远端（旧版本编辑
        //     不更新时间戳，若坚持「相同保留本地」会让先改的设备永远传不过去）
        let differing: Vec<(String, String)> = re
            .fields
            .iter()
            .filter(|(field, rvalue)| {
                local_values
                    .iter()
                    .find(|(f, _)| f == field)
                    .map(|(_, lv)| lv != rvalue)
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        if !differing.is_empty() && re.modified >= local_modified {
            if let Some(mut entry_mut) = merged.entry_mut(local_id) {
                for (field, rvalue) in &differing {
                    let value = if merged_field_is_protected(field) {
                        keepass::db::Value::protected(rvalue.clone())
                    } else {
                        keepass::db::Value::unprotected(rvalue.clone())
                    };
                    entry_mut.set(field, value);
                }
                // 回写远端时间戳：合并结果再次上传后，其它设备才能把它当「更新的版本」
                entry_mut.times.last_modification = re.times.last_modification;
            }
            conflicts += differing.len();
        } else if differing.is_empty() && re.modified > local_modified {
            // 内容一致但远端时间更新：只同步时间戳，避免下次比较又把时间差当成冲突
            if let Some(mut entry_mut) = merged.entry_mut(local_id) {
                entry_mut.times.last_modification = re.times.last_modification;
            }
        }

        // 2.1b custom_data（如 `WinPass.AutoTypeScheme` 的 JSON 方案）：保守并集，本地独有的键保留；
        //      冲突项以 `re.modified >= local_modified` 为主规则（远端不旧于本地 → 采用远端），
        //      远端更旧时仅当两侧项都带 `last_modification_time` 且远端项严格更新才采用远端。
        if !re.custom_data.is_empty() || !local_custom.is_empty() {
            let mut local_custom = local_custom;
            let remote_wins = re.modified >= local_modified;
            if merge_custom_data(&mut local_custom, &re.custom_data, remote_wins) {
                if let Some(mut entry_mut) = merged.entry_mut(local_id) {
                    entry_mut.custom_data = local_custom;
                }
                custom_changed = true;
            }
        }

        // 2.2 位置：远端记录到更晚的移动（`location_changed`）→ 把本地条目移到远端所在分组
        if local_parent != re.parent && re.moved > 0 && re.moved >= local_moved {
            let target = if re.parent_is_root {
                Some(merged.root().id())
            } else {
                merged.group_id_by_uuid(re.parent)
            };
            if let Some(target) = target {
                let ok = match merged.entry_mut(local_id) {
                    Some(mut entry_mut) => {
                        let moved_ok = entry_mut.move_to(target).is_ok();
                        if moved_ok {
                            entry_mut.times.location_changed = re.times.location_changed;
                        }
                        moved_ok
                    }
                    None => false,
                };
                if ok {
                    moved += 1;
                }
            }
        }
    }

    // ---- 3. 复制远端独有的条目（保留原 UUID；本地删除墓碑更晚的不复活） ----
    let mut remote_only: Vec<(uuid::Uuid, &RemoteEntry)> = remote_entries
        .iter()
        .filter_map(|(u, re)| if !local_uuids.contains(u) { Some((*u, re)) } else { None })
        .collect();
    remote_only.sort_by_key(|(u, _)| *u);
    for (uuid, re) in remote_only {
        let entry_time = re.modified.max(re.moved);
        let tomb = tomb_ms(&merged, &uuid);
        if tomb > 0 && tomb >= entry_time {
            // 本地删除时间不早于远端最后修改：保留本地删除，不复活
            continue;
        }
        let local_parent = if re.parent_is_root {
            Some(merged.root().id())
        } else {
            merged.group_id_by_uuid(re.parent)
        };
        let Some(local_parent) = local_parent else {
            continue;
        };
        let created = match merged.group_mut(local_parent) {
            Some(mut parent_mut) => match parent_mut.add_entry_with_id(EntryId::from_uuid(uuid)) {
                Ok(mut new_entry) => {
                    for (field, rvalue) in &re.fields {
                        let value = if merged_field_is_protected(field) {
                            keepass::db::Value::protected(rvalue.clone())
                        } else {
                            keepass::db::Value::unprotected(rvalue.clone())
                        };
                        new_entry.set(field, value);
                    }
                    if let Some(remote_entry) = remote.entry_by_uuid(uuid) {
                        new_entry.tags = remote_entry.tags.clone();
                        new_entry.autotype = remote_entry.autotype.clone();
                        new_entry.custom_data = remote_entry.custom_data.clone();
                        // 保留远端的修改时间，避免合并后又被当作「本地刚改」而覆盖别人
                        new_entry.times = remote_entry.times.clone();
                    } else {
                        new_entry.times = re.times.clone();
                        new_entry.custom_data = re.custom_data.clone();
                    }
                    true
                }
                Err(_) => false,
            },
            None => false,
        };
        if created {
            added += 1;
            merged.deleted_objects.remove(&uuid);
        }
    }

    // ---- 4. 应用远端删除记录（KDBX DeletedObjects）----
    for (uuid, rt) in &remote.deleted_objects {
        let del_ms = rt.map(|t| t.and_utc().timestamp_millis()).unwrap_or(0);

        // 4.1 条目墓碑
        if let Some(lid) = merged.entry_id_by_uuid(*uuid) {
            let local_time = merged
                .entry(lid)
                .map(|e| {
                    let (m, l) = times_ms(&e.times);
                    m.max(l)
                })
                .unwrap_or(0);
            if local_time <= del_ms {
                if let Some(e) = merged.entry_mut(lid) {
                    e.remove();
                }
                removed += 1;
                merged.deleted_objects.insert(*uuid, *rt);
            } else {
                // 本地在远端删除之后又改过：保留本地条目，撤销远端墓碑
                merged.deleted_objects.remove(uuid);
            }
            continue;
        }
        // 4.2 本地没有条目：可能是分组墓碑，或双方都已删除 → 取较晚的删除时间保留墓碑
        if *uuid == merged.root().id().uuid() {
            continue;
        }
        if let Some(gid) = merged.group_id_by_uuid(*uuid) {
            let gtime = merged
                .group(gid)
                .map(|g| {
                    let (m, l) = times_ms(&g.times);
                    m.max(l)
                })
                .unwrap_or(0);
            if gtime <= del_ms {
                let inside = merged.group(gid).map(count_entries_in_group).unwrap_or(0);
                let ok = match merged.group_mut(gid) {
                    Some(g) => {
                        g.remove();
                        true
                    }
                    None => false,
                };
                if ok {
                    removed += inside;
                    groups_changed = true;
                    merged.deleted_objects.insert(*uuid, *rt);
                }
            } else {
                merged.deleted_objects.remove(uuid);
            }
            continue;
        }
        let existing = tomb_ms(&merged, uuid);
        if del_ms >= existing {
            merged.deleted_objects.insert(*uuid, *rt);
        }
    }

    let total = merged.num_entries();
    let kept_local = total.saturating_sub(added);
    let changed = conflicts > 0
        || added > 0
        || moved > 0
        || removed > 0
        || groups_changed
        || custom_changed;

    MergeOutcome {
        db: merged,
        total,
        conflicts,
        added,
        moved,
        removed,
        kept_local,
        changed,
    }
}

/// `Database` 的按 UUID 查询扩展
trait DatabaseUuidExt {
    /// 按 UUID 找条目 ID
    fn entry_id_by_uuid(&self, uuid: uuid::Uuid) -> Option<EntryId>;
    /// 按 UUID 找条目
    fn entry_by_uuid(&self, uuid: uuid::Uuid) -> Option<keepass::db::EntryRef<'_>>;
    /// 按 UUID 找分组 ID
    fn group_id_by_uuid(&self, uuid: uuid::Uuid) -> Option<GroupId>;
}

impl DatabaseUuidExt for Database {
    fn entry_id_by_uuid(&self, uuid: uuid::Uuid) -> Option<EntryId> {
        self.iter_all_entries()
            .find(|e| e.id().uuid() == uuid)
            .map(|e| e.id())
    }

    fn entry_by_uuid(&self, uuid: uuid::Uuid) -> Option<keepass::db::EntryRef<'_>> {
        self.iter_all_entries().find(|e| e.id().uuid() == uuid)
    }

    fn group_id_by_uuid(&self, uuid: uuid::Uuid) -> Option<GroupId> {
        self.iter_all_groups()
            .find(|g| g.id().uuid() == uuid)
            .map(|g| g.id())
    }
}

// =====================================================================
// 引擎
// =====================================================================

/// 同步引擎：负责把本地数据库与远端对齐
pub struct SyncEngine {
    client: SyncClient,
    settings: SyncSettings,
}

impl SyncEngine {
    /// 创建引擎
    pub fn new(settings: SyncSettings) -> ApiResult<Self> {
        let client = SyncClient::new(&settings.base_url, &settings.token)?;
        Ok(Self { client, settings })
    }

    /// 当前设置
    pub fn settings(&self) -> &SyncSettings {
        &self.settings
    }

    /// 拉取账号信息
    pub fn fetch_account(&self) -> ApiResult<MeResponse> {
        self.client.me()
    }

    /// 拉取库列表
    pub fn fetch_vaults(&self, include_deleted: bool) -> ApiResult<Vec<Vault>> {
        self.client.list_vaults(include_deleted)
    }

    /// 拉取单个库的元数据
    pub fn client_get_vault(&self, vault_id: &str) -> ApiResult<Vault> {
        self.client.get_vault(vault_id)
    }

    /// 修改库名 / 文件名（不动内容与版本号）
    pub fn patch_vault(
        &self,
        vault_id: &str,
        name: Option<&str>,
        file_name: Option<&str>,
    ) -> ApiResult<Vault> {
        self.client.patch_vault(vault_id, name, file_name)
    }

    /// 软删除库（30 天内可恢复）
    pub fn delete_vault(&self, vault_id: &str) -> ApiResult<()> {
        self.client.delete_vault(vault_id)
    }

    /// 取消软删
    pub fn undelete_vault(&self, vault_id: &str) -> ApiResult<Vault> {
        self.client.undelete_vault(vault_id)
    }

    /// 拉取版本历史列表
    pub fn list_versions(
        &self,
        vault_id: &str,
        limit: Option<u32>,
        before: Option<i64>,
    ) -> ApiResult<Vec<Revision>> {
        self.client.list_versions(vault_id, limit, before)
    }

    /// 恢复到历史版本（服务端以旧快照生成新版本）
    pub fn restore_version(
        &self,
        vault_id: &str,
        version: i64,
        base_version: i64,
    ) -> ApiResult<Vault> {
        self.client.restore_version(
            vault_id,
            version,
            base_version,
            Some(&self.settings.device_name),
        )
    }

    /// 首次上传：创建库并上传当前数据库
    ///
    /// - `db_path`：本地 KDBX 文件
    /// - `keyfile_bytes`：原始密钥文件内容（若该库使用密钥文件）
    /// - `scheme`：密钥文件信封方案
    pub fn create_vault(
        &self,
        name: &str,
        db_path: &Path,
        keyfile_bytes: Option<&[u8]>,
        scheme: Scheme,
        password: &str,
        passphrase: &str,
    ) -> ApiResult<Vault> {
        let file_name = db_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "vault.kdbx".to_string());

        let envelope_bytes = match keyfile_bytes {
            Some(raw) => {
                let env_key = envelope_key(scheme, password, passphrase)?;
                Some(envelope::seal(
                    raw,
                    env_key,
                    scheme,
                    envelope::KdfParams::default(),
                )?)
            }
            None => None,
        };
        let scheme_str = envelope_bytes.as_ref().map(|_| scheme.as_api_str());

        self.client.create_vault(
            name,
            &file_name,
            Some(&self.settings.device_name),
            db_path,
            envelope_bytes.as_deref(),
            scheme_str,
            &api::new_idempotency_key(),
        )
    }

    /// 上传新版本
    #[allow(clippy::too_many_arguments)]
    pub fn upload_revision(
        &self,
        vault: &Vault,
        db_path: &Path,
        keyfile_bytes: Option<&[u8]>,
        scheme: Option<Scheme>,
        password: &str,
        passphrase: &str,
        action: KeyfileAction,
    ) -> ApiResult<Vault> {
        let (envelope_bytes, scheme_str) = match action {
            KeyfileAction::Keep => (None, None),
            KeyfileAction::Remove => (None, None),
            KeyfileAction::Replace => {
                let raw = keyfile_bytes.ok_or_else(|| {
                    ApiError::Other("替换密钥文件时必须提供密钥文件内容".into())
                })?;
                let sch = scheme.ok_or_else(|| {
                    ApiError::Other("替换密钥文件时必须指定信封派生方案".into())
                })?;
                let env_key = envelope_key(sch, password, passphrase)?;
                let env = envelope::seal(raw, env_key, sch, envelope::KdfParams::default())?;
                (Some(env), Some(sch.as_api_str().to_string()))
            }
        };

        self.client.create_revision(
            &vault.id,
            vault.version,
            db_path,
            action,
            envelope_bytes.as_deref(),
            scheme_str.as_deref(),
            Some(&self.settings.device_name),
            None,
            &api::new_idempotency_key(),
        )
    }

    /// 下载远端最新版本的 KDBX 字节（并校验完整性）
    pub fn fetch_content(&self, vault: &Vault) -> ApiResult<(Vec<u8>, BlobInfo)> {
        let (bytes, meta) = self.client.download_content(&vault.id, None)?;
        let info = BlobInfo {
            size: bytes.len() as u64,
            sha256: api::sha256_hex(&bytes),
            updated_at: vault.db.updated_at.clone(),
        };
        // 服务端若下发了 sha256，以它为准做校验
        if let Some(expected) = &meta.sha256 {
            let actual = info.sha256.clone();
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(ApiError::IntegrityMismatch {
                    expected: expected.clone(),
                    actual,
                });
            }
        }
        // 再按库元数据（大小 + sha256）校验一次，防止响应头缺失时漏检
        api::verify_bytes(&bytes, &vault.db)?;
        Ok((bytes, info))
    }

    /// 下载远端密钥文件信封
    pub fn fetch_keyfile_envelope(&self, vault: &Vault) -> ApiResult<Vec<u8>> {
        let (bytes, _) = self.client.download_keyfile(&vault.id, None)?;
        Ok(bytes)
    }

    /// 解开远端密钥文件信封，还原出原始密钥文件字节
    pub fn unwrap_keyfile(&self, envelope_bytes: &[u8], password: &str) -> ApiResult<Vec<u8>> {
        envelope::open(envelope_bytes, password)
            .map(|v| v.to_vec())
            .map_err(|e| ApiError::Other(e.to_string()))
    }

    /// 把远端 KDBX 字节写入本地文件（原子写）
    pub fn write_content(&self, db_path: &Path, bytes: &[u8]) -> ApiResult<()> {
        atomic_write(db_path, bytes)
    }

    /// 把远端版本另存为冲突副本
    pub fn write_conflict_copy(&self, db_path: &Path, remote_version: i64, bytes: &[u8]) -> ApiResult<PathBuf> {
        Self::write_conflict_copy_static(db_path, remote_version, bytes)
    }

    /// 冲突副本写入（不依赖引擎实例）
    fn write_conflict_copy_static(
        db_path: &Path,
        remote_version: i64,
        bytes: &[u8],
    ) -> ApiResult<PathBuf> {
        let stem = db_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "vault".into());
        let copy_path = db_path.with_file_name(format!("{stem}（远端 v{remote_version} 冲突副本）.kdbx"));
        std::fs::write(&copy_path, bytes).map_err(|e| ApiError::Io(e.to_string()))?;
        Ok(copy_path)
    }

    /// 下载远端版本并应用到本地
    ///
    /// 行为（对应 `docs/sync-api.md` §7）：
    /// - 下载 KDBX 并按 `vault.db` 的 size + sha256 校验；
    /// - `with_keyfile` 且远端有密钥文件时，按 `vault.keyfile.scheme` 选择口令解开
    ///   `WPKF` 信封（`master` 用主密码、`passphrase` 用同步口令）；
    /// - `target` 已存在且 `overwrite == false`：用同一套凭据打开本地与远端，
    ///   按 UUID 做**条目级合并**后原子写回；任一侧打不开则保留本地不动、
    ///   把远端另存为冲突副本（[`DownloadOutcome::ConflictCopy`]）；
    /// - `overwrite == true`：直接用远端字节覆盖本地（用于「恢复到历史版本」，
    ///   原文件备份为 `.bak`）；
    /// - `target` 不存在：新设备拉取，直接落盘（并还原密钥文件）。
    #[allow(clippy::too_many_arguments)]
    pub fn download_remote(
        &self,
        vault_id: &str,
        target: Option<&Path>,
        password: &str,
        keyfile_path: Option<&Path>,
        with_keyfile: bool,
        passphrase: &str,
        overwrite: bool,
    ) -> ApiResult<DownloadOutcome> {
        let vault = self.client.get_vault(vault_id)?;
        let (bytes, _info) = self.fetch_content(&vault)?;

        // 还原密钥文件（先留在内存，合并成功后才落盘覆盖本地密钥文件）
        let mut restored: Option<(PathBuf, Vec<u8>)> = None;
        if with_keyfile {
            if let Some(kf_info) = &vault.keyfile {
                let env = self.fetch_keyfile_envelope(&vault)?;
                api::verify_keyfile_bytes(&env, kf_info)?;
                let key = match kf_info.scheme.as_str() {
                    "passphrase" => {
                        if passphrase.is_empty() {
                            return Err(ApiError::Other(
                                "远端密钥文件使用同步口令保护，请先填写同步口令".into(),
                            ));
                        }
                        passphrase
                    }
                    _ => {
                        if password.is_empty() {
                            return Err(ApiError::Other(
                                "远端密钥文件使用主密码保护，请先输入主密码".into(),
                            ));
                        }
                        password
                    }
                };
                let raw = self.unwrap_keyfile(&env, key)?;
                let dest = match keyfile_path {
                    Some(p) => p.to_path_buf(),
                    None => match target {
                        Some(t) => default_keyfile_path(t),
                        None => {
                            return Err(ApiError::Other("缺少密钥文件保存路径".into()));
                        }
                    },
                };
                restored = Some((dest, raw));
            }
        }

        let Some(db_path) = target else {
            return Ok(DownloadOutcome::Applied {
                vault,
                db_path: PathBuf::new(),
                needs_reload: false,
                merged: false,
                added: 0,
                conflicts: 0,
                moved: 0,
                removed: 0,
                keyfile_path: restored.map(|(p, _)| p),
                message: "已下载远端内容（未写入本地）".into(),
            });
        };

        apply_remote_bytes(
            &vault,
            &bytes,
            db_path,
            password,
            keyfile_path,
            restored,
            overwrite,
        )
    }
}

/// 把已下载并校验过的远端字节应用到本地文件
fn apply_remote_bytes(
    vault: &Vault,
    remote_bytes: &[u8],
    db_path: &Path,
    password: &str,
    local_keyfile: Option<&Path>,
    restored: Option<(PathBuf, Vec<u8>)>,
    overwrite: bool,
) -> ApiResult<DownloadOutcome> {
    let restored_dest = restored.as_ref().map(|(p, _)| p.clone());

    // 情况 1：目标文件不存在（新设备拉取）——直接落盘
    if !db_path.exists() {
        if let Some((dest, raw)) = &restored {
            write_keyfile_atomic(dest, raw)?;
        }
        atomic_write(db_path, remote_bytes)?;
        let message = match &restored_dest {
            Some(dest) => format!(
                "已下载远端 v{} 并还原密钥文件（{}）",
                vault.version,
                dest.display()
            ),
            None => format!("已下载远端 v{} 到 {}", vault.version, db_path.display()),
        };
        return Ok(DownloadOutcome::Applied {
            vault: vault.clone(),
            db_path: db_path.to_path_buf(),
            needs_reload: true,
            merged: false,
            added: 0,
            conflicts: 0,
            moved: 0,
            removed: 0,
            keyfile_path: restored_dest,
            message,
        });
    }

    // 情况 2：显式覆盖（恢复到历史版本 / 放弃本地修改）
    if overwrite {
        let mut keyfile_backup: Option<(PathBuf, Option<Vec<u8>>)> = None;
        if let Some((dest, raw)) = &restored {
            let old = std::fs::read(dest).ok();
            write_keyfile_atomic(dest, raw)?;
            keyfile_backup = Some((dest.clone(), old));
        }
        let _ = std::fs::copy(db_path, sibling(db_path, ".bak"));
        if let Err(e) = atomic_write(db_path, remote_bytes) {
            if let Some((dest, old)) = keyfile_backup {
                match old {
                    Some(bytes) => {
                        let _ = std::fs::write(&dest, bytes);
                    }
                    None => {
                        let _ = std::fs::remove_file(&dest);
                    }
                }
            }
            return Err(e);
        }
        let message = match &restored_dest {
            Some(dest) => format!(
                "已用远端 v{} 覆盖本地文件（原文件已备份为 .bak），密钥文件已还原（{}）",
                vault.version,
                dest.display()
            ),
            None => format!(
                "已用远端 v{} 覆盖本地文件（原文件已备份为 .bak）",
                vault.version
            ),
        };
        return Ok(DownloadOutcome::Applied {
            vault: vault.clone(),
            db_path: db_path.to_path_buf(),
            needs_reload: true,
            merged: false,
            added: 0,
            conflicts: 0,
            moved: 0,
            removed: 0,
            keyfile_path: restored_dest,
            message,
        });
    }

    // 情况 3：本地文件已与远端字节完全一致
    let local_bytes = std::fs::read(db_path).map_err(|e| ApiError::Io(e.to_string()))?;
    if api::sha256_hex(&local_bytes).eq_ignore_ascii_case(&vault.db.sha256) {
        let mut needs_reload = false;
        if let Some((dest, raw)) = &restored {
            let same = std::fs::read(dest).map(|b| b == *raw).unwrap_or(false);
            if !same {
                write_keyfile_atomic(dest, raw)?;
                needs_reload = true;
            }
        }
        return Ok(DownloadOutcome::Applied {
            vault: vault.clone(),
            db_path: db_path.to_path_buf(),
            needs_reload,
            merged: false,
            added: 0,
            conflicts: 0,
            moved: 0,
            removed: 0,
            keyfile_path: restored_dest,
            message: format!("本地已与远端 v{} 一致，无需合并", vault.version),
        });
    }

    // 情况 4：条目级合并
    let tag = uuid::Uuid::new_v4();
    let temp_dir = std::env::temp_dir();
    let remote_tmp = temp_dir.join(format!("onepass-remote-{tag}.kdbx"));
    std::fs::write(&remote_tmp, remote_bytes).map_err(|e| ApiError::Io(e.to_string()))?;
    let restored_tmp = match &restored {
        Some((_, raw)) => {
            let p = temp_dir.join(format!("onepass-keyfile-{tag}.key"));
            if let Err(e) = std::fs::write(&p, raw) {
                let _ = std::fs::remove_file(&remote_tmp);
                return Err(ApiError::Io(e.to_string()));
            }
            Some(p)
        }
        None => None,
    };
    let _guard = TempGuard(
        [Some(remote_tmp.clone()), restored_tmp.clone()]
            .into_iter()
            .flatten()
            .collect(),
    );

    let remote_kf = restored_tmp.as_deref().or(local_keyfile);
    let local_opened = kdbx::open_database(db_path, password, local_keyfile);
    let remote_opened = kdbx::open_database(&remote_tmp, password, remote_kf);

    match (local_opened, remote_opened) {
        (Ok(local_db), Ok(remote_db)) => {
            let outcome = merge_databases(&local_db, &remote_db);
            // 合并没有给本地带来任何内容变化（KDBX 每次加密随机盐不同，字节不同但内容一致）：
            // 不重写本地文件、不触发界面重载，避免解锁自动拉取时无意义的 .bak 轮换
            if !outcome.changed {
                let mut kf_changed = false;
                if let Some((dest, raw)) = &restored {
                    let same = std::fs::read(dest).map(|b| b == *raw).unwrap_or(false);
                    if !same {
                        write_keyfile_atomic(dest, raw)?;
                        kf_changed = true;
                    }
                }
                return Ok(DownloadOutcome::Applied {
                    vault: vault.clone(),
                    db_path: db_path.to_path_buf(),
                    needs_reload: kf_changed,
                    merged: false,
                    added: 0,
                    conflicts: 0,
                    moved: 0,
                    removed: 0,
                    keyfile_path: restored_dest,
                    message: format!(
                        "本地已包含远端 v{} 的内容，无需合并",
                        vault.version
                    ),
                });
            }
            let mut merged_db = outcome.db;
            // 密钥文件被远端更换时：先落盘新密钥文件（失败可回滚），再保存合并结果
            let mut keyfile_backup: Option<(PathBuf, Option<Vec<u8>>)> = None;
            let save_kf: Option<&Path> = match (&restored, local_keyfile) {
                (Some((dest, raw)), _) => {
                    let old = std::fs::read(dest).ok();
                    write_keyfile_atomic(dest, raw)?;
                    keyfile_backup = Some((dest.clone(), old));
                    Some(dest.as_path())
                }
                (None, kf) => kf,
            };
            if let Err(e) = kdbx::save_database(&mut merged_db, db_path, password, save_kf) {
                if let Some((dest, old)) = keyfile_backup {
                    match old {
                        Some(bytes) => {
                            let _ = std::fs::write(&dest, bytes);
                        }
                        None => {
                            let _ = std::fs::remove_file(&dest);
                        }
                    }
                }
                return Err(ApiError::Io(e));
            }
            let message = format!(
                "已合并远端 v{}：共 {} 条（{}）",
                vault.version,
                outcome.total,
                merge_summary(outcome.added, outcome.conflicts, outcome.moved, outcome.removed)
            );
            Ok(DownloadOutcome::Applied {
                vault: vault.clone(),
                db_path: db_path.to_path_buf(),
                needs_reload: true,
                merged: true,
                added: outcome.added,
                conflicts: outcome.conflicts,
                moved: outcome.moved,
                removed: outcome.removed,
                keyfile_path: restored_dest,
                message,
            })
        }
        (local_res, remote_res) => {
            // 合并失败：本地文件保持不动，远端另存为冲突副本
            let reason = match (local_res.err(), remote_res.err()) {
                (Some(e), _) => format!("无法打开本地数据库：{e}"),
                (_, Some(e)) => format!("无法打开远端数据库：{e}"),
                _ => "无法合并".to_string(),
            };
            let copy = SyncEngine::write_conflict_copy_static(db_path, vault.version, remote_bytes)?;
            let mut note = String::new();
            if let Some((_, raw)) = &restored {
                let kf_copy = copy.with_extension("key");
                if write_keyfile_atomic(&kf_copy, raw).is_ok() {
                    note = format!("（对应的新密钥文件：{}）", kf_copy.display());
                }
            }
            Ok(DownloadOutcome::ConflictCopy {
                vault: vault.clone(),
                copy_path: copy.clone(),
                message: format!(
                    "{reason}；本地文件未改动，远端 v{} 已另存为冲突副本：{}{}",
                    vault.version,
                    copy.display(),
                    note
                ),
            })
        }
    }
}

/// 临时文件守卫：离开作用域时清理
struct TempGuard(Vec<PathBuf>);

impl Drop for TempGuard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// 给路径追加后缀（`foo.kdbx` + `.bak` → `foo.kdbx.bak`）
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// 原子写文件：先写 `<path>.sync-tmp` 再改名替换
fn atomic_write(path: &Path, bytes: &[u8]) -> ApiResult<()> {
    let tmp = sibling(path, ".sync-tmp");
    std::fs::write(&tmp, bytes).map_err(|e| ApiError::Io(e.to_string()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        ApiError::Io(e.to_string())
    })
}

/// 原子写入密钥文件（旧文件备份为 `.bak`）
fn write_keyfile_atomic(path: &Path, bytes: &[u8]) -> ApiResult<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(dir);
        }
    }
    if path.exists() {
        let _ = std::fs::copy(path, sibling(path, ".bak"));
    }
    atomic_write(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::{CustomDataValue, Database, GroupId, Times};

    /// Auto-Type 方案在 Entry / Group `custom_data` 中使用的键
    const AUTOTYPE_KEY: &str = "WinPass.AutoTypeScheme";

    /// 构造一个字符串型 `custom_data` 项（不设置项自身的 `last_modification_time`）
    fn custom_item(value: &str) -> CustomDataItem {
        CustomDataItem {
            value: Some(CustomDataValue::String(value.to_string())),
            last_modification_time: None,
        }
    }

    /// 取 `custom_data` 中某个键的字符串值（便于断言）
    fn custom_text<'a>(map: &'a HashMap<String, CustomDataItem>, key: &str) -> Option<&'a str> {
        match map.get(key)?.value.as_ref()? {
            CustomDataValue::String(s) => Some(s.as_str()),
            CustomDataValue::Binary(_) => None,
        }
    }

    /// 造一个带指定条目的测试库
    ///
    /// `entries` 每项为 `(标题, 用户名, 密码, 最后修改时间偏移秒数)`
    fn make_db(entries: &[(&str, &str, &str, i64)]) -> (Database, GroupId) {
        let mut db = crate::kdbx::new_database("测试");
        let root = db.root().id();
        for (title, user, pass, ts_offset) in entries {
            let Some(mut group) = db.group_mut(root) else {
                continue;
            };
            let mut e = group.add_entry();
            e.set(keepass::db::fields::TITLE, keepass::db::Value::unprotected(*title));
            e.set(keepass::db::fields::USERNAME, keepass::db::Value::unprotected(*user));
            e.set(keepass::db::fields::PASSWORD, keepass::db::Value::protected(*pass));
            // ts_offset > 0 表示「较新」，否则用较早的时间戳
            e.times.last_modification = Some(if *ts_offset > 0 {
                Times::now()
            } else {
                Times::epoch()
            });
        }
        (db, root)
    }

    /// 把远端库改造成「与本地同 UUID、但内容/时间不同」的形态
    fn make_remote_with_same_uuid(
        local_uuid: uuid::Uuid,
        title: &str,
        user: &str,
        pass: &str,
        ts_offset: i64,
    ) -> Database {
        let (mut remote, _) = make_db(&[("占位", "u", "p", 0)]);
        let root = remote.root().id();
        let old_id = remote.iter_all_entries().next().unwrap().id();
        crate::kdbx::delete_entry(&mut remote, old_id);
        {
            let Some(mut g) = remote.group_mut(root) else {
                return remote;
            };
            let Ok(mut e) = g.add_entry_with_id(EntryId::from_uuid(local_uuid)) else {
                return remote;
            };
            e.set(keepass::db::fields::TITLE, keepass::db::Value::unprotected(title));
            e.set(keepass::db::fields::USERNAME, keepass::db::Value::unprotected(user));
            e.set(keepass::db::fields::PASSWORD, keepass::db::Value::protected(pass));
            // ts_offset > 0 表示「较新」，否则用较早的时间戳
            e.times.last_modification = Some(if ts_offset > 0 {
                Times::now()
            } else {
                Times::epoch()
            });
        }
        remote
    }

    #[test]
    fn merge_keeps_both_sides_entries() {
        let (local, _) = make_db(&[("本地条目", "u", "p", 0)]);
        let (remote, _) = make_db(&[("远端条目", "u", "p", 0)]);
        let out = merge_databases(&local, &remote);
        assert_eq!(out.total, 2, "本地与远端条目都应保留");
        assert_eq!(out.added, 1);
        assert_eq!(out.conflicts, 0);
        assert_eq!(out.kept_local, 1);
    }

    #[test]
    fn merge_newer_remote_field_wins() {
        let (local, _) = make_db(&[("原标题", "old_user", "old_pw", 0)]);
        let local_uuid = local.iter_all_entries().next().unwrap().id().uuid();
        let remote = make_remote_with_same_uuid(local_uuid, "新标题", "new_user", "new_pw", 100);

        let out = merge_databases(&local, &remote);
        assert_eq!(out.total, 1, "同一 UUID 不应产生重复条目");
        assert_eq!(out.conflicts, 3, "标题/用户名/密码三字段应采用远端值");
        assert_eq!(out.added, 0);

        let e = out.db.iter_all_entries().next().unwrap();
        assert_eq!(e.get_title(), Some("新标题"));
        assert_eq!(e.get_username(), Some("new_user"));
    }

    #[test]
    fn merge_keeps_local_when_local_newer() {
        let (local, _) = make_db(&[("标题", "local_user", "local_pw", 100)]);
        let local_uuid = local.iter_all_entries().next().unwrap().id().uuid();
        let remote =
            make_remote_with_same_uuid(local_uuid, "远端旧标题", "remote_user", "remote_pw", 0);

        let out = merge_databases(&local, &remote);
        assert_eq!(out.total, 1);
        assert_eq!(out.conflicts, 0, "本地更新时不应采用远端值");
        let e = out.db.iter_all_entries().next().unwrap();
        assert_eq!(e.get_title(), Some("标题"));
    }

    #[test]
    fn merge_preserves_entry_uuid() {
        // 远端独有条目复制进本地后 UUID 必须不变，否则下次同步会重复添加
        let (local, _) = make_db(&[]);
        let (remote, _) = make_db(&[("远端条目", "u", "p", 0)]);
        let remote_uuid = remote.iter_all_entries().next().unwrap().id().uuid();

        let out = merge_databases(&local, &remote);
        assert_eq!(out.added, 1);
        let kept = out.db.iter_all_entries().next().unwrap();
        assert_eq!(kept.id().uuid(), remote_uuid);
    }

    #[test]
    fn merge_empty_databases() {
        let (local, _) = make_db(&[]);
        let (remote, _) = make_db(&[]);
        let out = merge_databases(&local, &remote);
        assert_eq!(out.total, 0);
        assert_eq!(out.conflicts, 0);
        assert_eq!(out.added, 0);
    }

    #[test]
    fn merge_equal_timestamp_prefers_remote_fields() {
        // 用户反馈的场景：旧版本编辑条目时不刷新 last_modification，两台设备时间戳相同，
        // 但 Mac 上已把 ANGLE/jaxhu 改成 ANGLE-1/jaxhu-1 并上传；Windows 拉取合并时必须采用远端。
        let (local, _) = make_db(&[("ANGLE", "jaxhu", "pw", 0)]);
        let local_uuid = local.iter_all_entries().next().unwrap().id().uuid();
        let remote = make_remote_with_same_uuid(local_uuid, "ANGLE-1", "jaxhu-1", "pw", 0);

        let out = merge_databases(&local, &remote);
        assert_eq!(out.total, 1);
        assert_eq!(out.added, 0);
        assert_eq!(out.conflicts, 2, "标题与用户名两处应采用远端值");
        let e = out.db.iter_all_entries().next().unwrap();
        assert_eq!(e.get_title(), Some("ANGLE-1"));
        assert_eq!(e.get_username(), Some("jaxhu-1"));
    }

    #[test]
    fn merge_propagates_edits_made_through_kdbx_api() {
        // 两个设备从同一个库出发（UUID 与时间戳相同）
        let (local, _) = make_db(&[("ANGLE", "jaxhu", "pw", 0)]);
        let mut remote = local.clone();
        let rid = remote.iter_all_entries().next().unwrap().id();
        let mut f = crate::kdbx::entry_fields(&remote, rid).unwrap();
        f.title = "ANGLE-1".into();
        f.username = "jaxhu-1".into();
        assert!(crate::kdbx::update_entry(&mut remote, rid, &f));

        // 本地（旧数据）合并远端 → 采用远端字段并回写远端时间戳
        let out = merge_databases(&local, &remote);
        assert_eq!(out.conflicts, 2);
        let e = out.db.iter_all_entries().next().unwrap();
        assert_eq!(e.get_title(), Some("ANGLE-1"));
        assert_eq!(e.get_username(), Some("jaxhu-1"));
        let remote_ts = remote.iter_all_entries().next().unwrap().times.last_modification;
        assert_eq!(
            e.times.last_modification, remote_ts,
            "合并结果应回写远端时间戳，供再次上传后其它设备判断新旧"
        );

        // 反向：本地编辑后（时间戳已更新）合并未改动的远端 → 保留本地
        let (base, _) = make_db(&[("ANGLE", "jaxhu", "pw", 0)]);
        let remote_old = base.clone();
        let mut local_edited = base;
        let lid = local_edited.iter_all_entries().next().unwrap().id();
        let mut f2 = crate::kdbx::entry_fields(&local_edited, lid).unwrap();
        f2.username = "jaxhu-1".into();
        assert!(crate::kdbx::update_entry(&mut local_edited, lid, &f2));
        let out2 = merge_databases(&local_edited, &remote_old);
        assert_eq!(out2.conflicts, 0, "本地更新时不应采用远端旧值");
        assert_eq!(
            out2.db.iter_all_entries().next().unwrap().get_username(),
            Some("jaxhu-1")
        );
    }

    #[test]
    fn merge_moves_entry_following_remote_location() {
        let (local, _) = make_db(&[("条目", "u", "p", 0)]);
        let mut remote = local.clone();
        let rid = remote.iter_all_entries().next().unwrap().id();
        let root = remote.root().id();
        let bin = crate::kdbx::add_group(&mut remote, root, "Recycle Bin").unwrap();
        assert!(crate::kdbx::move_entry(&mut remote, rid, bin));

        let out = merge_databases(&local, &remote);
        assert_eq!(out.moved, 1, "应跟随远端移动条目");
        assert_eq!(out.added, 0);
        assert_eq!(out.total, 1);
        assert!(out.db.iter_all_groups().any(|g| g.name == "Recycle Bin"));
        let e = out.db.iter_all_entries().next().unwrap();
        assert_eq!(e.parent().name, "Recycle Bin");
    }

    #[test]
    fn merge_applies_remote_tombstones_and_keeps_local_deletions() {
        // 远端删除的条目：本地未再改过 → 删除
        let (local, _) = make_db(&[("待删", "u", "p", 0), ("保留", "u2", "p2", 0)]);
        let mut remote = local.clone();
        let del_id = remote
            .iter_all_entries()
            .find(|e| e.get_title() == Some("待删"))
            .unwrap()
            .id();
        assert!(crate::kdbx::delete_entry(&mut remote, del_id));
        let out = merge_databases(&local, &remote);
        assert_eq!(out.removed, 1);
        assert_eq!(out.total, 1);
        assert!(out.db.iter_all_entries().all(|e| e.get_title() == Some("保留")));

        // 本地删除的条目：远端旧版本里还在 → 不得复活，墓碑保留继续传播
        let (base, _) = make_db(&[("已删", "u", "p", 0)]);
        let remote_old = base.clone();
        let mut local_deleted = base;
        let lid = local_deleted.iter_all_entries().next().unwrap().id();
        let luuid = lid.uuid();
        assert!(crate::kdbx::delete_entry(&mut local_deleted, lid));
        let out2 = merge_databases(&local_deleted, &remote_old);
        assert_eq!(out2.total, 0, "本地已删除的条目不应被远端旧版本复活");
        assert_eq!(out2.added, 0);
        assert!(out2.db.deleted_objects.contains_key(&luuid));
    }

    #[test]
    fn merge_removes_group_deleted_remotely() {
        let mut base = crate::kdbx::new_database("测试");
        let root = base.root().id();
        let g = crate::kdbx::add_group(&mut base, root, "临时组").unwrap();
        let ef = crate::kdbx::EntryFields {
            title: "组内条目".into(),
            username: "u".into(),
            password: "p".into(),
            ..Default::default()
        };
        assert!(crate::kdbx::add_entry(&mut base, g, &ef).is_some());

        let mut remote = base.clone();
        let gid_remote = remote
            .iter_all_groups()
            .find(|g| g.name == "临时组")
            .unwrap()
            .id();
        assert!(crate::kdbx::delete_group(&mut remote, gid_remote));

        let out = merge_databases(&base, &remote);
        assert_eq!(out.total, 0, "远端删除分组应连带删除本地条目");
        assert_eq!(out.removed, 1);
        assert!(out.db.iter_all_groups().all(|g| g.name != "临时组"));
    }

    // ---------------- custom_data 合并（WinPass.AutoTypeScheme 等） ----------------

    #[test]
    fn merge_new_entry_from_remote_carries_custom_data() {
        // (a) 远端独有条目：custom_data（字符串 + 二进制值）应随新条目一起复制进本地
        let (local, _) = make_db(&[]);
        let (mut remote, _) = make_db(&[("远端条目", "u", "p", 100)]);
        let rid = remote.iter_all_entries().next().unwrap().id();
        {
            let mut e = remote.entry_mut(rid).unwrap();
            e.custom_data.insert(
                AUTOTYPE_KEY.into(),
                custom_item(r#"{"scheme":"remote"}"#),
            );
            e.custom_data.insert(
                "OnePass.FutureKey".into(),
                CustomDataItem {
                    value: Some(CustomDataValue::Binary(vec![1, 2, 3])),
                    last_modification_time: None,
                },
            );
        }

        let out = merge_databases(&local, &remote);
        assert_eq!(out.added, 1);
        assert!(out.changed, "新增远端条目（带 custom_data）应触发 changed");
        let e = out.db.iter_all_entries().next().unwrap();
        assert_eq!(e.get_title(), Some("远端条目"));
        assert_eq!(
            custom_text(&e.custom_data, AUTOTYPE_KEY),
            Some(r#"{"scheme":"remote"}"#)
        );
        assert_eq!(
            e.custom_data.get("OnePass.FutureKey").and_then(|i| i.value.clone()),
            Some(CustomDataValue::Binary(vec![1, 2, 3]))
        );
    }

    #[test]
    fn merge_entry_custom_data_remote_newer_wins() {
        // (b) 两侧同 UUID 条目，远端更新：冲突键采用远端，本地独有键保留；
        //     即使字段完全相同、仅 custom_data 不同，changed 也必须为 true。
        let (mut local, _) = make_db(&[("条目", "u", "p", 0)]);
        let lid = local.iter_all_entries().next().unwrap().id();
        let luuid = lid.uuid();
        {
            let mut e = local.entry_mut(lid).unwrap();
            e.custom_data.insert(AUTOTYPE_KEY.into(), custom_item("local-scheme"));
            e.custom_data.insert("OnePass.LocalOnly".into(), custom_item("keep-local"));
        }
        let mut remote = make_remote_with_same_uuid(luuid, "条目", "u", "p", 100);
        let rid = remote.iter_all_entries().next().unwrap().id();
        remote
            .entry_mut(rid)
            .unwrap()
            .custom_data
            .insert(AUTOTYPE_KEY.into(), custom_item("remote-scheme"));

        let out = merge_databases(&local, &remote);
        assert_eq!(out.conflicts, 0, "custom_data 变化不应计入字段冲突数");
        assert_eq!(out.added, 0);
        assert!(out.changed, "仅 custom_data 变化也应触发 changed");
        let e = out.db.iter_all_entries().next().unwrap();
        assert_eq!(
            custom_text(&e.custom_data, AUTOTYPE_KEY),
            Some("remote-scheme"),
            "远端条目更新时冲突键采用远端"
        );
        assert_eq!(
            custom_text(&e.custom_data, "OnePass.LocalOnly"),
            Some("keep-local"),
            "本地独有的 custom_data 键必须保留"
        );
    }

    #[test]
    fn merge_entry_custom_data_keeps_local_when_local_newer() {
        // (b) 本地更新：远端较旧的 custom_data 不得覆盖本地
        let (mut local, _) = make_db(&[("条目", "u", "p", 100)]);
        let lid = local.iter_all_entries().next().unwrap().id();
        let luuid = lid.uuid();
        local
            .entry_mut(lid)
            .unwrap()
            .custom_data
            .insert(AUTOTYPE_KEY.into(), custom_item("local-scheme"));
        // 隔离移动逻辑：两侧 LocationChanged 都设为 epoch，避免「父分组 UUID 不同 + 秒级时间戳」
        // 偶然触发 moved=1 而干扰「仅 custom_data 是否触发 changed」的断言。
        local
            .entry_mut(lid)
            .unwrap()
            .times
            .location_changed = Some(Times::epoch());
        let mut remote = make_remote_with_same_uuid(luuid, "条目", "u", "p", 0);
        let rid = remote.iter_all_entries().next().unwrap().id();
        remote
            .entry_mut(rid)
            .unwrap()
            .custom_data
            .insert(AUTOTYPE_KEY.into(), custom_item("remote-scheme"));
        remote
            .entry_mut(rid)
            .unwrap()
            .times
            .location_changed = Some(Times::epoch());

        let out = merge_databases(&local, &remote);
        assert_eq!(out.conflicts, 0);
        assert_eq!(out.moved, 0, "两侧 LocationChanged 均为 epoch，不应触发移动");
        assert!(!out.changed, "本地较新且仅有旧 custom_data 时不应报告变化");
        let e = out.db.iter_all_entries().next().unwrap();
        assert_eq!(custom_text(&e.custom_data, AUTOTYPE_KEY), Some("local-scheme"));
    }

    #[test]
    fn merge_entry_custom_data_equal_timestamp_prefers_remote() {
        // 旧版本编辑不更新时间戳：两侧时间相同但 custom_data 不同 → 与字段规则一致，采用远端
        let (mut local, _) = make_db(&[("条目", "u", "p", 0)]);
        let lid = local.iter_all_entries().next().unwrap().id();
        let luuid = lid.uuid();
        local
            .entry_mut(lid)
            .unwrap()
            .custom_data
            .insert(AUTOTYPE_KEY.into(), custom_item("local-scheme"));
        let mut remote = make_remote_with_same_uuid(luuid, "条目", "u", "p", 0);
        let rid = remote.iter_all_entries().next().unwrap().id();
        remote
            .entry_mut(rid)
            .unwrap()
            .custom_data
            .insert(AUTOTYPE_KEY.into(), custom_item("remote-scheme"));

        let out = merge_databases(&local, &remote);
        assert!(out.changed, "时间相同但 custom_data 不同应采用远端并触发 changed");
        let e = out.db.iter_all_entries().next().unwrap();
        assert_eq!(custom_text(&e.custom_data, AUTOTYPE_KEY), Some("remote-scheme"));
    }

    #[test]
    fn merge_remote_only_group_carries_custom_data() {
        // (c) 远端独有分组：custom_data 原样复制到新建的本地分组
        let (local, _) = make_db(&[]);
        let (mut remote, root) = make_db(&[]);
        let gid = crate::kdbx::add_group(&mut remote, root, "远端分组").unwrap();
        remote
            .group_mut(gid)
            .unwrap()
            .custom_data
            .insert(AUTOTYPE_KEY.into(), custom_item(r#"{"default":"group-scheme"}"#));

        let out = merge_databases(&local, &remote);
        assert!(out.changed, "新增远端分组应触发 changed");
        let g = out
            .db
            .iter_all_groups()
            .find(|g| g.name == "远端分组")
            .expect("远端独有分组应被复制进本地");
        assert_eq!(
            custom_text(&g.custom_data, AUTOTYPE_KEY),
            Some(r#"{"default":"group-scheme"}"#)
        );
    }

    #[test]
    fn merge_existing_group_merges_custom_data() {
        // (c) 两侧都有分组：远端更新 → 冲突键采用远端，新增远端键，保留本地独有键；
        //     (d) 仅 custom_data 变化时 changed == true
        let mut base = crate::kdbx::new_database("测试");
        let root = base.root().id();
        let gid = crate::kdbx::add_group(&mut base, root, "共享分组").unwrap();
        let mut local = base.clone();
        let mut remote = base.clone();
        {
            let mut g = local.group_mut(gid).unwrap();
            g.times.last_modification = Some(Times::epoch());
            g.times.location_changed = Some(Times::epoch());
            g.custom_data.insert(AUTOTYPE_KEY.into(), custom_item("local-scheme"));
            g.custom_data
                .insert("OnePass.LocalOnly".into(), custom_item("keep-local"));
        }
        {
            let mut g = remote.group_mut(gid).unwrap();
            g.times.last_modification = Some(Times::now());
            g.times.location_changed = Some(Times::now());
            g.custom_data.insert(AUTOTYPE_KEY.into(), custom_item("remote-scheme"));
            g.custom_data
                .insert("OnePass.RemoteOnly".into(), custom_item("add-remote"));
        }

        let out = merge_databases(&local, &remote);
        assert_eq!(out.conflicts, 0, "分组 custom_data 变化不计入字段冲突数");
        assert!(out.changed, "仅分组 custom_data 变化也应触发 changed");
        let g = out
            .db
            .iter_all_groups()
            .find(|g| g.name == "共享分组")
            .unwrap();
        assert_eq!(
            custom_text(&g.custom_data, AUTOTYPE_KEY),
            Some("remote-scheme"),
            "远端分组更新时冲突键采用远端"
        );
        assert_eq!(
            custom_text(&g.custom_data, "OnePass.RemoteOnly"),
            Some("add-remote"),
            "远端独有的键应加入"
        );
        assert_eq!(
            custom_text(&g.custom_data, "OnePass.LocalOnly"),
            Some("keep-local"),
            "远端缺少的本地键不得删除（远端可能只是较旧）"
        );
    }

    #[test]
    fn merge_stale_group_keeps_local_custom_data_but_unions_keys() {
        // 远端分组更旧：本地较新的冲突键保留；但远端独有的键仍保守并入（并集，不删除本地键）
        let mut base = crate::kdbx::new_database("测试");
        let root = base.root().id();
        let gid = crate::kdbx::add_group(&mut base, root, "共享分组").unwrap();
        let mut local = base.clone();
        let mut remote = base.clone();
        {
            let mut g = local.group_mut(gid).unwrap();
            g.times.last_modification = Some(Times::now());
            g.times.location_changed = Some(Times::now());
            g.custom_data.insert(AUTOTYPE_KEY.into(), custom_item("local-newer"));
            g.custom_data
                .insert("OnePass.LocalOnly".into(), custom_item("keep-local"));
        }
        {
            let mut g = remote.group_mut(gid).unwrap();
            g.times.last_modification = Some(Times::epoch());
            g.times.location_changed = Some(Times::epoch());
            g.custom_data.insert(AUTOTYPE_KEY.into(), custom_item("remote-stale"));
            g.custom_data
                .insert("OnePass.RemoteOnly".into(), custom_item("add-remote"));
        }

        let out = merge_databases(&local, &remote);
        assert!(out.changed, "并入了远端独有键，应触发 changed");
        let g = out
            .db
            .iter_all_groups()
            .find(|g| g.name == "共享分组")
            .unwrap();
        assert_eq!(
            custom_text(&g.custom_data, AUTOTYPE_KEY),
            Some("local-newer"),
            "远端分组较旧时本地较新的冲突键应保留"
        );
        assert_eq!(
            custom_text(&g.custom_data, "OnePass.RemoteOnly"),
            Some("add-remote"),
            "远端独有的键即使远端较旧也保守并入"
        );
        assert_eq!(
            custom_text(&g.custom_data, "OnePass.LocalOnly"),
            Some("keep-local")
        );
        assert_eq!(
            custom_text(&g.custom_data, AUTOTYPE_KEY),
            Some("local-newer"),
            "再次确认远端旧值未覆盖本地"
        );
    }

    #[test]
    fn merge_custom_data_item_timestamp_breaks_entity_timestamp_tie() {
        // 分组实体时间相同但两侧 custom_data 不同：远端项自身 last_modification_time 严格更新 → 采用远端。
        // （同时验证 item 级时间戳可在外层实体更旧时作为补充判据。）
        let mut base = crate::kdbx::new_database("测试");
        let root = base.root().id();
        let gid = crate::kdbx::add_group(&mut base, root, "共享分组").unwrap();
        let mut local = base.clone();
        let mut remote = base.clone();
        {
            let mut g = local.group_mut(gid).unwrap();
            g.times.last_modification = Some(Times::epoch());
            g.times.location_changed = Some(Times::epoch());
            g.custom_data.insert(
                AUTOTYPE_KEY.into(),
                CustomDataItem {
                    value: Some(CustomDataValue::String("local-old".into())),
                    last_modification_time: Some(Times::epoch()),
                },
            );
        }
        {
            let mut g = remote.group_mut(gid).unwrap();
            g.times.last_modification = Some(Times::epoch());
            g.times.location_changed = Some(Times::epoch());
            g.custom_data.insert(
                AUTOTYPE_KEY.into(),
                CustomDataItem {
                    value: Some(CustomDataValue::String("remote-new".into())),
                    last_modification_time: Some(Times::now()),
                },
            );
        }

        let out = merge_databases(&local, &remote);
        assert!(out.changed);
        let g = out
            .db
            .iter_all_groups()
            .find(|g| g.name == "共享分组")
            .unwrap();
        assert_eq!(
            custom_text(&g.custom_data, AUTOTYPE_KEY),
            Some("remote-new"),
            "项自身 last_modification_time 更新时应采用远端项"
        );
    }

    /// 「早先」时间的方案项（项时间戳 = `Times::epoch()`）
    fn scheme_item_epoch(value: &str) -> CustomDataItem {
        CustomDataItem {
            value: Some(CustomDataValue::String(value.to_string())),
            last_modification_time: Some(Times::epoch()),
        }
    }

    /// 「刚刚」时间的方案项（项时间戳 = `Times::now()`）
    fn scheme_item_now(value: &str) -> CustomDataItem {
        CustomDataItem {
            value: Some(CustomDataValue::String(value.to_string())),
            last_modification_time: Some(Times::now()),
        }
    }

    /// 删除墓碑项：内容（Unix 秒）与项时间戳都取同一个早先时间
    fn tomb_item_epoch() -> CustomDataItem {
        let t = Times::epoch();
        CustomDataItem {
            value: Some(CustomDataValue::String(t.and_utc().timestamp().to_string())),
            last_modification_time: Some(t),
        }
    }

    /// 删除墓碑项：内容（Unix 秒）与项时间戳都取同一个当前时间
    fn tomb_item_now() -> CustomDataItem {
        let t = Times::now();
        CustomDataItem {
            value: Some(CustomDataValue::String(t.and_utc().timestamp().to_string())),
            last_modification_time: Some(t),
        }
    }

    #[test]
    fn merge_tombstone_blocks_stale_remote_scheme_but_allows_newer_one() {
        // M2：本地恢复跟随后只剩墓碑（较晚）；远端仍带旧方案（较早）→ 合并后不得复活。
        // 远端在墓碑之后重新保存的新方案（项时间戳严格更新）→ 可以合并进来。
        let (mut local, _) = make_db(&[("条目", "u", "p", 100)]);
        let lid = local.iter_all_entries().next().unwrap().id();
        let luuid = lid.uuid();
        {
            let mut e = local.entry_mut(lid).unwrap();
            e.custom_data
                .insert(crate::scheme::CUSTOM_DATA_TOMBSTONE_KEY.into(), tomb_item_now());
        }
        let mut remote = make_remote_with_same_uuid(luuid, "条目", "u", "p", 100);
        {
            let rid = remote.iter_all_entries().next().unwrap().id();
            let mut e = remote.entry_mut(rid).unwrap();
            e.custom_data.insert(
                AUTOTYPE_KEY.into(),
                scheme_item_epoch("old-remote-scheme"),
            );
        }

        let out = merge_databases(&local, &remote);
        // 注：测试助手 `make_remote_with_same_uuid` 建的远端库根分组 UUID 与本地不同，
        // 合并可能因「位置变化」使 out.changed 为 true；这里只断言 custom_data 的结果。
        let e = out.db.iter_all_entries().next().unwrap();
        assert!(
            custom_text(&e.custom_data, AUTOTYPE_KEY).is_none(),
            "恢复跟随后，远端旧方案不得被同步合并复活"
        );
        assert!(
            e.custom_data.get(crate::scheme::CUSTOM_DATA_TOMBSTONE_KEY)
                == local.iter_all_entries().next().unwrap().custom_data.get(crate::scheme::CUSTOM_DATA_TOMBSTONE_KEY),
            "本地墓碑应原样保留，继续传给其它设备"
        );

        // 远端在墓碑之后重新保存的方案：墓碑改回早先时间，远端方案项时间戳为 now → 严格更新
        let mut local_old_tomb = local.clone();
        {
            let mut e = local_old_tomb.entry_mut(lid).unwrap();
            e.custom_data
                .insert(crate::scheme::CUSTOM_DATA_TOMBSTONE_KEY.into(), tomb_item_epoch());
            e.times.last_modification = Some(Times::epoch());
        }
        let mut remote2 = remote.clone();
        {
            let rid = remote2.iter_all_entries().next().unwrap().id();
            let mut e = remote2.entry_mut(rid).unwrap();
            e.custom_data.insert(
                AUTOTYPE_KEY.into(),
                scheme_item_now("newer-remote-scheme"),
            );
            e.times.last_modification = Some(Times::now());
        }
        let out2 = merge_databases(&local_old_tomb, &remote2);
        let e2 = out2.db.iter_all_entries().next().unwrap();
        assert_eq!(
            custom_text(&e2.custom_data, AUTOTYPE_KEY),
            Some("newer-remote-scheme"),
            "墓碑之后远端重新保存的新方案应被采用"
        );
        assert!(
            !e2.custom_data.contains_key(crate::scheme::CUSTOM_DATA_TOMBSTONE_KEY),
            "新方案进来后墓碑应被清除"
        );
    }

    #[test]
    fn merge_remote_tombstone_removes_older_local_scheme() {
        // 反向：本地还留着旧方案（较早），远端已恢复跟随（墓碑较晚）→ 采用远端删除，本地方案被移除
        let (mut local, _) = make_db(&[("条目", "u", "p", 100)]);
        let lid = local.iter_all_entries().next().unwrap().id();
        let luuid = lid.uuid();
        {
            let mut e = local.entry_mut(lid).unwrap();
            e.custom_data
                .insert(AUTOTYPE_KEY.into(), scheme_item_epoch("local-scheme"));
        }
        let mut remote = make_remote_with_same_uuid(luuid, "条目", "u", "p", 100);
        {
            let rid = remote.iter_all_entries().next().unwrap().id();
            let mut e = remote.entry_mut(rid).unwrap();
            e.custom_data
                .insert(crate::scheme::CUSTOM_DATA_TOMBSTONE_KEY.into(), tomb_item_now());
        }

        let out = merge_databases(&local, &remote);
        assert!(out.changed, "远端更晚的删除应使合并结果变化");
        let e = out.db.iter_all_entries().next().unwrap();
        assert!(
            custom_text(&e.custom_data, AUTOTYPE_KEY).is_none(),
            "远端删除时间更晚时本地旧方案应被移除"
        );
        assert!(
            e.custom_data.contains_key(crate::scheme::CUSTOM_DATA_TOMBSTONE_KEY),
            "墓碑应随合并结果传播"
        );
    }

    #[test]
    fn sync_state_labels() {
        assert_eq!(SyncState::Disabled.label(), "未启用");
        assert!(SyncState::Busy("上传中".into()).is_busy());
        assert!(SyncState::Synced { version: 3, at: 0 }.label().contains("v3"));
        assert!(SyncState::Failed("超时".into()).label().contains("超时"));
    }

    #[test]
    fn baseline_tracks_version_and_sha() {
        let b = VaultBaseline {
            vault_id: "v1".into(),
            last_synced_version: 7,
            last_synced_sha256: "abc".into(),
            last_synced_keyfile_sha256: None,
        };
        assert_eq!(b.last_synced_version, 7);
        assert_eq!(b.last_synced_sha256, "abc");
    }
    // ---------------- 新增：方案选择 / 远端应用 / 合并 ----------------

    fn stub_vault(version: i64, bytes: &[u8], keyfile: Option<api::KeyfileInfo>) -> Vault {
        Vault {
            id: "v1".into(),
            name: "测试库".into(),
            file_name: "test.kdbx".into(),
            version,
            db: BlobInfo {
                size: bytes.len() as u64,
                sha256: api::sha256_hex(bytes),
                updated_at: "2026-12-24T00:00:00Z".into(),
            },
            keyfile,
            device_name: Some("PC".into()),
            created_at: "2026-12-20T00:00:00Z".into(),
            updated_at: "2026-12-24T00:00:00Z".into(),
            deleted_at: None,
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "onepass-engine-{tag}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn entry_titles(db: &Database) -> Vec<String> {
        db.iter_all_entries()
            .filter_map(|e| e.get_title().map(|s| s.to_string()))
            .collect()
    }

    #[test]
    fn keyfile_scheme_choice() {
        assert_eq!(keyfile_scheme_for(false, true), None);
        assert_eq!(keyfile_scheme_for(false, false), None);
        assert_eq!(keyfile_scheme_for(true, true), Some(Scheme::Master));
        assert_eq!(keyfile_scheme_for(true, false), Some(Scheme::Passphrase));
    }

    #[test]
    fn keyfile_action_decision() {
        let raw = b"raw-keyfile";
        let sha = api::sha256_hex(raw);
        assert_eq!(keyfile_action_for(None, false, None), KeyfileAction::Keep);
        assert_eq!(keyfile_action_for(Some(raw), false, None), KeyfileAction::Replace);
        assert_eq!(keyfile_action_for(None, true, None), KeyfileAction::Remove);
        assert_eq!(
            keyfile_action_for(Some(raw), true, Some(&sha)),
            KeyfileAction::Keep
        );
        assert_eq!(
            keyfile_action_for(Some(raw), true, Some("other")),
            KeyfileAction::Replace
        );
        assert_eq!(keyfile_action_for(Some(raw), true, None), KeyfileAction::Replace);
    }

    #[test]
    fn default_keyfile_path_uses_stem() {
        let p = default_keyfile_path(Path::new("/tmp/passwords.kdbx"));
        assert_eq!(p, Path::new("/tmp/passwords.key"));
    }

    #[test]
    fn apply_remote_merges_entries_by_uuid() {
        let dir = temp_dir("merge");
        let local_path = dir.join("local.kdbx");
        let remote_path = dir.join("remote.kdbx");
        let (mut local_db, _) = make_db(&[("本地条目", "u", "p", 0)]);
        kdbx::save_database(&mut local_db, &local_path, "pw", None).unwrap();
        let (mut remote_db, _) = make_db(&[("远端条目", "ru", "rp", 100)]);
        kdbx::save_database(&mut remote_db, &remote_path, "pw", None).unwrap();
        let remote_bytes = std::fs::read(&remote_path).unwrap();
        let vault = stub_vault(5, &remote_bytes, None);

        let out = apply_remote_bytes(&vault, &remote_bytes, &local_path, "pw", None, None, false)
            .unwrap();
        match out {
            DownloadOutcome::Applied {
                needs_reload,
                merged,
                added,
                conflicts,
                db_path,
                message,
                ..
            } => {
                assert!(needs_reload);
                assert!(merged);
                assert_eq!(added, 1);
                assert_eq!(conflicts, 0);
                assert_eq!(db_path, local_path);
                assert!(message.contains("已合并"), "message={message}");
            }
            other => panic!("期望 Applied，实际 {other:?}"),
        }

        let merged_db = kdbx::open_database(&local_path, "pw", None).unwrap();
        let titles = entry_titles(&merged_db);
        assert!(titles.contains(&"本地条目".to_string()));
        assert!(titles.contains(&"远端条目".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_remote_is_noop_when_local_already_identical() {
        let dir = temp_dir("same");
        let path = dir.join("same.kdbx");
        let (mut db, _) = make_db(&[("条目", "u", "p", 0)]);
        kdbx::save_database(&mut db, &path, "pw", None).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let vault = stub_vault(3, &bytes, None);

        let out = apply_remote_bytes(&vault, &bytes, &path, "pw", None, None, false).unwrap();
        match out {
            DownloadOutcome::Applied {
                needs_reload,
                merged,
                message,
                ..
            } => {
                assert!(!needs_reload);
                assert!(!merged);
                assert!(message.contains("一致"), "message={message}");
            }
            other => panic!("期望 Applied，实际 {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_remote_does_not_rewrite_when_content_already_matches() {
        let dir = temp_dir("semantically-same");
        let local_path = dir.join("local.kdbx");
        let remote_path = dir.join("remote.kdbx");
        // 同一个数据库存两次：UUID / 字段 / 时间戳完全相同，仅加密随机盐不同导致字节不同
        let mut db = crate::kdbx::new_database("测试");
        let root = db.root().id();
        let ef = crate::kdbx::EntryFields {
            title: "条目".into(),
            username: "u".into(),
            password: "p".into(),
            ..Default::default()
        };
        assert!(crate::kdbx::add_entry(&mut db, root, &ef).is_some());
        let mut remote_db = db.clone();
        kdbx::save_database(&mut db, &local_path, "pw", None).unwrap();
        kdbx::save_database(&mut remote_db, &remote_path, "pw", None).unwrap();
        let remote_bytes = std::fs::read(&remote_path).unwrap();
        let local_bytes_before = std::fs::read(&local_path).unwrap();
        assert_ne!(
            local_bytes_before, remote_bytes,
            "两次加密随机盐不同，字节应不同"
        );
        let vault = stub_vault(3, &remote_bytes, None);

        let out =
            apply_remote_bytes(&vault, &remote_bytes, &local_path, "pw", None, None, false).unwrap();
        match out {
            DownloadOutcome::Applied {
                needs_reload,
                merged,
                message,
                ..
            } => {
                assert!(!needs_reload, "内容一致时不应触发界面重载");
                assert!(!merged);
                assert!(message.contains("无需合并"), "message={message}");
            }
            other => panic!("期望 Applied，实际 {other:?}"),
        }
        assert_eq!(
            std::fs::read(&local_path).unwrap(),
            local_bytes_before,
            "内容一致时不应重写本地文件"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_remote_creates_new_file_with_restored_keyfile() {
        let dir = temp_dir("newfile");
        let keyfile_src = dir.join("src.key");
        let raw: Vec<u8> = (0u8..32).collect();
        std::fs::write(&keyfile_src, &raw).unwrap();
        let remote_path = dir.join("remote.kdbx");
        let (mut remote_db, _) = make_db(&[("远端条目", "u", "p", 100)]);
        kdbx::save_database(&mut remote_db, &remote_path, "pw", Some(&keyfile_src)).unwrap();
        let remote_bytes = std::fs::read(&remote_path).unwrap();
        let kf_info = api::KeyfileInfo {
            size: 10,
            sha256: "cd".into(),
            scheme: "master".into(),
            updated_at: "2026-12-24T00:00:00Z".into(),
        };
        let vault = stub_vault(2, &remote_bytes, Some(kf_info));
        let new_path = dir.join("new.kdbx");
        let new_kf = dir.join("new.key");

        let out = apply_remote_bytes(
            &vault,
            &remote_bytes,
            &new_path,
            "pw",
            None,
            Some((new_kf.clone(), raw.clone())),
            false,
        )
        .unwrap();
        match out {
            DownloadOutcome::Applied {
                needs_reload,
                keyfile_path,
                ..
            } => {
                assert!(needs_reload);
                assert_eq!(keyfile_path.as_deref(), Some(new_kf.as_path()));
            }
            other => panic!("期望 Applied，实际 {other:?}"),
        }
        assert_eq!(std::fs::read(&new_path).unwrap(), remote_bytes);
        assert_eq!(std::fs::read(&new_kf).unwrap(), raw);
        // 还原出的密钥文件应能打开新落盘的数据库
        let opened = kdbx::open_database(&new_path, "pw", Some(&new_kf)).unwrap();
        assert!(entry_titles(&opened).contains(&"远端条目".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_remote_writes_conflict_copy_when_local_unreadable() {
        let dir = temp_dir("conflict");
        let local_path = dir.join("broken.kdbx");
        std::fs::write(&local_path, b"not-a-kdbx").unwrap();
        let remote_path = dir.join("remote.kdbx");
        let (mut remote_db, _) = make_db(&[("远端条目", "u", "p", 100)]);
        kdbx::save_database(&mut remote_db, &remote_path, "pw", None).unwrap();
        let remote_bytes = std::fs::read(&remote_path).unwrap();
        let vault = stub_vault(8, &remote_bytes, None);

        let out = apply_remote_bytes(&vault, &remote_bytes, &local_path, "pw", None, None, false)
            .unwrap();
        match out {
            DownloadOutcome::ConflictCopy {
                copy_path, message, ..
            } => {
                assert!(copy_path.exists());
                assert!(copy_path.to_string_lossy().contains("远端 v8 冲突副本"));
                assert_eq!(std::fs::read(&copy_path).unwrap(), remote_bytes);
                assert!(message.contains("本地文件未改动"), "message={message}");
            }
            other => panic!("期望 ConflictCopy，实际 {other:?}"),
        }
        // 本地文件必须保持原样
        assert_eq!(std::fs::read(&local_path).unwrap(), b"not-a-kdbx");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_remote_overwrite_restores_snapshot() {
        let dir = temp_dir("overwrite");
        let local_path = dir.join("local.kdbx");
        let (mut local_db, _) = make_db(&[("新条目", "u", "p", 0)]);
        kdbx::save_database(&mut local_db, &local_path, "pw", None).unwrap();
        let remote_path = dir.join("remote.kdbx");
        let (mut remote_db, _) = make_db(&[("旧快照条目", "u", "p", 100)]);
        kdbx::save_database(&mut remote_db, &remote_path, "pw", None).unwrap();
        let remote_bytes = std::fs::read(&remote_path).unwrap();
        let vault = stub_vault(1, &remote_bytes, None);

        let out = apply_remote_bytes(&vault, &remote_bytes, &local_path, "pw", None, None, true)
            .unwrap();
        assert!(matches!(
            out,
            DownloadOutcome::Applied {
                needs_reload: true,
                ..
            }
        ));
        let opened = kdbx::open_database(&local_path, "pw", None).unwrap();
        let titles = entry_titles(&opened);
        assert!(titles.contains(&"旧快照条目".to_string()));
        assert!(!titles.contains(&"新条目".to_string()));
        // 原文件备份为 .bak
        let bak = {
            let mut s = local_path.as_os_str().to_os_string();
            s.push(".bak");
            PathBuf::from(s)
        };
        assert!(bak.exists(), "覆盖前应备份原文件为 .bak");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_remote_merge_replaces_keyfile_when_remote_changed_it() {
        let dir = temp_dir("kfchange");
        let local_path = dir.join("local.kdbx");
        let keyfile_path = dir.join("local.key");
        let old_raw = b"old-keyfile-bytes-0123456789abcdef".to_vec();
        let new_raw = b"new-keyfile-bytes-fedcba9876543210".to_vec();
        std::fs::write(&keyfile_path, &old_raw).unwrap();

        let (mut local_db, _) = make_db(&[("本地条目", "u", "p", 0)]);
        kdbx::save_database(&mut local_db, &local_path, "pw", Some(&keyfile_path)).unwrap();

        // 远端使用新密钥文件加密
        let new_tmp = dir.join("new.key");
        std::fs::write(&new_tmp, &new_raw).unwrap();
        let remote_path = dir.join("remote.kdbx");
        let (mut remote_db, _) = make_db(&[("远端条目", "u", "p", 100)]);
        kdbx::save_database(&mut remote_db, &remote_path, "pw", Some(&new_tmp)).unwrap();
        let remote_bytes = std::fs::read(&remote_path).unwrap();
        let kf_info = api::KeyfileInfo {
            size: 1,
            sha256: "cd".into(),
            scheme: "master".into(),
            updated_at: "2026-12-24T00:00:00Z".into(),
        };
        let vault = stub_vault(4, &remote_bytes, Some(kf_info));

        let out = apply_remote_bytes(
            &vault,
            &remote_bytes,
            &local_path,
            "pw",
            Some(&keyfile_path),
            Some((keyfile_path.clone(), new_raw.clone())),
            false,
        )
        .unwrap();
        assert!(matches!(
            out,
            DownloadOutcome::Applied { merged: true, .. }
        ));
        // 本地密钥文件已替换为新内容，旧密钥文件备份为 .bak
        assert_eq!(std::fs::read(&keyfile_path).unwrap(), new_raw);
        let mut bak = keyfile_path.as_os_str().to_os_string();
        bak.push(".bak");
        assert_eq!(std::fs::read(PathBuf::from(bak)).unwrap(), old_raw);
        // 用新密钥文件可以打开合并后的本地库，且两侧条目都在
        let opened = kdbx::open_database(&local_path, "pw", Some(&keyfile_path)).unwrap();
        let titles = entry_titles(&opened);
        assert!(titles.contains(&"本地条目".to_string()));
        assert!(titles.contains(&"远端条目".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
