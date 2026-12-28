//! KDBX（KeePass 2.x / KeePassXC / MacPass）数据库读写封装。
//!
//! 底层使用 `keepass` crate：
//!   - 读取：KDBX 3.1 / 4.0 / 4.1（以及旧版 KDB）
//!   - 写入：KDBX 4.1（AES-256 + Argon2id / 兼容 KeePass 2.x、KeePassXC、MacPass 0.8+）
//!
//! 同时提供：密钥文件生成（XML v2 / XML v1 / 32 字节二进制）、
//! 分组树与条目字段读写、Auto-Type 窗口匹配（对齐 MacPass 规则）与序列上下文构造。

use std::fs::File;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use keepass::config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig};
use keepass::db::{
    fields, AutoType, CustomDataValue, EntryId, GroupId, GroupRef, Times,
};
use keepass::error::{DatabaseKeyError, DatabaseOpenError};
use keepass::{Database, DatabaseKey, DatabaseVersion, CURRENT_TARGET_DATABASE_VERSION};
use rand::RngExt;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::scheme::{self, CompiledPlan, EffectiveScheme, Scheme, SchemeError, SchemeImpact, SchemeSource};
use crate::sequence::{self, SequenceContext};
use crate::urlmatch;

/// 列表中展示用的条目摘要
#[derive(Debug, Clone)]
pub struct EntryRow {
    pub id: EntryId,
    pub group_id: GroupId,
    /// 分组路径，空字符串表示根分组
    pub group_path: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub tags: String,
    pub has_password: bool,
}

/// 分组信息（用于侧栏分组树、移动条目与过滤）
#[derive(Debug, Clone)]
pub struct GroupInfo {
    pub id: GroupId,
    /// 完整路径，根分组为空字符串
    pub path: String,
    /// 分组名（不含父路径）
    pub name: String,
    /// 层级深度（根分组为 0）
    pub depth: usize,
    pub parent: Option<GroupId>,
    /// 直接包含的条目数
    pub entry_count: usize,
    /// 该分组是否启用 Auto-Type（None / Some(true) 表示启用）
    pub autotype_enabled: bool,
}

impl GroupInfo {
    pub fn display(&self) -> String {
        if self.path.is_empty() {
            "（根分组）".to_string()
        } else {
            self.path.clone()
        }
    }
}

/// 编辑区草稿（与 KDBX 条目字段一一对应）
#[derive(Debug, Clone)]
pub struct EntryFields {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    /// TOTP 配置（Base32 密钥或 otpauth:// 链接，对应 KDBX `otp` 字段）
    pub totp: String,
    /// 标签，界面用逗号分隔的文本
    pub tags: String,
    /// 自定义 Auto-Type 序列（空 = 继承分组 / 默认）
    pub autotype_sequence: String,
    /// 是否允许对此条目使用 Auto-Type（对应 KDBX AutoType.Enabled）
    pub autotype_enabled: bool,
}

impl Default for EntryFields {
    fn default() -> Self {
        Self {
            title: String::new(),
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            totp: String::new(),
            tags: String::new(),
            autotype_sequence: String::new(),
            autotype_enabled: true,
        }
    }
}

impl EntryFields {
    pub fn clear_secrets(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        self.password.clear();
        self.totp.zeroize();
        self.totp.clear();
    }
}

/// 密钥文件格式（与 MacPass 0.8 的生成策略一致：KDBX 4.1 → XML v2）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyfileFormat {
    /// KeePass 2.x 新版 XML 密钥文件（`<Data Hash="...">` 十六进制），推荐用于 KDBX 4.1
    XmlV2,
    /// 经典 XML v1 密钥文件（Base64 32 字节）
    XmlV1,
    /// 32 字节原始二进制密钥文件（兼容 KeePass 1.x 风格）
    Binary,
}

impl KeyfileFormat {
    pub const ALL: [KeyfileFormat; 3] =
        [KeyfileFormat::XmlV2, KeyfileFormat::XmlV1, KeyfileFormat::Binary];

    pub fn label(self) -> &'static str {
        match self {
            KeyfileFormat::XmlV2 => "XML v2（推荐，KDBX 4.x）",
            KeyfileFormat::XmlV1 => "XML v1（旧版兼容）",
            KeyfileFormat::Binary => "二进制 32 字节（KeePass 1.x）",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            KeyfileFormat::Binary => "key",
            _ => "keyx",
        }
    }
}

pub fn default_kdf() -> KdfConfig {
    // KDBX 4.1 默认使用 Argon2id；64 MiB 内存 / 8 轮，在普通 PC 上解锁约 0.3~0.8 秒
    KdfConfig::Argon2id {
        iterations: 8,
        memory: 64 * 1024 * 1024,
        parallelism: 4,
        version: argon2::Version::Version13,
    }
}

pub fn build_key(password: &str, keyfile: Option<&Path>) -> Result<DatabaseKey, String> {
    let mut key = DatabaseKey::new();
    if !password.is_empty() {
        key = key.with_password(password);
    }
    if let Some(kf) = keyfile {
        let mut f = File::open(kf).map_err(|e| format!("无法读取密钥文件：{e}"))?;
        key = key
            .with_keyfile(&mut f)
            .map_err(|e| format!("密钥文件无效：{e}"))?;
    }
    if key.is_empty() {
        return Err("请输入主密码，或选择一个密钥文件。".to_string());
    }
    Ok(key)
}

fn map_open_error(e: DatabaseOpenError) -> String {
    match e {
        DatabaseOpenError::Key(ke) => match ke {
            DatabaseKeyError::IncorrectKey => "主密码或密钥文件不正确。".to_string(),
            DatabaseKeyError::EmptyKey => "请输入主密码，或选择一个密钥文件。".to_string(),
            DatabaseKeyError::InvalidKeyFile | DatabaseKeyError::Xml(_) => {
                "密钥文件无法识别（支持 KeePass XML v1/v2 密钥文件、32 字节二进制密钥文件或任意文件）。"
                    .to_string()
            }
            DatabaseKeyError::Io(io) => format!("读取密钥文件失败：{io}"),
            other => format!("密钥错误：{other}"),
        },
        DatabaseOpenError::Io(io) => format!("读取文件失败：{io}"),
        DatabaseOpenError::UnsupportedVersion => {
            "不支持的数据库版本（支持 KDBX 3.1 / 4.x）。".to_string()
        }
        DatabaseOpenError::Cryptography(_) => {
            "解密失败：主密码错误，或文件数据已损坏。".to_string()
        }
        other => format!("无法打开数据库：{other}"),
    }
}

/// 打开 KDBX 数据库。`keyfile` 为 None 表示仅用主密码。
pub fn open_database(
    path: &Path,
    password: &str,
    keyfile: Option<&Path>,
) -> Result<Database, String> {
    let key = build_key(password, keyfile)?;
    let mut file = File::open(path).map_err(|e| format!("无法打开文件：{e}"))?;
    Database::open(&mut file, key).map_err(map_open_error)
}

/// 创建全新的空数据库（KDBX 4.1 / AES-256 / Argon2id）。
pub fn new_database(name: &str) -> Database {
    let mut cfg = DatabaseConfig::default();
    cfg.version = CURRENT_TARGET_DATABASE_VERSION;
    cfg.kdf_config = default_kdf();
    cfg.compression_config = CompressionConfig::GZip;
    cfg.inner_cipher_config = InnerCipherConfig::ChaCha20;
    let mut db = Database::with_config(cfg);
    db.meta.database_name = Some(name.to_string());
    db.meta.generator = Some("OnePass".to_string());
    // 根分组名称与数据库名保持一致（与 KeePass 行为一致）
    db.root_mut().name = name.to_string();
    db
}

/// 保存前把旧版本（KDBX 3.1 等）转换为可写出的 KDBX 4.1 配置。
/// 返回 true 表示发生了版本升级。
pub fn prepare_for_save(db: &mut Database) -> bool {
    if matches!(db.config.version, DatabaseVersion::KDB4(_)) {
        let _ = db.upgrade(); // KDBX 4.0 -> 4.1
        return false;
    }
    db.config.version = CURRENT_TARGET_DATABASE_VERSION;
    db.config.kdf_config = default_kdf();
    db.config.compression_config = CompressionConfig::GZip;
    db.config.inner_cipher_config = InnerCipherConfig::ChaCha20;
    true
}

fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// 原子保存：先写 `<file>.tmp`，旧文件备份为 `<file>.bak`，再替换目标文件。
pub fn save_database(
    db: &mut Database,
    path: &Path,
    password: &str,
    keyfile: Option<&Path>,
) -> Result<(), String> {
    let _upgraded = prepare_for_save(db);
    let key = build_key(password, keyfile)?;
    let mut buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    db.save(&mut buf, key).map_err(|e| format!("加密写出失败：{e}"))?;

    if path.exists() {
        let _ = std::fs::copy(path, sibling_path(path, ".bak"));
    }
    let tmp = sibling_path(path, ".tmp");
    std::fs::write(&tmp, &buf).map_err(|e| format!("写入临时文件失败：{e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("替换目标文件失败：{e}")
    })?;
    Ok(())
}

// ================= 密钥文件生成 =================

/// 生成 32 字节随机密钥（操作系统 CSPRNG）
fn random_key32() -> [u8; 32] {
    let mut key = [0u8; 32];
    let mut rng = rand::rng();
    for chunk in key.chunks_mut(4) {
        let v: u32 = rng.random();
        chunk.copy_from_slice(&v.to_le_bytes());
    }
    key
}

/// 生成并写入密钥文件。格式与 KeePass / MacPass / KeePassXC 互通。
pub fn generate_keyfile(path: &Path, format: KeyfileFormat) -> Result<(), String> {
    let key = random_key32();
    let bytes: Vec<u8> = match format {
        KeyfileFormat::Binary => key.to_vec(),
        KeyfileFormat::XmlV1 => {
            let b64 = base64::engine::general_purpose::STANDARD.encode(key);
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<KeyFile>\r\n\t<Meta>\r\n\t\t<Version>1.00</Version>\r\n\t</Meta>\r\n\t<Key>\r\n\t\t<Data>{b64}</Data>\r\n\t</Key>\r\n</KeyFile>\r\n"
            )
            .into_bytes()
        }
        KeyfileFormat::XmlV2 => {
            // XML v2：Data 文本为 32 字节密钥的十六进制（每 4 字节一组），Hash 属性为
            // SHA-256(key) 的前 4 字节大写十六进制（KeePass 2.47+ / KeePassXC / MacPass 0.8 格式）
            let digest = Sha256::digest(key);
            let hash = format!(
                "{:02X}{:02X}{:02X}{:02X}",
                digest[0], digest[1], digest[2], digest[3]
            );
            let mut grouped = String::new();
            for (i, chunk) in key.chunks(4).enumerate() {
                if i > 0 {
                    if i % 2 == 0 {
                        grouped.push_str("\r\n\t\t\t\t");
                    } else {
                        grouped.push(' ');
                    }
                }
                for b in chunk {
                    grouped.push_str(&format!("{b:02X}"));
                }
            }
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<KeyFile>\r\n\t<Meta>\r\n\t\t<Version>2.0</Version>\r\n\t</Meta>\r\n\t<Key>\r\n\t\t<Data Hash=\"{hash}\">\r\n\t\t\t\t{grouped}\r\n\t\t</Data>\r\n\t</Key>\r\n</KeyFile>\r\n"
            )
            .into_bytes()
        }
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| format!("无法创建密钥文件目录：{e}"))?;
        }
    }
    std::fs::write(path, bytes).map_err(|e| format!("写入密钥文件失败：{e}"))
}

// ================= 分组与条目读写 =================

/// 遍历数据库，生成条目列表与分组树（跳过回收站）。
pub fn collect_rows(db: &Database) -> (Vec<EntryRow>, Vec<GroupInfo>) {
    let mut rows = Vec::new();
    let mut groups = Vec::new();
    let recycle_id = db.recycle_bin().map(|g| g.id());
    let root = db.root();
    let root_enabled = root.enable_autotype.unwrap_or(true);
    groups.push(GroupInfo {
        id: root.id(),
        path: String::new(),
        name: root.name.clone(),
        depth: 0,
        parent: None,
        entry_count: root.entries().count(),
        autotype_enabled: root_enabled,
    });
    walk(&root, "", 0, recycle_id, &mut rows, &mut groups);
    (rows, groups)
}

fn walk(
    g: &GroupRef<'_>,
    prefix: &str,
    depth: usize,
    recycle_id: Option<GroupId>,
    rows: &mut Vec<EntryRow>,
    groups: &mut Vec<GroupInfo>,
) {
    for e in g.entries() {
        let tags = e.tags.join(", ");
        let password = e.get(fields::PASSWORD).unwrap_or("");
        rows.push(EntryRow {
            id: e.id(),
            group_id: g.id(),
            group_path: prefix.to_string(),
            title: e.get(fields::TITLE).unwrap_or("").to_string(),
            username: e.get(fields::USERNAME).unwrap_or("").to_string(),
            url: e.get(fields::URL).unwrap_or("").to_string(),
            tags,
            has_password: !password.is_empty(),
        });
    }
    for child in g.groups() {
        if Some(child.id()) == recycle_id {
            continue;
        }
        let name = child.name.clone();
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        groups.push(GroupInfo {
            id: child.id(),
            path: path.clone(),
            name,
            depth: depth + 1,
            parent: Some(g.id()),
            entry_count: child.entries().count(),
            autotype_enabled: child.enable_autotype.unwrap_or(true),
        });
        walk(&child, &path, depth + 1, recycle_id, rows, groups);
    }
}

pub fn entry_fields(db: &Database, id: EntryId) -> Option<EntryFields> {
    let e = db.iter_all_entries().find(|e| e.id() == id)?;
    Some(EntryFields {
        title: e.get(fields::TITLE).unwrap_or("").to_string(),
        username: e.get(fields::USERNAME).unwrap_or("").to_string(),
        password: e.get(fields::PASSWORD).unwrap_or("").to_string(),
        url: e.get(fields::URL).unwrap_or("").to_string(),
        notes: e.get(fields::NOTES).unwrap_or("").to_string(),
        totp: crate::totp::entry_text(&e),
        tags: e.tags.join(", "),
        autotype_sequence: e
            .autotype
            .as_ref()
            .and_then(|a| a.default_sequence.clone())
            .unwrap_or_default(),
        autotype_enabled: e.autotype.as_ref().map(|a| a.enabled).unwrap_or(true),
    })
}

/// 解析界面输入的标签文本（支持中英文逗号、分号、换行分隔）
pub fn parse_tags(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in s.split([',', '，', ';', '；', '\n']) {
        let t = part.trim();
        if !t.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(t)) {
            out.push(t.to_string());
        }
    }
    out
}

/// 条目的可编辑内容快照（用于判断一次写回是否真的改变了内容）
///
/// 只有内容真的变化时才刷新 `last_modification`：同步合并依赖该时间戳判断新旧，
/// 旧版本从未在编辑时更新它，导致合并时「两边时间相同、本地永远胜出」。
fn editable_snapshot(
    e: &keepass::db::EntryMut<'_>,
) -> (
    String,
    String,
    String,
    String,
    String,
    Vec<String>,
    bool,
    Option<String>,
    String,
    bool,
) {
    (
        e.get(fields::TITLE).unwrap_or("").to_string(),
        e.get(fields::USERNAME).unwrap_or("").to_string(),
        e.get(fields::PASSWORD).unwrap_or("").to_string(),
        e.get(fields::URL).unwrap_or("").to_string(),
        e.get(fields::NOTES).unwrap_or("").to_string(),
        e.tags.clone(),
        e.autotype.as_ref().map(|a| a.enabled).unwrap_or(true),
        e.autotype
            .as_ref()
            .and_then(|a| a.default_sequence.clone()),
        crate::totp::entry_text(e),
        crate::totp::has_legacy_fields(e),
    )
}

fn write_fields(e: &mut keepass::db::EntryMut<'_>, f: &EntryFields) -> bool {
    let before = editable_snapshot(e);
    e.set_unprotected(fields::TITLE, f.title.as_str());
    e.set_unprotected(fields::USERNAME, f.username.as_str());
    e.set_protected(fields::PASSWORD, f.password.as_str());
    e.set_unprotected(fields::URL, f.url.as_str());
    e.set_unprotected(fields::NOTES, f.notes.as_str());
    e.tags = parse_tags(&f.tags);

    // TOTP：写入标准的受保护 `otp` 字段，并清理旧版 TOTP 字段（迁移）
    let want_totp = f.totp.trim();
    if want_totp.is_empty() {
        e.fields.remove(crate::totp::FIELD_OTP);
    } else {
        e.set_protected(crate::totp::FIELD_OTP, want_totp);
    }
    crate::totp::clear_legacy_fields(e);

    // Auto-Type：仅调整 default_sequence / enabled，保留窗口关联（associations）
    let want_seq = f.autotype_sequence.trim();
    if !f.autotype_enabled {
        let a = e.autotype.get_or_insert_with(AutoType::default);
        a.enabled = false;
        if want_seq.is_empty() {
            a.default_sequence = None;
        } else {
            a.default_sequence = Some(want_seq.to_string());
        }
    } else if !want_seq.is_empty() {
        let a = e.autotype.get_or_insert_with(|| AutoType {
            enabled: true,
            ..Default::default()
        });
        a.enabled = true;
        a.default_sequence = Some(want_seq.to_string());
    } else if let Some(a) = e.autotype.as_mut() {
        a.enabled = true;
        a.default_sequence = None;
    }
    editable_snapshot(e) != before
}

/// 更新条目字段；返回是否真的写入了变化（内容完全一致时返回 false，不改时间戳、不触发保存上传）
pub fn update_entry(db: &mut Database, id: EntryId, f: &EntryFields) -> bool {
    let mut changed = false;
    db.foreach_entry_mut(|mut e| {
        if e.id() == id {
            e.edit(|e| {
                // 规范要求编辑条目时刷新 last_modification（同步合并据此判断新旧）；
                // 没有实际变化时不刷新，避免只是选中/自动输入就把条目变「新」而压过其它设备的修改。
                if write_fields(e, f) {
                    e.times.last_modification = Some(Times::now());
                    changed = true;
                }
            });
        }
    });
    changed
}

pub fn add_entry(db: &mut Database, group: GroupId, f: &EntryFields) -> Option<EntryId> {
    let mut g = db.group_mut(group)?;
    let mut e = g.add_entry();
    let id = e.id();
    e.edit(|e| {
        write_fields(e, f);
        e.times.last_modification = Some(Times::now());
    });
    Some(id)
}

pub fn delete_entry(db: &mut Database, id: EntryId) -> bool {
    let mut uuid = None;
    db.foreach_entry_mut(|e| {
        if e.id() == id {
            uuid = Some(e.id().uuid());
            e.remove();
        }
    });
    if let Some(u) = uuid {
        // 记录删除墓碑（KDBX DeletedObjects），同步合并据此把删除传播到其它设备
        db.deleted_objects.insert(u, Some(Times::now()));
        true
    } else {
        false
    }
}

pub fn move_entry(db: &mut Database, id: EntryId, group: GroupId) -> bool {
    // 已经在目标分组：不写入 location_changed，避免无意义的「有未保存的更改」与同步版本
    if db
        .group(group)
        .is_some_and(|g| g.entries().any(|e| e.id() == id))
    {
        return false;
    }
    let mut ok = false;
    db.foreach_entry_mut(|mut e| {
        if e.id() == id {
            if e.move_to(group).is_ok() {
                // 位置变更单独用 location_changed 记录，供合并判断哪一侧的移动更晚
                e.times.location_changed = Some(Times::now());
                ok = true;
            }
        }
    });
    ok
}

// ---- 分组管理 ----

/// 递归收集一个分组及其全部子分组 / 条目的 UUID（删除分组前用于写墓碑）
fn collect_group_uuids(
    g: GroupRef<'_>,
    group_uuids: &mut Vec<uuid::Uuid>,
    entry_uuids: &mut Vec<uuid::Uuid>,
) {
    group_uuids.push(g.id().uuid());
    for e in g.entries() {
        entry_uuids.push(e.id().uuid());
    }
    for sub in g.groups() {
        collect_group_uuids(sub, group_uuids, entry_uuids);
    }
}

pub fn add_group(db: &mut Database, parent: GroupId, name: &str) -> Option<GroupId> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut g = db.group_mut(parent)?;
    let mut child = g.add_group();
    child.name = name.to_string();
    let id = child.id();
    Some(id)
}

pub fn rename_group(db: &mut Database, id: GroupId, name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() || id == db.root().id() {
        return false;
    }
    if let Some(mut g) = db.group_mut(id) {
        if g.name == name {
            return false;
        }
        g.name = name.to_string();
        true
    } else {
        false
    }
}

/// 删除分组及其所有子分组和条目（根分组不可删除），并为整棵子树写入删除墓碑
pub fn delete_group(db: &mut Database, id: GroupId) -> bool {
    if id == db.root().id() {
        return false;
    }
    let mut group_uuids = Vec::new();
    let mut entry_uuids = Vec::new();
    if let Some(g) = db.group(id) {
        collect_group_uuids(g, &mut group_uuids, &mut entry_uuids);
    }
    let removed = match db.group_mut(id) {
        Some(g) => {
            g.remove();
            true
        }
        None => false,
    };
    if removed {
        let now = Times::now();
        for u in entry_uuids.into_iter().chain(group_uuids.into_iter()) {
            db.deleted_objects.insert(u, Some(now));
        }
    }
    removed
}

/// 把条目移动到回收站（若数据库没有回收站分组则创建）
pub fn move_entry_to_recycle_bin(db: &mut Database, id: EntryId) -> bool {
    let bin = match db.recycle_bin().map(|g| g.id()) {
        Some(b) => b,
        None => {
            let mut root = db.root_mut();
            let mut g = root.add_group();
            g.name = "Recycle Bin".to_string();
            g.id()
        }
    };
    move_entry(db, id, bin)
}

// ================= URL 识别与 Auto-Type 窗口匹配 =================

/// 窗口匹配策略（对齐 MacPass 偏好设置中的开关）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MatchOptions {
    /// 条目的窗口关联（精确 / 通配符 `*` / `/正则/`）
    pub associations: bool,
    /// 条目 Title 与窗口标题双向子串匹配
    pub title: bool,
    /// 窗口标题包含条目 URL
    pub url: bool,
    /// 窗口标题包含条目 URL 的主机名（含可注册域名）
    pub host: bool,
    /// 窗口标题包含条目任意标签
    pub tag: bool,
}

impl Default for MatchOptions {
    fn default() -> Self {
        Self {
            associations: true,
            title: true,
            url: true,
            host: true,
            tag: true,
        }
    }
}

/// Auto-Type 候选条目（含明文密码；用后应尽快丢弃 / 擦除）
#[derive(Debug, Clone)]
pub struct AutoTypeCandidate {
    pub id: EntryId,
    pub group_id: GroupId,
    pub group_path: String,
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub url: String,
    pub tags: Vec<String>,
    /// 命中的序列模板（关联 > 条目 > 分组 > 默认 None）
    pub sequence: Option<String>,
    /// 生效的自动输入方案（按继承链解析；窗口关联带非空序列时覆盖为单步旧版方案）
    pub effective: EffectiveScheme,
    /// 匹配分（越高越具体）
    pub score: i32,
    /// 命中原因（中文，用于选择/确认弹窗）
    pub reasons: Vec<&'static str>,
}

/// 通配符匹配：`*` 匹配任意长度字符（输入均已小写）
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// 窗口关联是否命中：`/regex/` 正则、含 `*` 通配符、或精确匹配（均忽略大小写）
fn association_matches(pattern: &str, wt_lower: &str) -> bool {
    let p = pattern.trim().to_lowercase();
    if p.is_empty() {
        return false;
    }
    if p.len() >= 2 && p.starts_with('/') && p.ends_with('/') {
        let inner = &p[1..p.len() - 1];
        if let Ok(re) = RegexBuilder::new(inner).case_insensitive(true).build() {
            return re.is_match(wt_lower);
        }
        return false;
    }
    if p.contains('*') {
        return wildcard_match(&p, wt_lower);
    }
    wt_lower == p
}

struct Inherited {
    enabled: bool,
    sequence: Option<String>,
}

fn collect_candidates(
    g: &GroupRef<'_>,
    prefix: &str,
    inherited: &Inherited,
    recycle_id: Option<GroupId>,
    opts: &MatchOptions,
    wt_lower: &str,
    page: Option<&urlmatch::UrlInfo>,
    out: &mut Vec<AutoTypeCandidate>,
) {
    let group_enabled = inherited.enabled && g.enable_autotype.unwrap_or(true);
    let group_seq = g
        .default_autotype_sequence
        .as_ref()
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .or_else(|| inherited.sequence.clone());
    let cur = Inherited {
        enabled: group_enabled,
        sequence: group_seq,
    };

    for e in g.entries() {
        let entry_enabled = cur.enabled && e.autotype.as_ref().map(|a| a.enabled).unwrap_or(true);
        if !entry_enabled {
            continue;
        }
        let username = e.get(fields::USERNAME).unwrap_or("").to_string();
        let password = Zeroizing::new(e.get(fields::PASSWORD).unwrap_or("").to_string());
        if username.is_empty() && password.is_empty() && !entry_has_own_scheme(&e) {
            continue;
        }
        let title = e.get(fields::TITLE).unwrap_or("").to_string();
        let url = e.get(fields::URL).unwrap_or("").to_string();
        let tags = e.tags.clone();
        let mut effective = resolve_entry_from(g.database(), &e, e.id(), g.id());

        let mut score: i32 = 0;
        let mut reasons: Vec<&'static str> = Vec::new();
        let mut seq_override: Option<String> = None;
        let entry_seq = e
            .autotype
            .as_ref()
            .and_then(|a| a.default_sequence.as_ref())
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .or_else(|| cur.sequence.clone());
        let mut chosen_seq = entry_seq;

        // 1) 窗口关联（最高优先级，可携带专属序列）
        if opts.associations {
            if let Some(at) = &e.autotype {
                for assoc in &at.associations {
                    if association_matches(&assoc.window, wt_lower) {
                        let s = 1000 + assoc.window.chars().count() as i32;
                        if s > score {
                            score = s;
                        }
                        if !reasons.contains(&"窗口关联") {
                            reasons.push("窗口关联");
                        }
                        if !assoc.sequence.trim().is_empty() {
                            seq_override = Some(assoc.sequence.clone());
                        }
                        break;
                    }
                }
            }
        }

        // 2) 标题双向子串匹配（忽略大小写，长度至少 2）
        if opts.title {
            let t = title.trim().to_lowercase();
            let tlen = t.chars().count() as i32;
            if tlen >= 2 {
                if wt_lower.contains(&t) {
                    let s = 200 + tlen.min(30) * 4;
                    if s > score {
                        score = s;
                    }
                    if !reasons.contains(&"标题") {
                        reasons.push("标题");
                    }
                } else {
                    let wlen = wt_lower.chars().count() as i32;
                    if wlen >= 2 && t.contains(wt_lower) {
                        let s = 150 + wlen.min(25) * 4;
                        if s > score {
                            score = s;
                        }
                        if !reasons.contains(&"标题") {
                            reasons.push("标题");
                        }
                    }
                }
            }
        }

        // 3) URL / Host 匹配
        if (opts.url || opts.host) && !url.trim().is_empty() {
            if let Some(info) = urlmatch::parse(&url) {
                if let Some(page) = page {
                    // 已知页面真实 URL（浏览器地址栏探测）：直接与条目 URL / 主机比对
                    if opts.url {
                        let raw_l = info.raw.to_lowercase();
                        let page_raw = page.raw.to_lowercase();
                        // 地址栏 / 探测得到的页面地址可能补全了与条目不同的 scheme
                        // （如页面实为 http，补全为 https），去掉 scheme 后相等同样算命中。
                        let ns_l = info.without_scheme.to_lowercase();
                        let page_ns = page.without_scheme.to_lowercase();
                        let base = if page_raw == raw_l || page_ns == ns_l {
                            Some(470)
                        } else if (raw_l.chars().count() >= 8 && page_raw.contains(&raw_l))
                            || (ns_l.chars().count() >= 8 && page_ns.contains(&ns_l))
                        {
                            Some(440)
                        } else {
                            None
                        };
                        if let Some(b) = base {
                            let s = b + raw_l.chars().count() as i32;
                            if s > score {
                                score = s;
                            }
                            if !reasons.contains(&"网址") {
                                reasons.push("网址");
                            }
                        }
                    }
                    if opts.host {
                        let mut best_host = 0i32;
                        let page_host = page.host.to_lowercase();
                        let page_no_www = page.host_no_www.to_lowercase();
                        let page_reg = page.registrable.to_lowercase();
                        let host = info.host.to_lowercase();
                        let no_www = info.host_no_www.to_lowercase();
                        let reg = info.registrable.to_lowercase();
                        if page_host == host {
                            best_host = best_host.max(420 + host.chars().count() as i32);
                        } else if page_no_www == no_www {
                            best_host = best_host.max(410 + no_www.chars().count() as i32);
                        } else if page_reg == reg && reg.chars().count() >= 4 {
                            best_host = best_host.max(370 + reg.chars().count() as i32);
                        }
                        if best_host > score {
                            score = best_host;
                        }
                        if best_host > 0 && !reasons.contains(&"主机") {
                            reasons.push("主机");
                        }
                    }
                } else {
                    // 未知页面 URL：退回到“窗口标题包含条目 URL / 主机”的 MacPass 规则
                    if opts.url {
                        let raw_l = info.raw.to_lowercase();
                        if raw_l.chars().count() >= 4 && wt_lower.contains(&raw_l) {
                            let s = 340 + raw_l.chars().count() as i32;
                            if s > score {
                                score = s;
                            }
                            if !reasons.contains(&"URL") {
                                reasons.push("URL");
                            }
                        } else {
                            // 去掉方案的写法（如 "github.com/login"）：仅在确实包含路径/查询等
                            // 强特征时才直接做子串匹配；纯主机名/域名交给 host 规则做边界校验，
                            // 避免 "evil-example.com" 命中 "example.com"。
                            let no_scheme = info.without_scheme.to_lowercase();
                            let strong = no_scheme.contains('/')
                                || no_scheme.contains('?')
                                || no_scheme.contains('#');
                            if strong
                                && no_scheme.chars().count() >= 4
                                && wt_lower.contains(&no_scheme)
                            {
                                let s = 320 + no_scheme.chars().count() as i32;
                                if s > score {
                                    score = s;
                                }
                                if !reasons.contains(&"URL") {
                                    reasons.push("URL");
                                }
                            }
                        }
                    }
                    if opts.host {
                        let mut best_host = 0i32;
                        let host = info.host.to_lowercase();
                        if urlmatch::contains_domain(wt_lower, &host) {
                            best_host = best_host.max(290 + host.chars().count() as i32);
                        }
                        let no_www = info.host_no_www.to_lowercase();
                        if no_www != host && urlmatch::contains_domain(wt_lower, &no_www) {
                            best_host = best_host.max(285 + no_www.chars().count() as i32);
                        }
                        let reg = info.registrable.to_lowercase();
                        if reg.chars().count() >= 4
                            && reg != no_www
                            && reg != host
                            && urlmatch::contains_domain(wt_lower, &reg)
                        {
                            best_host = best_host.max(250 + reg.chars().count() as i32);
                        }
                        if best_host > score {
                            score = best_host;
                        }
                        if best_host > 0 && !reasons.contains(&"主机") {
                            reasons.push("主机");
                        }
                    }
                }
            }
        }

        // 4) 标签匹配
        if opts.tag {
            for tag in &tags {
                let t = tag.trim().to_lowercase();
                if t.chars().count() >= 2 && wt_lower.contains(&t) {
                    let s = 170 + t.chars().count() as i32;
                    if s > score {
                        score = s;
                    }
                    if !reasons.contains(&"标签") {
                        reasons.push("标签");
                    }
                    break;
                }
            }
        }

        if score <= 0 {
            continue;
        }
        if let Some(seq) = seq_override {
            chosen_seq = Some(seq.clone());
            effective = EffectiveScheme::from_legacy(
                Scheme::legacy(&seq, "窗口关联序列"),
                SchemeSource::Association { entry_id: e.id() },
            );
        }
        out.push(AutoTypeCandidate {
            id: e.id(),
            group_id: g.id(),
            group_path: prefix.to_string(),
            title,
            username,
            password,
            url,
            tags,
            sequence: chosen_seq,
            effective,
            score,
            reasons,
        });
    }

    for child in g.groups() {
        if Some(child.id()) == recycle_id {
            continue;
        }
        let name = child.name.clone();
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        collect_candidates(&child, &path, &cur, recycle_id, opts, wt_lower, page, out);
    }
}

/// 按窗口标题匹配全部候选条目，按匹配分降序返回（同分时 `preferred` 优先）。
pub fn match_window_autotype(
    db: &Database,
    window_title: &str,
    opts: &MatchOptions,
    preferred: Option<EntryId>,
) -> Vec<AutoTypeCandidate> {
    match_autotype(db, window_title, None, opts, preferred)
}

/// 综合窗口标题与（可选的）浏览器页面真实 URL 匹配候选条目。
///
/// 分值优先级：窗口关联 1000+ > 页面 URL 440+ / 页面主机 370+ > 标题 150–320 > 标签 170+。
/// `page_url` 为 None 时退化为纯窗口标题匹配（含“窗口标题包含条目 URL / 主机”规则）。
pub fn match_autotype(
    db: &Database,
    window_title: &str,
    page_url: Option<&str>,
    opts: &MatchOptions,
    preferred: Option<EntryId>,
) -> Vec<AutoTypeCandidate> {
    let wt = window_title.trim().to_lowercase();
    let page = page_url
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .and_then(urlmatch::parse);
    if wt.is_empty() && page.is_none() {
        return Vec::new();
    }
    let recycle_id = db.recycle_bin().map(|g| g.id());
    let root = db.root();
    let mut list = Vec::new();
    collect_candidates(
        &root,
        "",
        &Inherited {
            enabled: true,
            sequence: None,
        },
        recycle_id,
        opts,
        &wt,
        page.as_ref(),
        &mut list,
    );
    list.sort_by(|a, b| b.score.cmp(&a.score));
    if let Some(pref) = preferred {
        if let Some(top) = list.first().map(|c| c.score) {
            if let Some(pos) = list.iter().position(|c| c.id == pref && c.score == top) {
                let c = list.remove(pos);
                list.insert(0, c);
            }
        }
    }
    list
}

/// 构造用于渲染 Auto-Type 序列的上下文
pub fn build_sequence_context(db: &Database, id: EntryId, db_path: &Path) -> Option<SequenceContext> {
    let e = db.iter_all_entries().find(|e| e.id() == id)?;
    let group = e.parent();

    // 构建分组路径与分组备注
    let mut names: Vec<String> = Vec::new();
    let mut cur_id = Some(group.id());
    let mut group_notes = String::new();
    let mut first = true;
    while let Some(gid) = cur_id {
        let Some(g) = db.group(gid) else { break };
        if first {
            group_notes = g.notes.clone().unwrap_or_default();
            first = false;
        }
        names.push(g.name.clone());
        cur_id = g.parent().map(|p| p.id());
    }
    names.reverse();
    // 根分组名不计入路径（与 collect_rows 的路径约定一致）
    let path_parts: Vec<String> = if names.len() <= 1 {
        Vec::new()
    } else {
        names[1..].to_vec()
    };
    let group_path = path_parts.join("/");
    let group_name = names.last().cloned().unwrap_or_default();

    // 自定义字段（非标准字段）
    let mut custom_fields: Vec<(String, String)> = Vec::new();
    for key in e.fields.keys() {
        let k = key.as_str();
        if k == fields::TITLE
            || k == fields::USERNAME
            || k == fields::PASSWORD
            || k == fields::URL
            || k == fields::NOTES
        {
            continue;
        }
        if let Some(v) = e.get(k) {
            custom_fields.push((k.to_string(), v.to_string()));
        }
    }
    custom_fields.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));

    let db_path_s = db_path.display().to_string();
    let db_dir = db_path
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let db_name = db_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let db_ext = db_path
        .extension()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let uuid = e.id().uuid().hyphenated().to_string().to_uppercase();
    // {TOTP}：条目配了两步验证时输入当前验证码，没有则为空串
    let totp_code = crate::totp::from_entry(&e)
        .map(|c| crate::totp::code(&c, crate::totp::now_unix()))
        .unwrap_or_default();

    Some(SequenceContext {
        title: e.get(fields::TITLE).unwrap_or("").to_string(),
        username: e.get(fields::USERNAME).unwrap_or("").to_string(),
        password: e.get(fields::PASSWORD).unwrap_or("").to_string(),
        url: e.get(fields::URL).unwrap_or("").to_string(),
        notes: e.get(fields::NOTES).unwrap_or("").to_string(),
        uuid,
        group: group_name,
        group_path,
        group_notes,
        db_path: db_path_s,
        db_dir,
        db_name,
        db_ext,
        totp: totp_code,
        custom_fields,
    })
}

/// 编译某条目的 Auto-Type 序列（`template` 为空时使用默认序列）
pub fn compile_autotype(
    db: &Database,
    id: EntryId,
    db_path: &Path,
    template: Option<&str>,
) -> Result<Vec<sequence::Action>, String> {
    let ctx = build_sequence_context(db, id, db_path).ok_or_else(|| "找不到条目".to_string())?;
    sequence::compile(template.unwrap_or(sequence::DEFAULT_SEQUENCE), &ctx)
}

// ================= 自动输入方案：继承解析 / 保存 / 影响面 =================

/// 该条目自身是否设置了自动输入方案（新方案 / 旧版自定义序列 / 带序列的窗口关联）。
fn entry_has_own_scheme(e: &keepass::db::Entry) -> bool {
    if scheme::stored_has_scheme(&e.custom_data) {
        return true;
    }
    if let Some(a) = &e.autotype {
        if a.default_sequence
            .as_ref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            return true;
        }
        if a.associations.iter().any(|x| !x.sequence.trim().is_empty()) {
            return true;
        }
    }
    false
}

/// 分组自身 → 向上直到根（不含根）的 id 链；根分组返回空。
fn group_chain_ids(db: &Database, gid: GroupId) -> Vec<GroupId> {
    let mut out = Vec::new();
    let mut cur = db.group(gid);
    while let Some(g) = cur {
        let parent_id = g.parent().map(|p| p.id());
        if parent_id.is_none() {
            break; // 根分组不计入链
        }
        out.push(g.id());
        cur = parent_id.and_then(|id| db.group(id));
    }
    out
}

/// 某分组的来源标签（根分组 = 全局设置；否则带路径的分组来源）。
pub fn group_source(db: &Database, gid: GroupId) -> SchemeSource {
    let Some(g) = db.group(gid) else {
        return SchemeSource::Builtin;
    };
    if g.parent().is_none() {
        return SchemeSource::Global { group_id: gid };
    }
    let name = g.name.clone();
    let mut chain = group_chain_ids(db, gid);
    chain.reverse(); // 从顶层分组到自身
    let path = chain
        .iter()
        .filter_map(|id| db.group(*id))
        .map(|x| x.name.clone())
        .collect::<Vec<_>>()
        .join("/");
    SchemeSource::Group {
        group_id: gid,
        name,
        path,
    }
}

/// 分组层的继承解析（不含条目层）：
/// 自身→根的「新方案」优先；再看自身→根的「旧版分组序列」；最后根（全局）新方案 → 旧版全局 → 内置。
fn resolve_group_layer(db: &Database, gid: GroupId) -> EffectiveScheme {
    let chain = group_chain_ids(db, gid);
    // 1) 新方案：最近的分组优先（自下而上）
    for id in &chain {
        let Some(g) = db.group(*id) else { continue };
        if let Some(r) = scheme::read_custom(&g.custom_data) {
            let src = group_source(db, *id);
            return match r {
                Ok(s) => EffectiveScheme::custom(s, src),
                Err(e) => EffectiveScheme::broken(e, src),
            };
        }
    }
    // 2) 旧版分组序列：最近的分组优先
    for id in &chain {
        let Some(g) = db.group(*id) else { continue };
        if let Some(seq) = g
            .default_autotype_sequence
            .as_ref()
            .filter(|s| !s.trim().is_empty())
        {
            return EffectiveScheme::from_legacy(
                Scheme::legacy(seq, "旧版分组序列"),
                group_source(db, *id),
            );
        }
    }
    // 3) 根分组（全局设置）
    let root = db.root();
    let gsrc = SchemeSource::Global {
        group_id: root.id(),
    };
    if let Some(r) = scheme::read_custom(&root.custom_data) {
        return match r {
            Ok(s) => EffectiveScheme::custom(s, gsrc),
            Err(e) => EffectiveScheme::broken(e, gsrc),
        };
    }
    if let Some(seq) = root
        .default_autotype_sequence
        .as_ref()
        .filter(|s| !s.trim().is_empty())
    {
        return EffectiveScheme::from_legacy(Scheme::legacy(seq, "旧版全局序列"), gsrc);
    }
    EffectiveScheme::builtin()
}

/// 解析条目生效方案：条目新方案 → 条目旧版序列 → 分组层（新方案、旧版、全局、内置）。
pub fn resolve_entry_from(
    db: &Database,
    entry: &keepass::db::EntryRef<'_>,
    entry_id: EntryId,
    parent_id: GroupId,
) -> EffectiveScheme {
    let src = SchemeSource::Entry { entry_id };
    if let Some(r) = scheme::read_custom(&entry.custom_data) {
        return match r {
            Ok(s) => EffectiveScheme::custom(s, src),
            Err(e) => EffectiveScheme::broken(e, src),
        };
    }
    if let Some(seq) = entry
        .autotype
        .as_ref()
        .and_then(|a| a.default_sequence.as_ref())
        .filter(|s| !s.trim().is_empty())
    {
        return EffectiveScheme::from_legacy(Scheme::legacy(seq, "旧版自定义序列"), src);
    }
    resolve_group_layer(db, parent_id)
}

/// 解析某条目最终生效的自动输入方案。找不到条目时返回 `None`。
pub fn effective_scheme(db: &Database, entry_id: EntryId) -> Option<EffectiveScheme> {
    let e = db.entry(entry_id)?;
    let parent_id = e.parent().id();
    Some(resolve_entry_from(db, &e, entry_id, parent_id))
}

/// 解析某个分组（或根分组）在「不改动下层」时的生效方案（供分组方案编辑器展示）。
pub fn effective_group_scheme(db: &Database, group_id: GroupId) -> Option<EffectiveScheme> {
    db.group(group_id)?;
    Some(resolve_group_layer(db, group_id))
}

/// 编译生效方案。若生效层数据损坏（`eff.error`），直接返回错误，绝不回退执行其它方案。
pub fn compile_effective_plan(
    db: &Database,
    entry_id: EntryId,
    db_path: &Path,
    eff: &EffectiveScheme,
    window_title: &str,
) -> Result<CompiledPlan, SchemeError> {
    if let Some(err) = &eff.error {
        return Err(err.clone());
    }
    let not_found = || {
        SchemeError::whole(
            "找不到条目",
            "条目可能已被删除或移动。请刷新列表后重试。",
        )
    };
    let e = db.entry(entry_id).or_else(|| db.iter_all_entries().find(|x| x.id() == entry_id)).ok_or_else(not_found)?;
    let tags = e.tags.clone();
    let ctx = build_sequence_context(db, entry_id, db_path).ok_or_else(not_found)?;
    scheme::compile_scheme(&eff.scheme, &ctx, window_title, &tags)
}

/// 解析并编译某条目当前生效的方案（窗口标题未知时传空串：标题类条件会被判为不满足）。
pub fn compile_entry_plan(
    db: &Database,
    entry_id: EntryId,
    db_path: &Path,
    window_title: &str,
) -> Option<Result<CompiledPlan, SchemeError>> {
    let eff = effective_scheme(db, entry_id)?;
    Some(compile_effective_plan(db, entry_id, db_path, &eff, window_title))
}

/// 保存条目的单独方案：写 `custom_data`，清掉旧版 `default_sequence`，刷新修改时间。
/// 返回是否有实际变化。
pub fn save_entry_scheme(db: &mut Database, entry_id: EntryId, scheme: &Scheme) -> bool {
    let json = match scheme::to_json(scheme) {
        Ok(j) => j,
        Err(_) => return false,
    };
    let mut changed = false;
    db.foreach_entry_mut(|mut e| {
        if e.id() == entry_id {
            e.edit(|e| {
                let before_custom = e
                    .custom_data
                    .get(scheme::CUSTOM_DATA_KEY)
                    .and_then(|i| match &i.value {
                        Some(CustomDataValue::String(s)) => Some(s.clone()),
                        _ => None,
                    });
                let before_legacy = e.autotype.as_ref().and_then(|a| a.default_sequence.clone());
                scheme::write_custom(&mut e.custom_data, Some(scheme));
                let after_custom = e
                    .custom_data
                    .get(scheme::CUSTOM_DATA_KEY)
                    .and_then(|i| match &i.value {
                        Some(CustomDataValue::String(s)) => Some(s.clone()),
                        _ => None,
                    });
                let mut legacy_cleared = false;
                if let Some(a) = e.autotype.as_mut() {
                    if a.default_sequence.is_some() {
                        a.default_sequence = None;
                        legacy_cleared = true;
                    }
                }
                let same_custom = before_custom.as_deref() == after_custom.as_deref()
                    && after_custom.as_deref() == Some(json.as_str());
                if !same_custom || legacy_cleared || before_legacy.is_some() {
                    e.times.last_modification = Some(Times::now());
                    changed = true;
                }
            });
        }
    });
    changed
}

/// 恢复条目跟随上层：删除条目自定义方案数据并写入删除墓碑（供云同步阻止远端旧方案复活），
/// 清掉旧版自定义序列，刷新修改时间。仅当该层原本存有方案数据时才写墓碑。
pub fn restore_entry_follow(db: &mut Database, entry_id: EntryId) -> bool {
    let mut changed = false;
    db.foreach_entry_mut(|mut e| {
        if e.id() == entry_id {
            e.edit(|e| {
                let had_custom = scheme::stored_has_scheme(&e.custom_data);
                if had_custom {
                    // `None` = 恢复跟随：移除方案并留下删除墓碑
                    scheme::write_custom(&mut e.custom_data, None);
                }
                let mut had_legacy = false;
                if let Some(a) = e.autotype.as_mut() {
                    if a.default_sequence.take().is_some() {
                        had_legacy = true;
                    }
                }
                if had_custom || had_legacy {
                    e.times.last_modification = Some(Times::now());
                    changed = true;
                }
            });
        }
    });
    changed
}

/// 保存分组（或根分组）的单独方案：写分组 `custom_data`，清掉该组旧版 `default_autotype_sequence`，
/// 有变化时刷新分组修改时间。返回是否有实际变化。
pub fn save_group_scheme(db: &mut Database, group_id: GroupId, scheme: &Scheme) -> bool {
    let json = match scheme::to_json(scheme) {
        Ok(j) => j,
        Err(_) => return false,
    };
    let Some(mut g) = db.group_mut(group_id) else {
        return false;
    };
    let mut changed = false;
    g.edit(|g| {
        let before_custom = g
            .custom_data
            .get(scheme::CUSTOM_DATA_KEY)
            .and_then(|i| match &i.value {
                Some(CustomDataValue::String(s)) => Some(s.clone()),
                _ => None,
            });
        let before_legacy = g.default_autotype_sequence.clone();
        scheme::write_custom(&mut g.custom_data, Some(scheme));
        let after_custom = g
            .custom_data
            .get(scheme::CUSTOM_DATA_KEY)
            .and_then(|i| match &i.value {
                Some(CustomDataValue::String(s)) => Some(s.clone()),
                _ => None,
            });
        let mut legacy_cleared = false;
        if g.default_autotype_sequence.is_some() {
            g.default_autotype_sequence = None;
            legacy_cleared = true;
        }
        let same_custom = before_custom.as_deref() == after_custom.as_deref()
            && after_custom.as_deref() == Some(json.as_str());
        if !same_custom || legacy_cleared || before_legacy.is_some() {
            g.times.last_modification = Some(Times::now());
            changed = true;
        }
    });
    changed
}

/// 恢复分组跟随上层：删除分组自定义方案数据并写入删除墓碑（供云同步阻止远端旧方案复活），
/// 清掉旧版分组序列。仅当该层原本存有方案数据时才写墓碑。
pub fn restore_group_follow(db: &mut Database, group_id: GroupId) -> bool {
    let Some(mut g) = db.group_mut(group_id) else {
        return false;
    };
    let mut changed = false;
    g.edit(|g| {
        let had_custom = scheme::stored_has_scheme(&g.custom_data);
        if had_custom {
            // `None` = 恢复跟随：移除方案并留下删除墓碑
            scheme::write_custom(&mut g.custom_data, None);
        }
        let mut had_legacy = false;
        if g.default_autotype_sequence.take().is_some() {
            had_legacy = true;
        }
        if had_custom || had_legacy {
            g.times.last_modification = Some(Times::now());
            changed = true;
        }
    });
    changed
}

/// 恢复全局为内置默认（清除根分组的方案与旧版全局序列）。
pub fn restore_global_default(db: &mut Database) -> bool {
    let root_id = db.root().id();
    restore_group_follow(db, root_id)
}

fn collect_subtree_entry_ids(
    g: &GroupRef<'_>,
    recycle_id: Option<GroupId>,
    out: &mut Vec<EntryId>,
) {
    for e in g.entries() {
        out.push(e.id());
    }
    for c in g.groups() {
        if Some(c.id()) == recycle_id {
            continue;
        }
        collect_subtree_entry_ids(&c, recycle_id, out);
    }
}

/// 全局方案的影响面：跟随全局（含尚未单独设置、当前用内置默认）的条目数，以及已经单独设置的条目数。
pub fn global_scheme_impact(db: &Database) -> SchemeImpact {
    let root_id = db.root().id();
    group_scheme_impact(db, root_id)
}

/// 某分组方案的影响面（含「该分组当前尚未单独设置、保存后才跟随此层」的条目）。
///
/// - `following`：保存后由这一层（含当前由上层继承而来）决定的条目数
/// - `custom`：已由条目自身或更内层分组单独设置、不受此次修改影响的条目数
pub fn group_scheme_impact(db: &Database, group_id: GroupId) -> SchemeImpact {
    let Some(g) = db.group(group_id) else {
        return SchemeImpact::default();
    };
    let is_root = g.parent().is_none();
    let recycle_id = db.recycle_bin().map(|x| x.id());
    if recycle_id == Some(group_id) {
        return SchemeImpact::default();
    }
    // 本组及其所有祖先分组（不含根）；根分组方案单独按全局处理
    let mut ancestors = group_chain_ids(db, group_id);
    if is_root {
        ancestors.clear();
    } else {
        ancestors.push(group_id);
    }
    let mut ids = Vec::new();
    collect_subtree_entry_ids(&g, recycle_id, &mut ids);
    let mut imp = SchemeImpact::default();
    for id in ids {
        let Some(eff) = effective_scheme(db, id) else {
            continue;
        };
        let affected = match &eff.source {
            SchemeSource::Builtin | SchemeSource::Global { .. } => true,
            SchemeSource::Group {
                group_id: src_gid, ..
            } => {
                if is_root {
                    false
                } else {
                    ancestors.contains(src_gid)
                }
            }
            SchemeSource::Entry { .. } | SchemeSource::Association { .. } => false,
        };
        if affected {
            imp.following += 1;
        } else {
            imp.custom += 1;
        }
    }
    imp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::{Condition, FieldRef, Step, StepAction};
    use std::fs;

    fn tmp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("onepass_test_{}_{}.kdbx", std::process::id(), name))
    }

    fn f(title: &str, user: &str, pass: &str, url: &str) -> EntryFields {
        EntryFields {
            title: title.into(),
            username: user.into(),
            password: pass.into(),
            url: url.into(),
            ..Default::default()
        }
    }

    #[test]
    fn url_host_extraction() {
        let info = urlmatch::parse("https://github.com/login?x=1").unwrap();
        assert_eq!(info.host, "github.com");
        let info = urlmatch::parse("http://www.example.org:8080/a").unwrap();
        assert_eq!(info.host_no_www, "example.org");
        let info = urlmatch::parse("user:pw@gitlab.example.com/repo").unwrap();
        assert_eq!(info.host, "gitlab.example.com");
        assert_eq!(info.username, "user");
        assert_eq!(info.password, "pw");
        assert!(urlmatch::parse("a").is_none());
    }

    #[test]
    fn autotype_matches_by_macpass_rules() {
        let mut db = new_database("匹配测试");
        let root_id = db.root().id();
        let github = add_entry(&mut db, root_id, &f("GitHub", "alice", "pw-github", "https://github.com")).unwrap();
        let vpn = add_entry(&mut db, root_id, &f("内网 VPN", "admin", "pw-vpn", "")).unwrap();
        add_entry(&mut db, root_id, &f("空条目", "", "", "https://example.org")).unwrap();

        let opts = MatchOptions::default();
        // 标题命中
        let c = &match_window_autotype(&db, "Sign in to GitHub · GitHub - Google Chrome", &opts, None)[0];
        assert_eq!(c.id, github);
        assert_eq!(c.username, "alice");
        assert_eq!(c.password.as_str(), "pw-github");
        assert!(c.reasons.contains(&"标题"));

        // 仅主机命中
        let c = &match_window_autotype(&db, "登录 - github.com - Microsoft Edge", &opts, None)[0];
        assert_eq!(c.id, github);
        assert!(c.reasons.contains(&"主机"));

        // URL 完整命中
        let c = &match_window_autotype(&db, "https://github.com/login - 浏览器", &opts, None)[0];
        assert_eq!(c.id, github);
        assert!(c.reasons.contains(&"URL"));

        // 可注册域名匹配子域名条目
        let sub = add_entry(
            &mut db,
            root_id,
            &f("公司后台", "corp", "pw-corp", "https://admin.corp.example.com/login"),
        )
        .unwrap();

        // 防误命中：evil-example.com 不应命中 host 为 example.com 的条目
        let plain = add_entry(&mut db, root_id, &f("Plain", "u", "p", "https://example.com")).unwrap();
        let hits = match_window_autotype(&db, "登录 - evil-example.com", &opts, None);
        assert!(hits.iter().all(|c| c.id != plain));
        let hits = match_window_autotype(&db, "登录 - plain.example.com", &opts, None);
        assert!(hits.iter().any(|c| c.id == plain));
        // 注册域命中 admin.corp.example.com
        let hits = match_window_autotype(&db, "Example 登录 - example.com - 浏览器", &opts, None);
        assert!(hits.iter().any(|c| c.id == sub));

        // 中文标题
        let c = &match_window_autotype(&db, "内网 VPN 登录 - Windows 安全", &opts, None)[0];
        assert_eq!(c.id, vpn);

        // 无匹配 / 只有 URL 的条目不参与
        assert!(match_window_autotype(&db, "无标题 - 记事本", &opts, None).is_empty());
        assert!(match_window_autotype(&db, "Example Domain - example.org", &opts, None)
            .iter()
            .all(|c| c.title != "空条目"));

        // 同分时优先当前选中
        let a = add_entry(&mut db, root_id, &f("邮箱", "a", "pa", "")).unwrap();
        let b = add_entry(&mut db, root_id, &f("邮箱", "b", "pb", "")).unwrap();
        let hits = match_window_autotype(&db, "邮箱 - 登录", &opts, None);
        assert_eq!(hits[0].id, a);
        assert_eq!(hits[1].id, b);
        assert_eq!(match_window_autotype(&db, "邮箱 - 登录", &opts, Some(b))[0].id, b);

        // 关闭 title 后不再靠标题命中
        let only_host = MatchOptions {
            title: false,
            ..Default::default()
        };
        assert!(match_window_autotype(&db, "Sign in to GitHub · GitHub", &only_host, None)
            .iter()
            .all(|c| c.id != github));
    }

    #[test]
    fn associations_tags_and_inheritance() {
        let mut db = new_database("继承测试");
        let root_id = db.root().id();
        let gid = add_group(&mut db, root_id, "工作").unwrap();

        // 分组默认序列 + 标签
        {
            let mut g = db.group_mut(gid).unwrap();
            g.default_autotype_sequence = Some("{USERNAME}{TAB}{PASSWORD}".into());
        }
        let mut fields = f("Jenkins", "ci", "pw", "https://ci.example.com");
        fields.tags = "构建, 内网".into();
        let jenkins = add_entry(&mut db, gid, &fields).unwrap();

        // 条目自定义序列优先于分组
        let mut ef = f("GitLab", "gl", "pw2", "https://gitlab.example.com");
        ef.autotype_sequence = "{PASSWORD}{ENTER}".into();
        let gitlab = add_entry(&mut db, gid, &ef).unwrap();

        // 禁用 Auto-Type 的条目
        let mut df = f("Disabled", "d", "p", "https://disabled.example.com");
        df.autotype_enabled = false;
        add_entry(&mut db, gid, &df).unwrap();

        let opts = MatchOptions::default();
        let hits = match_window_autotype(&db, "Jenkins - 构建 #42 - Chrome", &opts, None);
        assert_eq!(hits[0].id, jenkins);
        assert_eq!(hits[0].sequence.as_deref(), Some("{USERNAME}{TAB}{PASSWORD}"));

        let hits = match_window_autotype(&db, "GitLab - Chrome", &opts, None);
        assert_eq!(hits[0].id, gitlab);
        assert_eq!(hits[0].sequence.as_deref(), Some("{PASSWORD}{ENTER}"));

        // 标签命中
        let hits = match_window_autotype(&db, "构建 控制台", &opts, None);
        assert!(hits.iter().any(|c| c.id == jenkins));

        // 被禁用的条目不出现
        assert!(match_window_autotype(&db, "Disabled - Chrome", &opts, None).is_empty());

        // 窗口关联：通配符 + 正则 + 专属序列
        let assoc_entry = {
            let mut ef = f("关联条目", "au", "ap", "");
            ef.autotype_sequence = "{USERNAME}{ENTER}".into();
            let id = add_entry(&mut db, root_id, &ef).unwrap();
            db.foreach_entry_mut(|mut e| {
                if e.id() == id {
                    e.edit(|e| {
                        e.autotype = Some(AutoType {
                            enabled: true,
                            default_sequence: None,
                            data_transfer_obfuscation: Default::default(),
                            associations: vec![
                                keepass::db::AutoTypeAssociation {
                                    window: "*Notepad*".into(),
                                    sequence: "{USERNAME}{ENTER}".into(),
                                },
                                keepass::db::AutoTypeAssociation {
                                    window: "/^pin\\.exe/".into(),
                                    sequence: "{PASSWORD}".into(),
                                },
                            ],
                        });
                    });
                }
            });
            id
        };
        let hits = match_window_autotype(&db, "readme.txt - Notepad", &opts, None);
        let hit = hits.iter().find(|c| c.id == assoc_entry).expect("wildcard association");
        assert_eq!(hit.sequence.as_deref(), Some("{USERNAME}{ENTER}"));
        assert!(hit.reasons.contains(&"窗口关联"));
        let hits = match_window_autotype(&db, "Pin.exe 登录", &opts, None);
        let hit = hits.iter().find(|c| c.id == assoc_entry).expect("regex association");
        assert_eq!(hit.sequence.as_deref(), Some("{PASSWORD}"));

        // 关闭 associations 后不再命中
        let no_assoc = MatchOptions {
            associations: false,
            ..Default::default()
        };
        assert!(match_window_autotype(&db, "readme.txt - Notepad", &no_assoc, None)
            .iter()
            .all(|c| c.id != assoc_entry));

        // 禁用 Auto-Type 的条目：即使有关联也不命中
        let blocked = add_entry(&mut db, root_id, &f("Blocked", "b", "bp", "")).unwrap();
        db.foreach_entry_mut(|mut e| {
            if e.id() == blocked {
                e.edit(|e| {
                    e.autotype = Some(AutoType {
                        enabled: false,
                        default_sequence: None,
                        data_transfer_obfuscation: Default::default(),
                        associations: vec![keepass::db::AutoTypeAssociation {
                            window: "Blocked*".into(),
                            sequence: "{PASSWORD}".into(),
                        }],
                    });
                });
            }
        });
        assert!(match_window_autotype(&db, "Blocked - Notepad", &opts, None)
            .iter()
            .all(|c| c.id != blocked));
    }

    #[test]
    fn sequence_compiles_with_entry_template() {
        let mut db = new_database("seq");
        let root_id = db.root().id();
        let mut ef = f("GitHub", "alice", "pw", "https://github.com");
        ef.autotype_sequence = "{URL:HOST}{TAB}{USERNAME}".into();
        let id = add_entry(&mut db, root_id, &ef).unwrap();
        // 用平台分隔符拼路径，保证两平台的 file_stem 都是 "passwords"
        // （Windows 得到 D:\Vault\passwords.kdbx，macOS/Linux 得到 D:/Vault/passwords.kdbx）
        let sep = std::path::MAIN_SEPARATOR_STR;
        let path = PathBuf::from(format!("D:{sep}Vault{sep}passwords.kdbx"));
        let tpl = if ef.autotype_sequence.trim().is_empty() { None } else { Some(ef.autotype_sequence.as_str()) };
        let actions = compile_autotype(&db, id, &path, tpl).unwrap();
        assert_eq!(
            actions,
            vec![
                sequence::Action::Text("github.com".into()),
                sequence::Action::Key { vk: sequence::VK_TAB, shift: false, ctrl: false, alt: false },
                sequence::Action::Text("alice".into()),
            ]
        );
        let actions = compile_autotype(&db, id, &path, None).unwrap();
        assert_eq!(actions[0], sequence::Action::Text("alice".into()));
        let ctx = build_sequence_context(&db, id, &path).unwrap();
        assert_eq!(ctx.db_name, "passwords");
        assert_eq!(ctx.group, "seq");
        assert_eq!(ctx.group_path, "");
    }

    #[test]
    fn groups_management() {
        let mut db = new_database("groups");
        let root_id = db.root().id();
        let gid = add_group(&mut db, root_id, "工作").unwrap();
        let sub = add_group(&mut db, gid, "子组").unwrap();
        let id = add_entry(&mut db, sub, &f("x", "u", "p", "")).unwrap();
        let (rows, groups) = collect_rows(&db);
        assert_eq!(rows.len(), 1);
        let g = groups.iter().find(|g| g.id == sub).unwrap();
        assert_eq!(g.path, "工作/子组");
        assert_eq!(g.depth, 2);
        assert_eq!(g.parent, Some(gid));
        assert!(rename_group(&mut db, gid, "Work"));
        assert_eq!(db.group(gid).unwrap().name, "Work");
        assert!(!delete_group(&mut db, root_id));
        assert!(!rename_group(&mut db, root_id, "x"));
        assert!(delete_group(&mut db, gid));
        assert!(entry_fields(&db, id).is_none());
    }

    #[test]
    fn roundtrip_create_save_open_update_move_delete() {
        let path = tmp("roundtrip");
        let _ = fs::remove_file(&path);

        let mut db = new_database("测试库");
        assert_eq!(db.root().name, "测试库");
        let root = db.root().id();
        let gid = add_group(&mut db, root, "工作").unwrap();
        let mut f1 = EntryFields {
            title: "GitHub".into(),
            username: "alice@example.com".into(),
            password: "S3cret!密码-🔑".into(),
            url: "https://github.com".into(),
            notes: "第一行\n第二行 <&> \"引号\"".into(),
            tags: "开发, 代码".into(),
            autotype_sequence: "{USERNAME}{TAB}{PASSWORD}{ENTER}".into(),
            autotype_enabled: true,
            totp: String::new(),
        };
        let id = add_entry(&mut db, gid, &f1).expect("add_entry");

        save_database(&mut db, &path, "master-pw-123", None).expect("save");
        assert!(path.exists());

        let mut db2 = open_database(&path, "master-pw-123", None).expect("open");
        let got = entry_fields(&db2, id).expect("fields");
        assert_eq!(got.title, f1.title);
        assert_eq!(got.username, f1.username);
        assert_eq!(got.password, f1.password);
        assert_eq!(got.url, f1.url);
        assert_eq!(got.notes, f1.notes);
        assert_eq!(got.tags, "开发, 代码");
        assert_eq!(got.autotype_sequence, f1.autotype_sequence);

        let (rows, groups) = collect_rows(&db2);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].title, "GitHub");
        assert_eq!(rows[0].group_path, "工作");
        assert!(groups.iter().any(|g| g.path == "工作"));
        assert!(groups.iter().any(|g| g.path.is_empty()));

        assert!(open_database(&path, "wrong-pw", None).is_err());

        f1.password = "新密码-N3w!".into();
        f1.title = "GitHub 工作账号".into();
        f1.autotype_enabled = false;
        f1.tags = "工作".into();
        assert!(update_entry(&mut db2, id, &f1));
        let root_id = db2.root().id();
        assert!(move_entry(&mut db2, id, root_id));
        save_database(&mut db2, &path, "master-pw-123", None).expect("save2");
        assert!(sibling_path(&path, ".bak").exists());

        let mut db3 = open_database(&path, "master-pw-123", None).expect("open2");
        let got = entry_fields(&db3, id).unwrap();
        assert_eq!(got.password, "新密码-N3w!");
        assert_eq!(got.title, "GitHub 工作账号");
        assert!(!got.autotype_enabled);
        assert_eq!(got.tags, "工作");
        let (rows, _) = collect_rows(&db3);
        assert_eq!(rows[0].group_path, "");

        assert!(delete_entry(&mut db3, id));
        save_database(&mut db3, &path, "master-pw-123", None).expect("save3");
        let db4 = open_database(&path, "master-pw-123", None).expect("open3");
        assert!(entry_fields(&db4, id).is_none());
        assert_eq!(db4.num_entries(), 0);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(sibling_path(&path, ".bak"));
    }

    /// 互操作导入测试（由外部脚本触发）
    #[test]
    fn interop_import_if_requested() {
        let Ok(path) = std::env::var("ONEPASS_IMPORT_KDBX") else {
            return;
        };
        let pw = std::env::var("ONEPASS_IMPORT_PW").unwrap_or_default();
        let kf = std::env::var("ONEPASS_IMPORT_KEYFILE").ok().filter(|s| !s.is_empty());
        let out = std::env::var("ONEPASS_IMPORT_OUT").ok().filter(|s| !s.is_empty());

        let mut db = open_database(Path::new(&path), &pw, kf.as_deref().map(Path::new))
            .expect("导入：打开外部 KDBX 失败");
        println!(
            "[import] version={:?} entries={} groups={}",
            db.config.version,
            db.num_entries(),
            db.num_groups()
        );
        let (rows, groups) = collect_rows(&db);
        for g in &groups {
            println!("[import] group: {:?} depth={}", g.display(), g.depth);
        }
        for r in &rows {
            let f = entry_fields(&db, r.id).unwrap();
            println!(
                "[import] entry: title={:?} user={:?} url={:?} pass_len={} tags={:?} seq={:?} group={:?}",
                f.title,
                f.username,
                f.url,
                f.password.chars().count(),
                f.tags,
                f.autotype_sequence,
                r.group_path
            );
        }
        assert!(db.num_entries() > 0, "外部数据库应包含条目");
        let expect_title = std::env::var("ONEPASS_IMPORT_EXPECT_TITLE").unwrap_or_default();
        if !expect_title.is_empty() {
            assert!(rows.iter().any(|r| r.title == expect_title), "未找到期望条目 {expect_title}");
        }
        if let Some(out) = out {
            save_database(&mut db, Path::new(&out), &pw, kf.as_deref().map(Path::new))
                .expect("导入：另存为 KDBX4.1 失败");
            let re = open_database(Path::new(&out), &pw, kf.as_deref().map(Path::new))
                .expect("导入：重新打开另存文件失败");
            assert_eq!(re.num_entries(), rows.len());
            println!("[import] converted -> {out} (KDBX {:?})", re.config.version);
        }
    }

    /// 互操作导出测试（由外部脚本触发）
    #[test]
    fn interop_export_if_requested() {
        let Ok(out) = std::env::var("ONEPASS_EXPORT_KDBX") else {
            return;
        };
        let pw = std::env::var("ONEPASS_EXPORT_PW").unwrap_or_default();
        let kf = std::env::var("ONEPASS_EXPORT_KEYFILE").ok().filter(|s| !s.is_empty());
        let mut db = new_database("OnePass 互操作测试库");
        let root_id = db.root().id();
        let gid_work = add_group(&mut db, root_id, "工作").unwrap();
        let gid_sub = add_group(&mut db, gid_work, "子组").unwrap();
        let entries = [
            (root_id, "根分组条目", "root-user", "R00t!Pass", "https://example.com", "普通备注"),
            (gid_work, "GitHub", "alice@example.com", "S3cret!密码-🔑", "https://github.com", "第一行\n第二行 <&> \"引号\" 中文"),
            (gid_sub, "内网 VPN", "admin", "p@ss w0rd #2", "", "  前后空格  "),
        ];
        for (gid, title, user, pass, url, notes) in entries {
            let _id = add_entry(
                &mut db,
                gid,
                &EntryFields {
                    title: title.into(),
                    username: user.into(),
                    password: pass.into(),
                    url: url.into(),
                    notes: notes.into(),
                    ..Default::default()
                },
            )
            .unwrap_or_else(|| panic!("add_entry {title} 失败"));
        }
        save_database(&mut db, Path::new(&out), &pw, kf.as_deref().map(Path::new)).expect("导出保存失败");
        println!("[export] wrote {out} ({} entries)", db.num_entries());
    }

    #[test]
    fn matches_by_browser_page_url() {
        let mut db = new_database("页面匹配");
        let root = db.root().id();
        let jarvis = add_entry(
            &mut db,
            root,
            &f(
                "香港-jarvis",
                "admin@example.com",
                "pw",
                "https://jarvis.example.net/login",
            ),
        )
        .unwrap();
        let other = add_entry(
            &mut db,
            root,
            &f("其他站点", "u2", "p2", "https://other.example.com/login"),
        )
        .unwrap();
        let opts = MatchOptions::default();
        let page = "https://jarvis.example.net/login";

        // 网页标题与条目标题、域名均无关，仅靠浏览器页面真实 URL 命中
        let hits = match_autotype(&db, "登录 - J.A.R.I.V.S - 双核浏览器", Some(page), &opts, None);
        assert_eq!(hits[0].id, jarvis);
        assert!(hits[0].reasons.contains(&"网址"));
        assert!(hits[0].reasons.contains(&"主机"));
        assert!(hits.iter().all(|c| c.id != other));

        // 未探测到页面 URL 时保持 MacPass 的纯窗口标题行为（不命中）
        let hits = match_autotype(&db, "登录 - J.A.R.I.V.S - 双核浏览器", None, &opts, None);
        assert!(hits.is_empty());

        // 同一可注册域名下的其它子域条目可命中（分值低于主机精确匹配）
        let sub = add_entry(
            &mut db,
            root,
            &f("合作方后台", "corp", "pw-corp", "https://corp.example.net"),
        )
        .unwrap();
        let hits = match_autotype(&db, "合作方登录", Some(page), &opts, None);
        assert!(hits.iter().any(|c| c.id == sub));
        assert_eq!(hits[0].id, jarvis);

        // 带后缀混淆的域名不命中
        let hits = match_autotype(
            &db,
            "登录",
            Some("https://evil-jarvis.example.net.evil.cn/login"),
            &opts,
            None,
        );
        assert!(hits.iter().all(|c| c.id != jarvis));

        // 关闭 url / host 规则后不再按页面地址命中
        let no_url = MatchOptions {
            url: false,
            host: false,
            ..Default::default()
        };
        assert!(match_autotype(&db, "登录 - J.A.R.I.V.S", Some(page), &no_url, None).is_empty());
    }

    #[test]
    fn matches_page_url_across_schemes() {
        let mut db = new_database("页面匹配-scheme");
        let root = db.root().id();
        let entry = add_entry(
            &mut db,
            root,
            &f("内网后台", "u", "p", "http://intranet.example.com/login"),
        )
        .unwrap();
        let opts = MatchOptions::default();

        // 地址栏省略 scheme 后补全为 https，条目存的是 http：去掉 scheme 后相等仍按「网址」命中
        let hits = match_autotype(
            &db,
            "登录 - 内网",
            Some("https://intranet.example.com/login"),
            &opts,
            None,
        );
        assert_eq!(hits[0].id, entry);
        assert!(hits[0].reasons.contains(&"网址"));
        assert!(hits[0].reasons.contains(&"主机"));

        // 路径不同但主机相同：仍由主机规则命中
        let hits = match_autotype(
            &db,
            "登录 - 内网",
            Some("https://intranet.example.com/other?from=mail"),
            &opts,
            None,
        );
        assert_eq!(hits[0].id, entry);
        assert!(hits[0].reasons.contains(&"主机"));

        // 不同主机不命中
        let hits = match_autotype(
            &db,
            "登录 - 内网",
            Some("https://intranet.example.com.evil.cn/login"),
            &opts,
            None,
        );
        assert!(hits.iter().all(|c| c.id != entry));
    }

    #[test]
    fn keyfile_formats_and_combinations() {
        let dir = std::env::temp_dir().join(format!("onepass_kf_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);

        for (i, fmt) in KeyfileFormat::ALL.iter().enumerate() {
            let kf_path = dir.join(format!("test_{i}.{}", fmt.extension()));
            let db_path = dir.join(format!("db_{i}.kdbx"));
            let _ = fs::remove_file(&db_path);
            let _ = fs::remove_file(&kf_path);
            generate_keyfile(&kf_path, *fmt).expect("generate keyfile");
            if *fmt == KeyfileFormat::Binary {
                assert_eq!(fs::metadata(&kf_path).unwrap().len(), 32);
            } else {
                let s = fs::read_to_string(&kf_path).unwrap();
                assert!(s.contains("<KeyFile>"));
                if *fmt == KeyfileFormat::XmlV2 {
                    assert!(s.contains("<Version>2.0</Version>"));
                    assert!(s.contains("<Data Hash=\""));
                } else {
                    assert!(s.contains("<Version>1.00</Version>"));
                }
            }

            let mut db = new_database("keyfile-db");
            let root_id = db.root().id();
            let id = add_entry(&mut db, root_id, &f("t", "u", "p", "")).unwrap();

            // 仅密钥文件（空密码）
            save_database(&mut db, &db_path, "", Some(&kf_path)).expect("save keyfile only");
            assert!(open_database(&db_path, "", None).is_err());
            let db2 = open_database(&db_path, "", Some(&kf_path)).expect("open keyfile only");
            assert!(entry_fields(&db2, id).is_some());

            // 密码 + 密钥文件
            let db_path2 = dir.join(format!("db_{i}_pw.kdbx"));
            let _ = fs::remove_file(&db_path2);
            save_database(&mut db, &db_path2, "pw-12345678", Some(&kf_path)).expect("save pw+kf");
            assert!(open_database(&db_path2, "pw-12345678", None).is_err());
            let db3 = open_database(&db_path2, "pw-12345678", Some(&kf_path)).expect("open pw+kf");
            assert_eq!(db3.num_entries(), 1);

            // 错误密钥文件失败
            let wrong = dir.join("wrong.key");
            let _ = fs::remove_file(&wrong);
            generate_keyfile(&wrong, *fmt).unwrap();
            assert!(open_database(&db_path, "", Some(&wrong)).is_err());
        }

        // XML v2 的 Hash 属性应为 SHA-256(key) 前 4 字节
        let kf = dir.join("v2check.keyx");
        let _ = fs::remove_file(&kf);
        generate_keyfile(&kf, KeyfileFormat::XmlV2).unwrap();
        let xml = fs::read_to_string(&kf).unwrap();
        let hash_pos = xml.find("Hash=\"").unwrap() + 6;
        let hash_attr = xml[hash_pos..hash_pos + 8].to_string();
        let data_pos = xml.find("<Data").unwrap();
        let start = xml[data_pos..].find('>').unwrap() + data_pos + 1;
        let key_hex: String = xml[start..xml.find("</Data>").unwrap()]
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        assert_eq!(key_hex.len(), 64, "v2 Data 应为 32 字节十六进制");
        let key_bytes = {
            let mut b = Vec::new();
            for i in (0..key_hex.len()).step_by(2) {
                b.push(u8::from_str_radix(&key_hex[i..i + 2], 16).unwrap());
            }
            b
        };
        let digest = Sha256::digest(&key_bytes);
        let expect = format!("{:02X}{:02X}{:02X}{:02X}", digest[0], digest[1], digest[2], digest[3]);
        assert_eq!(hash_attr, expect);

        let _ = fs::remove_dir_all(&dir);
    }

    /// 取条目当前 last_modification（毫秒；None/1970 返回 0）
    fn entry_timestamp_ms(db: &Database, id: EntryId) -> i64 {
        db.entry(id)
            .and_then(|e| e.times.last_modification)
            .map(|t| t.and_utc().timestamp_millis())
            .unwrap_or(0)
    }

    #[test]
    fn edits_touch_timestamps_and_record_tombstones() {
        let mut db = new_database("ts");
        let root_id = db.root().id();
        let gid = add_group(&mut db, root_id, "分组").unwrap();
        let ef = f("ANGLE", "jaxhu", "pw", "example.com");
        let id = add_entry(&mut db, gid, &ef).unwrap();
        assert!(entry_timestamp_ms(&db, id) > 0, "新建条目应带当前时间戳");

        // 把时间戳拨回 1970，模拟从旧版本 / 其它设备同步来的条目
        db.foreach_entry_mut(|mut e| {
            if e.id() == id {
                e.times.last_modification = Some(Times::epoch());
            }
        });
        assert_eq!(entry_timestamp_ms(&db, id), 0);

        // 内容没变：不应刷新时间戳（否则仅选中 / 自动输入就会让条目变「新」压过其它设备），
        // 且返回 false 表示没有实际改动（界面不标记未保存、不触发保存上传）
        assert!(!update_entry(&mut db, id, &ef));
        assert_eq!(entry_timestamp_ms(&db, id), 0, "无改动不应刷新修改时间");

        // 内容变化：刷新 last_modification
        let mut ef2 = ef.clone();
        ef2.title = "ANGLE-1".into();
        ef2.username = "jaxhu-1".into();
        assert!(update_entry(&mut db, id, &ef2));
        assert!(entry_timestamp_ms(&db, id) > 0, "编辑后应刷新 last_modification");

        // 移动条目：写入 location_changed
        assert!(move_entry(&mut db, id, root_id));
        let loc = db
            .entry(id)
            .and_then(|e| e.times.location_changed)
            .map(|t| t.and_utc().timestamp_millis())
            .unwrap_or(0);
        assert!(loc > 0, "移动后应刷新 location_changed");

        // 移动到已在的分组、分组改成同名：不做任何修改（不刷新时间戳，也不标记未保存）
        assert!(!move_entry(&mut db, id, root_id), "重复移动到同一分组应视为无改动");
        let loc2 = db
            .entry(id)
            .and_then(|e| e.times.location_changed)
            .map(|t| t.and_utc().timestamp_millis())
            .unwrap_or(0);
        assert_eq!(loc, loc2, "无移动不应改动 location_changed");
        assert!(!rename_group(&mut db, gid, "分组"), "改成同名分组应视为无改动");

        // 删除条目：写入删除墓碑
        let uuid = id.uuid();
        assert!(delete_entry(&mut db, id));
        assert!(
            db.deleted_objects.get(&uuid).and_then(|o| *o).is_some(),
            "删除条目应写入 deleted_objects"
        );

        // 删除分组：子树的分组与条目都写入墓碑
        let g2 = add_group(&mut db, root_id, "待删组").unwrap();
        let sub = add_group(&mut db, g2, "子组").unwrap();
        let e2 = add_entry(&mut db, sub, &f("e2", "u", "p", "")).unwrap();
        assert!(delete_group(&mut db, g2));
        assert!(db.entry(e2).is_none());
        for u in [g2.uuid(), sub.uuid(), e2.uuid()] {
            assert!(
                db.deleted_objects.get(&u).and_then(|o| *o).is_some(),
                "删除分组应写入子树墓碑：{u}"
            );
        }
    }

    fn t(name: &str, template: &str) -> Step {
        Step {
            name: name.into(),
            action: StepAction::Template {
                template: template.into(),
            },
            condition: Condition::Always,
        }
    }

    fn named_scheme(name: &str, templates: &[(&str, &str)]) -> Scheme {
        Scheme {
            name: name.into(),
            steps: templates.iter().map(|(n, tpl)| t(n, tpl)).collect(),
        }
    }

    #[test]
    fn scheme_resolution_order_follow_custom_and_broken_layer() {
        use keepass::db::{CustomDataItem, CustomDataValue};

        let mut db = new_database("scheme");
        let root_id = db.root().id();
        let g1 = add_group(&mut db, root_id, "工作").unwrap();
        let g2 = add_group(&mut db, g1, "开发").unwrap();
        let e_g2 = add_entry(&mut db, g2, &f("a", "u", "p", "https://a.example")).unwrap();
        let e_g1 = add_entry(&mut db, g1, &f("b", "u", "p", "https://b.example")).unwrap();
        let e_root = add_entry(&mut db, root_id, &f("c", "u", "p", "")).unwrap();

        let builtin = scheme::Scheme::builtin();
        assert_eq!(effective_scheme(&db, e_g2).unwrap().source, SchemeSource::Builtin);
        assert_eq!(effective_scheme(&db, e_g2).unwrap().scheme, builtin);

        // 全局（根）新方案
        let global = named_scheme("全局", &[("输入", "{USERNAME}")]);
        assert!(save_group_scheme(&mut db, root_id, &global));
        assert_eq!(effective_scheme(&db, e_root).unwrap().source, SchemeSource::Global { group_id: root_id });
        assert_eq!(effective_scheme(&db, e_root).unwrap().scheme, global);
        assert_eq!(effective_scheme(&db, e_g2).unwrap().scheme, global);

        // 最近分组优先于上层
        let g2s = named_scheme("开发组", &[("输入", "{PASSWORD}")]);
        assert!(save_group_scheme(&mut db, g2, &g2s));
        assert_eq!(effective_scheme(&db, e_g2).unwrap().scheme, g2s);
        assert_eq!(effective_scheme(&db, e_g1).unwrap().scheme, global);

        // 条目单独设置优先于分组
        let own = named_scheme("我的", &[("输入", "{TITLE}")]);
        assert!(save_entry_scheme(&mut db, e_g2, &own));
        let eff = effective_scheme(&db, e_g2).unwrap();
        assert_eq!(eff.source, SchemeSource::Entry { entry_id: e_g2 });
        assert_eq!(eff.scheme, own);

        // 恢复跟随：条目 → 回到 g2；分组 → 回到 global
        assert!(restore_entry_follow(&mut db, e_g2));
        assert_eq!(effective_scheme(&db, e_g2).unwrap().scheme, g2s);
        assert!(restore_group_follow(&mut db, g2));
        assert_eq!(effective_scheme(&db, e_g2).unwrap().source, SchemeSource::Global { group_id: root_id });
        assert_eq!(effective_scheme(&db, e_g2).unwrap().scheme, global);

        // 旧版分组序列：在没有新方案的层生效，并标记 legacy
        db.group_mut(g1).unwrap().edit(|g| {
            g.default_autotype_sequence = Some("{USERNAME}{ENTER}".into());
        });
        let eff = effective_scheme(&db, e_g1).unwrap();
        assert!(eff.legacy);
        assert_eq!(eff.source, SchemeSource::Group { group_id: g1, name: "工作".into(), path: "工作".into() });
        assert_eq!(eff.scheme.steps.len(), 1);
        // g2 已恢复跟随、自身没有方案 → 继承父分组 g1 的旧版分组序列
        let eff_g2 = effective_scheme(&db, e_g2).unwrap();
        assert!(eff_g2.legacy);
        assert_eq!(eff_g2.source, SchemeSource::Group { group_id: g1, name: "工作".into(), path: "工作".into() });
        assert_eq!(eff_g2.scheme.name, "旧版分组序列");
        // 一旦 g2 再次单独设置新方案，就优先于父分组旧序列
        assert!(save_group_scheme(&mut db, g2, &g2s));
        let eff_g2 = effective_scheme(&db, e_g2).unwrap();
        assert!(!eff_g2.legacy);
        assert_eq!(eff_g2.source, SchemeSource::Group { group_id: g2, name: "开发".into(), path: "工作/开发".into() });
        assert_eq!(eff_g2.scheme, g2s);
        assert!(restore_group_follow(&mut db, g2));
        // 旧版条目序列优先于分组层
        db.foreach_entry_mut(|mut e| {
            if e.id() == e_root {
                e.edit(|e| {
                    e.autotype = Some(AutoType {
                        enabled: true,
                        default_sequence: Some("{PASSWORD}".into()),
                        ..Default::default()
                    });
                });
            }
        });
        let eff = effective_scheme(&db, e_root).unwrap();
        assert!(eff.legacy);
        assert_eq!(eff.source, SchemeSource::Entry { entry_id: e_root });

        // 损坏层：source 指向坏层、带 error，编译必须拒绝执行（绝不回退默认）
        db.group_mut(g1).unwrap().custom_data.insert(
            scheme::CUSTOM_DATA_KEY.into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("{ not json".into())),
                last_modification_time: None,
            },
        );
        let eff = effective_scheme(&db, e_g1).unwrap();
        assert!(eff.error.is_some());
        assert_eq!(eff.source, SchemeSource::Group { group_id: g1, name: "工作".into(), path: "工作".into() });
        let path = PathBuf::from("test.kdbx");
        let r = compile_effective_plan(&db, e_g1, &path, &eff, "");
        assert!(r.is_err(), "损坏层必须报错而不是执行内置默认");
        // 同库中不在坏层子树下的条目仍可正常继承全局方案
        let e_ok = add_entry(&mut db, root_id, &f("ok", "u", "p", "")).unwrap();
        let plan_ok = compile_entry_plan(&db, e_ok, &path, "").unwrap().unwrap();
        assert_eq!(plan_ok.name, "全局");
    }

    #[test]
    fn scheme_compile_window_and_conditions_and_association_override() {
        let mut db = new_database("compile");
        let root_id = db.root().id();
        let gid = add_group(&mut db, root_id, "站点").unwrap();
        let id = add_entry(
            &mut db,
            gid,
            &EntryFields {
                title: "GitHub".into(),
                username: "alice".into(),
                password: "pw".into(),
                url: "https://github.com/login".into(),
                tags: "work, dev".into(),
                ..Default::default()
            },
        )
        .unwrap();

        let s = Scheme {
            name: "条件方案".into(),
            steps: vec![
                Step {
                    name: "填账号".into(),
                    action: StepAction::Template { template: "{USERNAME}".into() },
                    condition: Condition::TitleContains { text: "GitHub".into() },
                },
                Step {
                    name: "等一秒".into(),
                    action: StepAction::Wait { ms: 1000 },
                    condition: Condition::Always,
                },
                Step {
                    name: "只对某些网址".into(),
                    action: StepAction::Template { template: "{PASSWORD}".into() },
                    condition: Condition::UrlContains { text: "gitlab".into() },
                },
                Step {
                    name: "填新字段".into(),
                    action: StepAction::Template { template: "{S:pin}".into() },
                    condition: Condition::FieldNotEmpty { field: FieldRef::Notes },
                },
            ],
        };
        assert!(scheme::validate(&s).is_ok());
        assert!(save_entry_scheme(&mut db, id, &s));
        // 标题命中、网址不含 gitlab、Notes 为空 → 第 3、4 步跳过
        let plan = compile_entry_plan(&db, id, Path::new("x.kdbx"), "GitHub - Chrome").unwrap().unwrap();
        assert_eq!(plan.active_count(), 2);
        assert_eq!(plan.condition_count(), 3);
        assert_eq!(plan.skipped, vec![3, 4]);
        assert!(plan.steps[0].actions.iter().all(|a| !matches!(a, sequence::Action::Text(s) if s == "pw")));
        // 窗口标题不匹配 → 第 1 步跳过
        let plan = compile_entry_plan(&db, id, Path::new("x.kdbx"), "Other - Edge").unwrap().unwrap();
        assert_eq!(plan.skipped, vec![1, 3, 4]);

        let plan = compile_entry_plan(&db, id, Path::new("x.kdbx"), "GitHub - Chrome").unwrap().unwrap();
        let can = match_autotype(&db, "GitHub - Chrome", None, &MatchOptions::default(), None);
        let c = can.iter().find(|c| c.id == id).unwrap();
        // 生效方案一致
        assert_eq!(c.effective.source, SchemeSource::Entry { entry_id: id });
        assert_eq!(c.sequence, None);
        let cp = compile_effective_plan(&db, id, Path::new("x.kdbx"), &c.effective, "GitHub - Chrome").unwrap();
        assert!(cp.active_count() == plan.active_count());

        // 窗口关联带序列 → 最高优先，覆盖生效方案
        db.foreach_entry_mut(|mut e| {
            if e.id() == id {
                e.edit(|e| {
                    e.autotype = Some(AutoType {
                        enabled: true,
                        default_sequence: Some("{USERNAME}".into()),
                        associations: vec![keepass::db::AutoTypeAssociation {
                            window: "*GitHub*".into(),
                            sequence: "{PASSWORD}{ENTER}".into(),
                        }],
                        ..Default::default()
                    });
                });
            }
        });
        let can = match_autotype(&db, "Sign in - GitHub - Chrome", None, &MatchOptions::default(), None);
        let c = can.iter().find(|c| c.id == id).unwrap();
        assert_eq!(c.effective.source, SchemeSource::Association { entry_id: id });
        assert!(c.effective.legacy);
        assert_eq!(c.effective.scheme.steps.len(), 1);
        assert_eq!(c.sequence.as_deref(), Some("{PASSWORD}{ENTER}"));
        let cp = compile_effective_plan(&db, id, Path::new("x.kdbx"), &c.effective, "Sign in - GitHub - Chrome").unwrap();
        assert_eq!(cp.active_count(), 1);
        assert!(cp.steps[0].actions.contains(&sequence::Action::Text("pw".into())));
        // 未命中关联的窗口仍用条目自己的新方案（条目新方案优先于旧版条目序列）
        let eff = effective_scheme(&db, id).unwrap();
        assert_eq!(eff.source, SchemeSource::Entry { entry_id: id });
        assert!(!eff.legacy);
        assert_eq!(eff.scheme.name, "条件方案");
    }

    #[test]
    fn scheme_entry_without_credentials_still_listed_when_it_has_own_scheme() {
        let mut db = new_database("empty-creds");
        let root = db.root().id();
        let id = add_entry(&mut db, root, &f("加载中", "", "", "https://example.org")).unwrap();
        // 没有凭据也没有自己的方案 → 不参与匹配
        let opts = MatchOptions::default();
        assert!(match_autotype(&db, "Example Domain - example.org", Some(""), &opts, None).is_empty());
        // 单独设置方案后，即使没有用户名密码也应能被匹配、执行（如只输入 {TITLE}）
        let s = named_scheme("无凭据", &[("标题", "{TITLE}")]);
        assert!(save_entry_scheme(&mut db, id, &s));
        let hit = match_autotype(&db, "Example Domain - example.org", Some(""), &opts, None);
        assert!(hit.iter().any(|c| c.id == id));
        let c = hit.iter().find(|c| c.id == id).unwrap();
        assert_eq!(c.effective.source, SchemeSource::Entry { entry_id: id });
        // 只有窗口关联序列、无凭据的条目同样可以被匹配
        let id2 = add_entry(&mut db, root, &f("关联条目", "", "", "https://assoc.example")).unwrap();
        db.foreach_entry_mut(|mut e| {
            if e.id() == id2 {
                e.edit(|e| {
                    e.autotype = Some(AutoType {
                        enabled: true,
                        associations: vec![keepass::db::AutoTypeAssociation {
                            window: "Assoc Window".into(),
                            sequence: "{TITLE}".into(),
                        }],
                        ..Default::default()
                    });
                });
            }
        });
        let hit = match_autotype(&db, "Assoc Window", None, &opts, None);
        assert!(hit.iter().any(|c| c.id == id2));
    }

    #[test]
    fn scheme_impact_counts_following_and_custom() {
        let mut db = new_database("impact");
        let root = db.root().id();
        let g1 = add_group(&mut db, root, "工作").unwrap();
        let g2 = add_group(&mut db, g1, "开发").unwrap();
        let a = add_entry(&mut db, g1, &f("a", "u", "p", "")).unwrap();
        let b = add_entry(&mut db, g2, &f("b", "u", "p", "")).unwrap();
        let c = add_entry(&mut db, g2, &f("c", "u", "p", "")).unwrap();
        let _d = add_entry(&mut db, root, &f("d", "u", "p", "")).unwrap();

        let imp = global_scheme_impact(&db);
        assert_eq!(imp.following, 4);
        assert_eq!(imp.custom, 0);

        // g1 单独设置 → 影响 g1 与 g2 中跟随的 a、b、c；d 仍跟随全局
        assert!(save_group_scheme(&mut db, g1, &named_scheme("工作", &[("x", "{USERNAME}")])));
        let imp = global_scheme_impact(&db);
        assert_eq!((imp.following, imp.custom), (1, 3));
        let imp = group_scheme_impact(&db, g1);
        assert_eq!((imp.following, imp.custom), (3, 0));

        // g2 单独设置 → g1 只剩 a 跟随；b、c 归 g2
        assert!(save_group_scheme(&mut db, g2, &named_scheme("开发", &[("y", "{PASSWORD}")])));
        let imp = group_scheme_impact(&db, g1);
        assert_eq!((imp.following, imp.custom), (1, 2));
        let imp = group_scheme_impact(&db, g2);
        assert_eq!((imp.following, imp.custom), (2, 0));

        // 条目单独设置 → 从 following 移入 custom
        assert!(save_entry_scheme(&mut db, c, &named_scheme("c", &[("z", "{TITLE}")])));
        let imp = group_scheme_impact(&db, g2);
        assert_eq!((imp.following, imp.custom), (1, 1));
        let imp = global_scheme_impact(&db);
        assert_eq!((imp.following, imp.custom), (1, 3));

        let sentence = group_scheme_impact(&db, g2).sentence("分组「开发」");
        assert!(sentence.contains("将影响 1 个跟随分组「开发」的条目"));
        assert!(sentence.contains("已单独设置的 1 个不受影响"));
    }

    #[test]
    fn scheme_custom_data_survives_save_reopen() {
        let path = tmp("scheme_roundtrip");
        let _ = fs::remove_file(&path);
        let mut db = new_database("scheme");
        let root = db.root().id();
        let gid = add_group(&mut db, root, "工作").unwrap();
        let id = add_entry(&mut db, gid, &f("GitHub", "alice", "pw", "https://github.com")).unwrap();
        let global = named_scheme("全局", &[("账号", "{USERNAME}"), ("等", "")]);
        let mut global = global;
        global.steps[1].action = StepAction::Wait { ms: 750 };
        global.steps[1].name = "等一下".into();
        assert!(save_group_scheme(&mut db, root, &global));
        let own = Scheme {
            name: "我的".into(),
            steps: vec![
                Step {
                    name: "条件".into(),
                    action: StepAction::Template { template: "{PASSWORD}".into() },
                    condition: Condition::TagContains { text: "work".into() },
                },
                Step {
                    name: "清空".into(),
                    action: StepAction::ClearField,
                    condition: Condition::Always,
                },
            ],
        };
        assert!(save_entry_scheme(&mut db, id, &own));
        save_database(&mut db, &path, "master-pw", None).expect("save");

        let mut db2 = open_database(&path, "master-pw", None).expect("open");
        let eff = effective_scheme(&db2, id).unwrap();
        assert_eq!(eff.source, SchemeSource::Entry { entry_id: id });
        assert!(!eff.legacy);
        assert_eq!(eff.scheme.name, "我的");
        assert_eq!(eff.scheme.steps.len(), 2);
        assert_eq!(eff.scheme.steps[1].action, StepAction::ClearField);
        // 条目保存后不再残留旧版 default_sequence
        assert!(db2.entry(id).unwrap().autotype.as_ref().and_then(|a| a.default_sequence.clone()).is_none());
        // 组单独设置覆盖全局
        let gid2 = {
            let g = add_group(&mut db2, root, "子组").unwrap();
            let x = add_entry(&mut db2, g, &f("x", "u", "p", "")).unwrap();
            let _ = x;
            g
        };
        let _ = gid2;
        let eff_root = effective_group_scheme(&db2, root).unwrap();
        assert_eq!(eff_root.scheme, global);
        assert!(save_group_scheme(&mut db2, gid2, &named_scheme("子组", &[("w", "{TITLE}")])));
        let eff_g = effective_group_scheme(&db2, gid2).unwrap();
        assert_eq!(eff_g.scheme.name, "子组");
        // 旧版全局序列仅在没有新方案时生效
        let db3path = tmp("scheme_roundtrip2");
        let _ = fs::remove_file(&db3path);
        let mut db3 = new_database("legacy");
        let r3 = db3.root().id();
        db3.root_mut().edit(|g| {
            g.default_autotype_sequence = Some("{USERNAME}{TAB}{PASSWORD}{ENTER}".into());
        });
        let e3 = add_entry(&mut db3, r3, &f("e", "u", "p", "")).unwrap();
        let eff = effective_scheme(&db3, e3).unwrap();
        assert!(eff.legacy);
        assert_eq!(eff.source, SchemeSource::Global { group_id: r3 });
        assert_eq!(eff.scheme.name, "旧版全局序列");
        // 恢复默认
        assert!(save_group_scheme(&mut db3, r3, &named_scheme("new", &[("a", "{USERNAME}")])));
        assert!(restore_global_default(&mut db3));
        let eff = effective_scheme(&db3, e3).unwrap();
        assert_eq!(eff.source, SchemeSource::Builtin);
        assert_eq!(eff.scheme, Scheme::builtin());

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(sibling_path(&path, ".bak"));
        let _ = fs::remove_file(&db3path);
    }
}
