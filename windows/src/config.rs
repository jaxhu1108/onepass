//! 应用配置（持久化到 %APPDATA%\OnePass\OnePass\data\config.json）

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

use crate::kdbx::MatchOptions;
use crate::passgen::GenOptions;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// 最近打开过的数据库文件（最新在前）
    pub recent_files: Vec<String>,
    /// 空闲自动锁定（分钟，0 = 从不）
    pub auto_lock_minutes: u64,
    /// 点击关闭按钮时最小化到系统托盘
    pub minimize_to_tray: bool,
    /// 点击最小化按钮时隐藏到系统托盘
    pub minimize_on_minimize: bool,
    /// 隐藏到托盘时同时锁定数据库
    pub lock_on_hide: bool,
    /// 复制密码后多少秒清空剪贴板（0 = 不清空）
    pub clipboard_clear_seconds: u64,
    /// 启用 Auto-Type 全局热键（Windows Ctrl+Alt+X / macOS Option+Command+X）
    pub autotype_enabled: bool,
    /// 每次 Auto-Type 执行前显示确认弹窗（MacPass「Always show confirmation」）
    pub autotype_confirm: bool,
    /// Auto-Type 窗口匹配规则（对齐 MacPass 偏好设置）
    pub autotype_match: MatchOptions,
    /// 密码生成器配置
    #[serde(flatten)]
    pub gen_opts: GenOptions,
    /// 云同步配置
    pub sync: SyncConfig,
    /// 启动时向更新服务器检查新版本
    pub auto_check_update: bool,
    /// 外观主题：`system`（跟随系统）/ `light` / `dark` / `gold`（黑金）等，见 `theme::THEMES`
    pub theme: String,
}

/// 云同步配置（持久化到 config.json）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncConfig {
    /// 是否启用云同步
    pub enabled: bool,
    /// 后端根地址，例如 `https://example.com/api/winpass/v1`
    pub base_url: String,
    /// 访问令牌
    pub token: String,
    /// 设备名（上报给服务端，仅用于展示）
    pub device_name: String,
    /// 本地库 → 远端库 ID 的映射（本地文件路径 → vault_id）
    pub vault_bindings: HashMap<String, String>,
    /// 本地库 → 上次同步的版本号
    pub synced_versions: HashMap<String, i64>,
    /// 本地库 → 上次同步版本的 sha256（用于区分「基线过旧」与「真冲突」）
    pub synced_hashes: HashMap<String, String>,
    /// 本地库 → 上次同步的原始密钥文件 sha256（用于判断本地密钥文件是否被更换）
    pub synced_keyfile_sha256: HashMap<String, String>,
    /// 自动同步：保存后自动上传
    pub auto_sync_on_save: bool,
    /// 同步配置版本（用于默认值迁移；0 / 缺省表示旧版本配置）
    #[serde(default = "legacy_config_rev")]
    pub config_rev: u32,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: String::new(),
            token: String::new(),
            device_name: default_device_name(),
            vault_bindings: HashMap::new(),
            synced_versions: HashMap::new(),
            synced_hashes: HashMap::new(),
            synced_keyfile_sha256: HashMap::new(),
            auto_sync_on_save: true,
            config_rev: 1,
        }
    }
}

/// 旧配置文件里没有 `config_rev` 字段，反序列化时按 0 处理
///
/// （不能用 `SyncConfig::default()` 里的 1，否则旧配置永远不会触发迁移）
fn legacy_config_rev() -> u32 {
    0
}

/// 取本机名作为默认设备名
pub fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "PC".to_string())
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            recent_files: Vec::new(),
            auto_lock_minutes: 5,
            minimize_to_tray: true,
            minimize_on_minimize: true,
            lock_on_hide: false,
            clipboard_clear_seconds: 20,
            autotype_enabled: true,
            autotype_confirm: false,
            autotype_match: MatchOptions::default(),
            gen_opts: GenOptions::default(),
            sync: SyncConfig::default(),
            auto_check_update: true,
            theme: crate::theme::SYSTEM_KEY.to_owned(),
        }
    }
}

pub fn config_path() -> Option<PathBuf> {
    directories::ProjectDirs::from("com", "OnePass", "OnePass")
        .map(|d| d.data_dir().join("config.json"))
}

/// 旧名（WinPass）的配置位置：新位置还没有配置时读一次，下次保存即写到新位置。
fn legacy_config_path() -> Option<PathBuf> {
    directories::ProjectDirs::from("com", "WinPass", "WinPass")
        .map(|d| d.data_dir().join("config.json"))
}

impl AppConfig {
    pub fn load() -> Self {
        let Some(p) = config_path() else {
            return Self::default();
        };
        let text = std::fs::read_to_string(&p).ok().or_else(|| {
            legacy_config_path().and_then(|old| std::fs::read_to_string(old).ok())
        });
        match text {
            Some(s) => serde_json::from_str::<Self>(&s)
                .map(|cfg| cfg.migrate())
                .unwrap_or_default(),
            None => Self::default(),
        }
    }

    /// 旧版本配置迁移
    ///
    /// v2.3.3 起「保存后自动上传」默认改为开启：旧版本默认为关闭，用户改完条目保存后
    /// 不会自动上传，另一台设备拉取时自然看不到变化（表现为「两端不同步」）。
    /// 迁移只做一次（`config_rev` 记版本），之后用户仍可在设置里手动关闭。
    fn migrate(mut self) -> Self {
        if self.sync.config_rev < 1 {
            self.sync.auto_sync_on_save = true;
            self.sync.config_rev = 1;
        }
        self
    }

    pub fn save(&self) -> std::io::Result<()> {
        let Some(p) = config_path() else {
            return Ok(());
        };
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into());
        std::fs::write(p, json)
    }

    pub fn push_recent(&mut self, path: &str) {
        self.recent_files.retain(|p| !p.eq_ignore_ascii_case(path));
        self.recent_files.insert(0, path.to_string());
        self.recent_files.truncate(8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_config_defaults_are_sane() {
        let c = SyncConfig::default();
        assert!(!c.enabled, "同步默认关闭");
        assert!(c.base_url.is_empty());
        assert!(c.token.is_empty());
        assert!(!c.device_name.is_empty(), "设备名应有默认值");
        assert!(c.vault_bindings.is_empty());
    }

    #[test]
    fn sync_config_roundtrips_through_json() {
        let mut c = SyncConfig::default();
        c.enabled = true;
        c.base_url = "https://example.test/api/winpass/v1".into();
        c.token = "tok_abc123".into();
        c.device_name = "LAPTOP-01".into();
        c.vault_bindings
            .insert("c://a//b.kdbx".into(), "vault-1".into());
        c.synced_versions.insert("c://a//b.kdbx".into(), 7);
        c.synced_hashes
            .insert("c://a//b.kdbx".into(), "deadbeef".into());
        c.synced_keyfile_sha256
            .insert("c://a//b.kdbx".into(), "cafebabe".into());
        c.auto_sync_on_save = true;

        let json = serde_json::to_string(&c).unwrap();
        let back: SyncConfig = serde_json::from_str(&json).unwrap();
        assert!(back.enabled);
        assert_eq!(back.base_url, "https://example.test/api/winpass/v1");
        assert_eq!(back.token, "tok_abc123");
        assert_eq!(back.device_name, "LAPTOP-01");
        assert_eq!(back.vault_bindings.get("c://a//b.kdbx"), Some(&"vault-1".to_string()));
        assert_eq!(back.synced_versions.get("c://a//b.kdbx"), Some(&7));
        assert_eq!(back.synced_hashes.get("c://a//b.kdbx"), Some(&"deadbeef".to_string()));
        assert_eq!(
            back.synced_keyfile_sha256.get("c://a//b.kdbx"),
            Some(&"cafebabe".to_string())
        );
        assert!(back.auto_sync_on_save);
    }

    #[test]
    fn app_config_keeps_sync_section() {
        let mut c = AppConfig::default();
        c.sync.enabled = true;
        c.sync.base_url = "https://x.test".into();
        let json = serde_json::to_string(&c).unwrap();
        let back: AppConfig = serde_json::from_str(&json).unwrap();
        assert!(back.sync.enabled);
        assert_eq!(back.sync.base_url, "https://x.test");
    }

    #[test]
    fn old_config_without_sync_section_loads() {
        // 老版本 config.json 没有 sync 字段，应回落到默认值而不是报错
        let old = r#"{"recent_files":["a.kdbx"],"auto_lock_minutes":5}"#;
        let c: AppConfig = serde_json::from_str(old).unwrap();
        assert!(!c.sync.enabled);
        assert_eq!(c.recent_files.len(), 1);
    }

    #[test]
    fn auto_upload_defaults_on_and_migrates_old_config() {
        let c = SyncConfig::default();
        assert!(c.auto_sync_on_save, "v2.3.3 起保存后自动上传默认开启");
        assert_eq!(c.config_rev, 1);

        // 旧配置（没有 config_rev、auto_sync_on_save=false）加载后应自动打开一次
        let old = r#"{"sync":{"enabled":true,"base_url":"https://x.test","token":"t","auto_sync_on_save":false}}"#;
        let cfg: AppConfig = serde_json::from_str(old).unwrap();
        assert!(!cfg.sync.auto_sync_on_save);
        let cfg = cfg.migrate();
        assert!(cfg.sync.auto_sync_on_save, "旧配置应迁移为自动上传开启");
        assert_eq!(cfg.sync.config_rev, 1);

        // 已迁移过的配置里用户手动关闭：再次加载应保持关闭
        let off = r#"{"sync":{"enabled":true,"auto_sync_on_save":false,"config_rev":1}}"#;
        let cfg = serde_json::from_str::<AppConfig>(off).unwrap().migrate();
        assert!(!cfg.sync.auto_sync_on_save, "用户手动关闭后不应反复改回开启");
    }

    #[test]
    fn theme_defaults_to_system_and_roundtrips() {
        // 旧配置没有 theme 字段：回落为跟随系统
        let old = r#"{"recent_files":["a.kdbx"],"auto_lock_minutes":5}"#;
        let c: AppConfig = serde_json::from_str(old).unwrap();
        assert_eq!(c.theme, "system");
        assert_eq!(AppConfig::default().theme, "system");

        // 选择黑金后能保存并读回
        let mut c = AppConfig::default();
        c.theme = "gold".into();
        let json = serde_json::to_string(&c).unwrap();
        let back: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.theme, "gold");
    }
}
