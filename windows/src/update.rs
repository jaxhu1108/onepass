//! 应用内更新：向自建更新服务器查询最新版本 → 下载安装包并校验 SHA-256 → 按安装方式安装并重启。
//!
//! 更新服务器（App Update API）：
//!   - 地址不入库，在构建时由环境变量注入：`ONEPASS_UPDATE_LAN_BASE`（局域网，优先，连接超时 2 秒）与
//!     `ONEPASS_UPDATE_PUBLIC_BASE`（公网回退，连接超时 6 秒）；两者都未设置时不做检查；
//!   - 三个应用分别对应 Windows 安装包 / Windows 便携版 / macOS 应用包，
//!     查询与下载走同一个 base（避免内网查到、公网下载的情况）；
//!   - `versionCode` = major * 10000 + minor * 100 + patch（2.3.11 → 20311）。
//!
//! 安装方式：
//!   - Windows 便携版：下载 `onepass-portable.exe`，由后台 PowerShell 脚本等本进程退出后覆盖当前 exe 并重启；
//!   - Windows 安装包：下载 `OnePass-Setup-<版本>.exe`，等本进程退出后 `/VERYSILENT` 静默安装到原位置并重启；
//!   - macOS：下载 `OnePass.app.zip`，解压后替换当前 `OnePass.app`（失败则还原备份），随后重新打开。

use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

/// 局域网更新服务器地址（构建时由环境变量 `ONEPASS_UPDATE_LAN_BASE` 注入；未设置时为空）
pub const LAN_BASE: &str = match option_env!("ONEPASS_UPDATE_LAN_BASE") {
    Some(v) => v,
    None => "",
};
/// 公网回退地址（构建时由环境变量 `ONEPASS_UPDATE_PUBLIC_BASE` 注入；未设置时为空）
pub const PUBLIC_BASE: &str = match option_env!("ONEPASS_UPDATE_PUBLIC_BASE") {
    Some(v) => v,
    None => "",
};

/// 已配置的更新服务器（按优先级：局域网 → 公网），忽略构建时未注入的空地址。
fn configured_bases(lan: &'static str, public: &'static str) -> Vec<(&'static str, Duration)> {
    let mut out = Vec::new();
    if !lan.is_empty() {
        out.push((lan, Duration::from_secs(2)));
    }
    if !public.is_empty() {
        out.push((public, Duration::from_secs(6)));
    }
    out
}

/// 当前构建配置的更新服务器列表；为空表示未配置。
pub fn bases() -> Vec<(&'static str, Duration)> {
    configured_bases(LAN_BASE, PUBLIC_BASE)
}

/// 从 base 地址中取主机名（去掉协议与路径）；空地址返回 None。
fn host_of(base: &str) -> Option<String> {
    let base = base.trim();
    if base.is_empty() {
        return None;
    }
    let rest = base.split("://").nth(1).unwrap_or(base);
    let host = rest.split('/').next().unwrap_or(rest);
    (!host.is_empty()).then(|| host.to_string())
}

/// 界面显示用的更新服务器主机名（优先公网地址；未配置时返回 None）。
pub fn server_host() -> Option<String> {
    [PUBLIC_BASE, LAN_BASE].into_iter().find_map(host_of)
}

pub const APP_WIN_SETUP: &str = "onepass_win_setup";
pub const APP_WIN_PORTABLE: &str = "onepass_win_portable";
pub const APP_MACOS: &str = "onepass_macos";

/// 后台更新消息（由更新线程发回界面线程）
#[derive(Debug, Clone)]
pub enum UpdateEvent {
    /// 检查更新完成：`Ok(Some(release))` 有新版本，`Ok(None)` 已是最新，`Err` 检查失败
    Checked(Result<Option<Release>, String>),
    /// 下载进度
    Progress { downloaded: u64, total: u64 },
    /// 下载与校验完成：`Ok(文件路径)` 成功，`Err` 失败原因
    Downloaded(Result<PathBuf, String>),
}

/// 更新服务器返回的新版本信息
#[derive(Debug, Clone)]
pub struct Release {
    /// 更新服务器应用 ID
    pub app_id: String,
    /// 语义化版本号（如 2.3.11）
    pub version_name: String,
    /// 更新说明
    pub changelog: String,
    /// normal / critical / mandatory
    pub update_type: String,
    /// 安装包大小（字节）
    pub file_size: u64,
    /// 安装包 SHA-256（小写十六进制）
    pub checksum: String,
    /// 相对下载地址（形如 `/api/update/<appId>/download/<packageId>`）
    pub download_url: String,
    /// 命中该版本的 base（内网或公网），下载沿用同一 base 的源站
    pub base: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct LatestResponse {
    #[serde(default)]
    has_update: bool,
    #[serde(default)]
    version_code: u64,
    #[serde(default)]
    version_name: String,
    #[serde(default)]
    changelog: String,
    #[serde(default)]
    update_type: String,
    #[serde(default)]
    file_size: u64,
    #[serde(default)]
    checksum: String,
    #[serde(default)]
    download_url: String,
}

impl Release {
    /// 绝对下载地址：`download_url` 以 `/api/` 开头，源站 = base 去掉末尾 `/api`
    pub fn download_url_abs(&self) -> String {
        let origin = self.base.trim_end_matches('/').trim_end_matches("/api");
        if self.download_url.starts_with('/') {
            format!("{origin}{}", self.download_url)
        } else {
            format!("{origin}/{}", self.download_url)
        }
    }

    /// 更新类型的中文说明（空串表示普通更新）
    pub fn update_type_label(&self) -> &'static str {
        match self.update_type.as_str() {
            "mandatory" => "必须更新",
            "critical" => "重要更新",
            _ => "",
        }
    }
}

/// 版本号 → 更新服务器使用的 versionCode（major * 10000 + minor * 100 + patch）
pub fn version_code(version: &str) -> u64 {
    let mut parts = version.trim().trim_start_matches('v').split('.');
    let major: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch: u64 = parts
        .next()
        .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next().and_then(|s| s.parse().ok()))
        .unwrap_or(0);
    major * 10000 + minor * 100 + patch
}

/// 当前程序版本的 versionCode
pub fn current_version_code() -> u64 {
    version_code(env!("CARGO_PKG_VERSION"))
}

/// 当前安装方式对应的应用 ID
pub fn app_id() -> &'static str {
    if cfg!(target_os = "macos") {
        APP_MACOS
    } else if is_portable_install() {
        APP_WIN_PORTABLE
    } else {
        APP_WIN_SETUP
    }
}

/// Windows：当前 exe 所在目录可写视为便携版（直接替换 exe），否则视为安装包安装（如 Program Files）
pub fn is_portable_install() -> bool {
    if cfg!(target_os = "macos") {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    let probe = dir.join(format!(".onepass-write-test-{}", std::process::id()));
    match std::fs::write(&probe, b"ok") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// 安装方式的界面文案
pub fn install_kind_label() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS 应用包（解压后替换当前 OnePass.app 并重启）"
    } else if is_portable_install() {
        "Windows 便携版（替换当前程序文件后重启）"
    } else {
        "Windows 安装包（静默安装到原位置后重启，可能需要管理员确认）"
    }
}

fn client(connect_timeout: Duration, timeout: Duration) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .build()
        .map_err(|e| format!("初始化网络客户端失败：{e}"))
}

fn build_release(base: &str, resp: LatestResponse) -> Release {
    Release {
        app_id: app_id().to_string(),
        version_name: resp.version_name,
        changelog: resp.changelog,
        update_type: resp.update_type,
        file_size: resp.file_size,
        checksum: resp.checksum,
        download_url: resp.download_url,
        base: base.to_string(),
    }
}

/// 查询新版本（同步，仅可在后台线程调用）。内网优先，失败或超时回退公网。
pub fn check() -> Result<Option<Release>, String> {
    let bases = bases();
    if bases.is_empty() {
        return Err(
            "未配置更新服务器（构建时未设置 ONEPASS_UPDATE_LAN_BASE / ONEPASS_UPDATE_PUBLIC_BASE）"
                .into(),
        );
    }
    let mut last_err = String::new();
    for (base, connect) in bases {
        match check_at(base, connect) {
            Ok(v) => return Ok(v),
            Err(e) => last_err = e,
        }
    }
    Err(format!("检查更新失败：{last_err}"))
}

fn check_at(base: &str, connect: Duration) -> Result<Option<Release>, String> {
    let http = client(connect, Duration::from_secs(15))?;
    let app = app_id();
    let url = format!(
        "{base}/update/{app}/latest?currentVersionCode={}",
        current_version_code()
    );
    let resp = http
        .get(&url)
        .send()
        .map_err(|e| format!("无法连接更新服务器（{base}）：{e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(match status.as_u16() {
            404 => format!("更新服务器上没有应用 {app} 或还没有发布包（404）"),
            _ => format!("更新服务器返回 {status}"),
        });
    }
    let latest: LatestResponse = resp
        .json()
        .map_err(|e| format!("解析更新响应失败：{e}"))?;
    if !latest.has_update || latest.version_code <= current_version_code() {
        return Ok(None);
    }
    if latest.download_url.is_empty() {
        return Err("更新响应缺少下载地址".into());
    }
    Ok(Some(build_release(base, latest)))
}

fn download_file_name(release: &Release) -> String {
    if release.app_id == APP_MACOS {
        "OnePass.app.zip".to_string()
    } else if release.app_id == APP_WIN_PORTABLE {
        "onepass-portable.exe".to_string()
    } else {
        format!("OnePass-Setup-{}.exe", release.version_name)
    }
}

/// 下载并校验安装包（同步，仅可在后台线程调用）。先写 `.part`，校验通过后再改名。
pub fn download(
    release: &Release,
    dest_dir: &Path,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<PathBuf, String> {
    let http = client(Duration::from_secs(6), Duration::from_secs(30 * 60))?;
    let url = release.download_url_abs();
    let resp = http
        .get(&url)
        .send()
        .map_err(|e| format!("下载更新失败：无法连接 {url}：{e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("下载更新失败：服务器返回 {status}"));
    }
    let total = resp
        .content_length()
        .filter(|n| *n > 0)
        .unwrap_or(release.file_size);
    std::fs::create_dir_all(dest_dir).map_err(|e| format!("无法创建下载目录：{e}"))?;
    let dest = dest_dir.join(download_file_name(release));
    let part = dest_dir.join(format!("{}.part", download_file_name(release)));
    let mut file = std::fs::File::create(&part).map_err(|e| format!("无法创建下载文件：{e}"))?;
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut reader = resp;
    let mut buf = vec![0u8; 64 * 1024];
    let mut downloaded: u64 = 0;
    let mut last_report = Instant::now();
    let mut last_bytes: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("下载更新失败：{e}"))?;
        if n == 0 {
            break;
        }
        use std::io::Write as _;
        file.write_all(&buf[..n])
            .map_err(|e| format!("写入下载文件失败：{e}"))?;
        hasher.update(&buf[..n]);
        downloaded += n as u64;
        if last_report.elapsed() >= Duration::from_millis(120) || downloaded - last_bytes >= 4 * 1024 * 1024 {
            last_report = Instant::now();
            last_bytes = downloaded;
            on_progress(downloaded, total.max(downloaded));
        }
    }
    drop(file);
    on_progress(downloaded, total.max(downloaded));
    let expected = release.checksum.trim().to_lowercase();
    if !expected.is_empty() {
        let digest = hasher.finalize();
        let mut actual = String::with_capacity(64);
        for b in digest {
            let _ = write!(actual, "{b:02x}");
        }
        if actual != expected {
            let _ = std::fs::remove_file(&part);
            return Err(format!(
                "下载的安装包校验失败（SHA-256 不一致）：期望 {expected}，实际 {actual}"
            ));
        }
    }
    if dest.exists() {
        let _ = std::fs::remove_file(&dest);
    }
    std::fs::rename(&part, &dest).map_err(|e| format!("保存下载文件失败：{e}"))?;
    Ok(dest)
}

/// 后台检查更新：完成后经 `tx` 发回 [`UpdateEvent::Checked`] 并唤醒界面重绘。
pub fn check_async(ctx: eframe::egui::Context, tx: Sender<UpdateEvent>) {
    std::thread::Builder::new()
        .name("onepass-update-check".into())
        .spawn(move || {
            let res = check();
            let _ = tx.send(UpdateEvent::Checked(res));
            ctx.request_repaint();
        })
        .ok();
}

/// 后台下载并校验：进度与结果经 `tx` 发回并唤醒界面重绘。
pub fn download_async(
    ctx: eframe::egui::Context,
    tx: Sender<UpdateEvent>,
    release: Release,
    dest_dir: PathBuf,
) {
    std::thread::Builder::new()
        .name("onepass-update-download".into())
        .spawn(move || {
            let res = download(&release, &dest_dir, |downloaded, total| {
                let _ = tx.send(UpdateEvent::Progress { downloaded, total });
                ctx.request_repaint();
            });
            let _ = tx.send(UpdateEvent::Downloaded(res));
            ctx.request_repaint();
        })
        .ok();
}

/// 下载目录：临时目录下独立的 `onepass-update`
pub fn download_dir() -> PathBuf {
    std::env::temp_dir().join("onepass-update")
}

#[cfg(target_os = "windows")]
fn ps_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "''"))
}

/// Windows：启动后台 PowerShell 脚本，等本进程退出后覆盖便携版 exe 或静默运行安装包，再重新启动 OnePass。
#[cfg(target_os = "windows")]
pub fn install(release: &Release, file: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径：{e}"))?;
    let pid = std::process::id();
    let dir = file.parent().ok_or("下载文件路径无效")?;
    let script = dir.join("onepass-update.ps1");
    let (new, exe_q) = (ps_quote(file), ps_quote(&exe));
    let body = if release.app_id == APP_WIN_PORTABLE {
        format!(
            r#"$ErrorActionPreference = 'Continue'
try {{ Wait-Process -Id {pid} -Timeout 60 -ErrorAction SilentlyContinue }} catch {{}}
Start-Sleep -Milliseconds 400
for ($i = 0; $i -lt 120; $i++) {{
    try {{
        Copy-Item -LiteralPath {new} -Destination {exe_q} -Force -ErrorAction Stop
        break
    }} catch {{
        Start-Sleep -Milliseconds 500
    }}
}}
Start-Process -FilePath {exe_q}
"#
        )
    } else {
        format!(
            r#"$ErrorActionPreference = 'Continue'
try {{ Wait-Process -Id {pid} -Timeout 60 -ErrorAction SilentlyContinue }} catch {{}}
Start-Sleep -Milliseconds 400
$p = Start-Process -FilePath {new} -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/CLOSEAPPLICATIONS' -PassThru -Wait
if ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010) {{
    Start-Process -FilePath {exe_q}
}}
"#
        )
    };
    std::fs::write(&script, body).map_err(|e| format!("写入更新脚本失败：{e}"))?;
    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
        ])
        .arg(&script)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .spawn()
        .map_err(|e| format!("启动更新程序失败：{e}"))?;
    Ok(())
}

/// macOS：解压 zip 并替换当前 OnePass.app（先改名备份，失败还原），随后后台延迟重新打开。
#[cfg(target_os = "macos")]
pub fn install(release: &Release, file: &Path) -> Result<(), String> {
    use std::process::Command;

    if release.app_id != APP_MACOS {
        return Err("更新包类型与当前平台不符".into());
    }
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径：{e}"))?;
    // .../OnePass.app/Contents/MacOS/OnePass → .../OnePass.app
    let app = exe
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .filter(|p| p.extension().map(|e| e == "app").unwrap_or(false))
        .ok_or("无法定位当前 OnePass.app")?
        .to_path_buf();
    let parent = app.parent().ok_or("无法定位 OnePass.app 所在目录")?;
    let pid = std::process::id();
    let tmp = parent.join(format!(".OnePass-update-{pid}"));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| {
        format!(
            "无法在 {} 创建解压目录（没有写入权限）：{e}",
            parent.display()
        )
    })?;
    let status = Command::new("/usr/bin/ditto")
        .arg("-x")
        .arg("-k")
        .arg(file)
        .arg(&tmp)
        .status()
        .map_err(|e| format!("解压更新包失败：{e}"))?;
    if !status.success() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err("解压更新包失败（ditto 返回非零）".into());
    }
    let new_app = tmp.join("OnePass.app");
    if !new_app.is_dir() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err("更新包内没有找到 OnePass.app".into());
    }
    let backup = parent.join(format!(".OnePass.old-{pid}"));
    let _ = std::fs::remove_dir_all(&backup);
    if let Err(e) = std::fs::rename(&app, &backup) {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(format!("无法替换当前 OnePass.app（没有写入权限？）：{e}"));
    }
    let status = Command::new("/usr/bin/ditto").arg(&new_app).arg(&app).status();
    match status {
        Ok(s) if s.success() => {
            let _ = Command::new("/usr/bin/xattr")
                .args(["-dr", "com.apple.quarantine"])
                .arg(&app)
                .status();
            let _ = std::fs::remove_dir_all(&backup);
            let _ = std::fs::remove_dir_all(&tmp);
        }
        _ => {
            let _ = std::fs::remove_dir_all(&app);
            let _ = std::fs::rename(&backup, &app);
            let _ = std::fs::remove_dir_all(&tmp);
            return Err("复制新版本 OnePass.app 失败，已还原旧版本".into());
        }
    }
    // 本进程退出后再重新打开新版本（避免单实例检测拦下新进程）
    Command::new("/bin/sh")
        .arg("-c")
        .arg("sleep 2; /usr/bin/open \"$1\"")
        .arg("onepass-update")
        .arg(&app)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("启动新版本失败：{e}"))?;
    Ok(())
}

/// 其他平台不支持自动安装
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn install(_release: &Release, _file: &Path) -> Result<(), String> {
    Err("当前平台不支持自动安装更新，请手动下载".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_code_encodes_semver() {
        assert_eq!(version_code("2.3.10"), 20310);
        assert_eq!(version_code("2.3.11"), 20311);
        assert_eq!(version_code("3.0.0"), 30000);
        assert_eq!(version_code("v2.10.2-beta.1"), 21002);
    }

    #[test]
    fn download_url_uses_origin_of_hit_base() {
        let rel = Release {
            app_id: APP_MACOS.into(),
            version_name: "2.3.11".into(),
            changelog: String::new(),
            update_type: "normal".into(),
            file_size: 0,
            checksum: String::new(),
            download_url: "/api/update/onepass_macos/download/400".into(),
            base: "http://lan.example.test:18083/api".into(),
        };
        assert_eq!(
            rel.download_url_abs(),
            "http://lan.example.test:18083/api/update/onepass_macos/download/400"
        );
        let pub_rel = Release {
            base: "https://update.example.test:7777/api".into(),
            ..rel
        };
        assert_eq!(
            pub_rel.download_url_abs(),
            "https://update.example.test:7777/api/update/onepass_macos/download/400"
        );
    }

    #[test]
    fn configured_bases_skip_empty_and_keep_priority() {
        assert!(configured_bases("", "").is_empty());
        let only_public = configured_bases("", "https://update.example.test/api");
        assert_eq!(only_public.len(), 1);
        assert_eq!(only_public[0].0, "https://update.example.test/api");
        assert_eq!(only_public[0].1, Duration::from_secs(6));
        let both = configured_bases("http://lan.example.test/api", "https://update.example.test/api");
        assert_eq!(both[0].0, "http://lan.example.test/api");
        assert_eq!(both[0].1, Duration::from_secs(2));
        assert_eq!(both[1].0, "https://update.example.test/api");
        assert_eq!(both[1].1, Duration::from_secs(6));
    }

    #[test]
    fn host_of_strips_scheme_and_path() {
        assert_eq!(
            host_of("https://update.example.test:7777/api"),
            Some("update.example.test:7777".to_string())
        );
        assert_eq!(
            host_of("http://10.0.0.2:18083/api"),
            Some("10.0.0.2:18083".to_string())
        );
        assert_eq!(host_of(""), None);
        assert_eq!(host_of("   "), None);
    }

    #[test]
    fn download_file_names_follow_app_id() {
        let mk = |app: &str| Release {
            app_id: app.into(),
            version_name: "2.3.11".into(),
            changelog: String::new(),
            update_type: "normal".into(),
            file_size: 0,
            checksum: String::new(),
            download_url: String::new(),
            base: "http://lan.example.test:18083/api".into(),
        };
        assert_eq!(download_file_name(&mk(APP_WIN_SETUP)), "OnePass-Setup-2.3.11.exe");
        assert_eq!(download_file_name(&mk(APP_WIN_PORTABLE)), "onepass-portable.exe");
        assert_eq!(download_file_name(&mk(APP_MACOS)), "OnePass.app.zip");
    }
}
