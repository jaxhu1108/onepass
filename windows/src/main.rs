// 发布构建隐藏控制台窗口（GUI 子系统）
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod autotype;
mod config;
mod envelope;
mod kdbx;
mod passgen;
mod scheme;
mod scheme_ui;
mod sequence;
mod sync;
mod theme;
mod totp;
mod update;
mod urlmatch;

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use eframe::egui;

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// 启动日志超过该大小会先清空重写，避免无限增长
const LOG_MAX_BYTES: u64 = 256 * 1024;
/// 强制渲染后端：命令行 `--renderer=wgpu|glow` 或环境变量 `ONEPASS_RENDERER=wgpu|glow`
const ENV_RENDERER: &str = "ONEPASS_RENDERER";
/// 内部使用：标记本进程是渲染后端初始化失败后自动重启的回退子进程
const ENV_FALLBACK: &str = "ONEPASS_RENDERER_FALLBACK";

/// 渲染后端。默认 wgpu（Windows 上显式禁用 Vulkan，只用 DirectX 12 / OpenGL）；
/// 初始化失败时自动改用 glow（OpenGL）重启再试。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    Wgpu,
    Glow,
}

impl Backend {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "wgpu" | "dx12" | "d3d12" | "vulkan" => Some(Self::Wgpu),
            "glow" | "gl" | "opengl" => Some(Self::Glow),
            _ => None,
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Wgpu => Self::Glow,
            Self::Glow => Self::Wgpu,
        }
    }

    fn env_value(self) -> &'static str {
        match self {
            Self::Wgpu => "wgpu",
            Self::Glow => "glow",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Wgpu => "wgpu (DirectX 12 / OpenGL)",
            Self::Glow => "glow (OpenGL)",
        }
    }

    fn to_eframe(self) -> eframe::Renderer {
        match self {
            Self::Wgpu => eframe::Renderer::Wgpu,
            Self::Glow => eframe::Renderer::Glow,
        }
    }
}

fn main() {
    init_logger();
    log_line(&format!(
        "=== OnePass {APP_VERSION} 启动 | pid={} | {} | 远程会话={} | exe={:?} | cwd={:?}",
        std::process::id(),
        os_label(),
        is_remote_session(),
        std::env::current_exe().ok(),
        std::env::current_dir().ok(),
    ));
    log_line(&format!(
        "环境变量: {ENV_RENDERER}={:?} WGPU_BACKEND={:?} {ENV_FALLBACK}={:?}",
        std::env::var(ENV_RENDERER).ok(),
        std::env::var("WGPU_BACKEND").ok(),
        std::env::var(ENV_FALLBACK).ok(),
    ));

    // 启动时记录一次 macOS 辅助功能授权状态与运行位置，便于排查 TCC / App Translocation 问题
    #[cfg(target_os = "macos")]
    {
        let env = autotype::permission_env();
        log_line(&format!(
            "macOS 辅助功能: trusted={} | translocation={} | in_applications={} | 签名={} | exe={}",
            autotype::is_trusted(),
            env.translocated,
            env.in_applications,
            autotype::signing_kind().label(),
            env.exe
        ));
    }

    let fallback_child = std::env::var_os(ENV_FALLBACK).is_some();

    // 单实例：回退重启的子进程跳过检测（父进程随即退出并释放互斥体）
    if !fallback_child && single_instance::already_running() {
        log_line("已有实例在运行，本次启动退出");
        return;
    }

    // 未处理的 panic：写日志 + 弹窗提示（release 为 panic=abort，钩子仍会先执行）
    std::panic::set_hook(Box::new(|info| {
        let msg = format!("panic: {info}");
        log_line(&msg);
        show_error_dialog("OnePass 运行异常", &format!("{msg}\n\n{}", diag_footer()));
    }));

    let backend = preferred_backend().unwrap_or(Backend::Wgpu);
    log_line(&format!("渲染后端: {}", backend.label()));

    match run(backend.to_eframe()) {
        Ok(()) => log_line("窗口已关闭，进程正常退出"),
        Err(err) => {
            let detail = format!("{err:?}\n{err}");
            log_line(&format!("渲染后端 {} 初始化失败: {detail}", backend.label()));

            if fallback_child {
                // 已自动回退过一次仍然失败：两种后端都不可用，明确告知用户
                let text = format!(
                    "无法初始化图形渲染环境（最后尝试：{}）。\n\n\
                     可能原因：\n\
                     · 显卡驱动过旧，不支持 DirectX 12，也不支持 OpenGL 2.1 及以上；\n\
                     · 当前处于远程桌面 / 虚拟机环境，图形加速不可用；\n\
                     · 安全软件拦截了程序加载图形驱动。\n\n\
                     错误详情：\n{detail}\n\n{}",
                    backend.label(),
                    diag_footer(),
                );
                log_line("回退后端同样失败，启动终止");
                show_error_dialog("OnePass 启动失败", &text);
            } else {
                // 换另一种渲染后端重启再试（winit 事件循环每进程只能创建一次，所以交给子进程）
                spawn_fallback(backend.other(), &detail);
            }
        }
    }
}

/// 读取强制指定的渲染后端：命令行 `--renderer=...` 优先，其次环境变量 `ONEPASS_RENDERER`。
fn preferred_backend() -> Option<Backend> {
    let mut raw: Option<String> = None;
    for arg in std::env::args().skip(1) {
        if let Some(v) = arg.strip_prefix("--renderer=") {
            raw = Some(v.to_string());
        }
    }
    if raw.is_none() {
        if let Ok(v) = std::env::var(ENV_RENDERER) {
            raw = Some(v);
        }
    }
    let raw = raw?;
    match Backend::parse(&raw) {
        Some(b) => Some(b),
        None => {
            log_line(&format!("忽略无法识别的渲染后端设置: {raw:?}（可选 wgpu / glow）"));
            None
        }
    }
}

/// 当前后端失败后，启动一个带 `ONEPASS_RENDERER=<另一种>` 的子进程重试。
fn spawn_fallback(next: Backend, prev_detail: &str) {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            log_line(&format!("无法获取自身路径，无法回退: {e}"));
            show_error_dialog(
                "OnePass 启动失败",
                &format!(
                    "图形渲染环境初始化失败，且无法自动回退重试（{e}）。\n\n错误详情：\n{prev_detail}\n\n{}",
                    diag_footer()
                ),
            );
            return;
        }
    };
    let mut cmd = std::process::Command::new(&exe);
    cmd.env(ENV_RENDERER, next.env_value()).env(ENV_FALLBACK, "1");
    match cmd.spawn() {
        Ok(child) => {
            log_line(&format!(
                "已启动回退进程 pid={}，渲染后端切换为 {}",
                child.id(),
                next.label()
            ));
        }
        Err(e) => {
            log_line(&format!("启动回退进程失败: {e}"));
            show_error_dialog(
                "OnePass 启动失败",
                &format!(
                    "图形渲染环境初始化失败，自动回退（{}）也未能启动：{e}\n\n错误详情：\n{prev_detail}\n\n{}",
                    next.label(),
                    diag_footer()
                ),
            );
        }
    }
}

fn run(renderer: eframe::Renderer) -> eframe::Result {
    // 窗口外观：
    //   - macOS：保留原生标题栏（原生圆角 / 阴影 / 交通灯），内容铺满整个窗口（透明标题栏、隐藏标题）；
    //   - Windows / Linux：无边框窗口，右上角窗口控制按钮（最小化 / 最大化 / 关闭）、工具栏、拖拽与边缘缩放全部自绘。
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("OnePass")
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([940.0, 620.0])
        .with_app_id("OnePass.Desktop");

    #[cfg(target_os = "macos")]
    {
        viewport = viewport
            .with_decorations(true)
            .with_fullsize_content_view(true)
            .with_titlebar_shown(false)
            .with_title_shown(false)
            .with_titlebar_buttons_shown(true);
    }
    #[cfg(not(target_os = "macos"))]
    {
        viewport = viewport.with_decorations(false);
    }

    if let Some((rgba, w, h)) = theme::icon_rgba(128) {
        viewport = viewport.with_icon(Arc::new(egui::IconData {
            rgba,
            width: w,
            height: h,
        }));
    }

    let mut options = eframe::NativeOptions {
        viewport,
        centered: true,
        renderer,
        ..Default::default()
    };
    graphics::restrict_backends(&mut options);

    eframe::run_native(
        "OnePass",
        options,
        Box::new(|cc| Ok(Box::new(app::OnePassApp::new(cc)))),
    )
}

// ---------------------------------------------------------------------------
// 图形后端选择
// ---------------------------------------------------------------------------

/// wgpu-core 注册后端的顺序是 Vulkan → DX12 → GL，即默认会优先枚举 Vulkan。
/// 部分旧 Intel 核显的 Vulkan 驱动（`igvk64.dll` 等）在远程桌面 / 虚拟机等环境下
/// 创建设备时会触发 `0xC0000005` 访问冲突，进程启动即崩溃（这种原生异常无法被
/// Rust 的 panic 钩子或“失败后回退”捕获，只能在进入 wgpu 之前把 Vulkan 排除掉）。
///
/// Windows 上显式排除 Vulkan，只用 DX12 / GL；用户仍可通过 `WGPU_BACKEND`
/// 环境变量显式指定后端来覆盖本设置。
mod graphics {
    use eframe::NativeOptions;

    pub fn restrict_backends(options: &mut NativeOptions) {
        #[cfg(windows)]
        {
            if std::env::var_os("WGPU_BACKEND").is_some() {
                // 用户已显式指定后端，尊重其选择
                return;
            }

            // 仅保留 DX12 与 GL：wgpu 会在两者中选择可用的适配器
            options.wgpu_options.wgpu_setup = eframe::egui_wgpu::WgpuSetup::CreateNew(
                eframe::egui_wgpu::WgpuSetupCreateNew {
                    instance_descriptor: eframe::egui_wgpu::wgpu::InstanceDescriptor {
                        backends: eframe::egui_wgpu::wgpu::Backends::DX12
                            | eframe::egui_wgpu::wgpu::Backends::GL,
                        ..eframe::egui_wgpu::wgpu::InstanceDescriptor::new_without_display_handle()
                    },
                    ..eframe::egui_wgpu::WgpuSetupCreateNew::without_display_handle()
                },
            );
        }

        #[cfg(not(windows))]
        {
            let _ = options;
        }
    }
}

// ---------------------------------------------------------------------------
// 启动诊断日志与错误提示
// ---------------------------------------------------------------------------

/// 把 egui / eframe / wgpu / glow 等库的日志（log crate）也写入启动日志，
/// 便于定位“窗口起不来 / 画面空白”一类渲染问题。默认 Info 级，`ONEPASS_LOG_LEVEL=debug` 提级。
fn init_logger() {
    struct FileLogger;
    impl log::Log for FileLogger {
        fn enabled(&self, meta: &log::Metadata<'_>) -> bool {
            meta.level() <= log::max_level()
        }
        fn log(&self, record: &log::Record<'_>) {
            if self.enabled(record.metadata()) {
                log_line(&format!(
                    "[{} {}] {}",
                    record.level(),
                    record.target(),
                    record.args()
                ));
            }
        }
        fn flush(&self) {}
    }
    static LOGGER: FileLogger = FileLogger;
    if log::set_logger(&LOGGER).is_ok() {
        let level = match std::env::var("ONEPASS_LOG_LEVEL").ok().as_deref() {
            Some("trace") => log::LevelFilter::Trace,
            Some("debug") => log::LevelFilter::Debug,
            Some("warn") => log::LevelFilter::Warn,
            Some("error") => log::LevelFilter::Error,
            Some("off") => log::LevelFilter::Off,
            _ => log::LevelFilter::Info,
        };
        log::set_max_level(level);
    }
}

static LOG_LOCK: Mutex<()> = Mutex::new(());

/// 启动诊断日志路径：`%APPDATA%\OnePass\OnePass\data\startup.log`（与 config.json 同目录）。
fn log_file() -> Option<PathBuf> {
    let dir = directories::ProjectDirs::from("com", "OnePass", "OnePass")?
        .data_dir()
        .to_path_buf();
    let _ = std::fs::create_dir_all(&dir);
    Some(dir.join("startup.log"))
}

/// 追加一行带时间戳的日志；文件超过上限先清空重建。
pub fn log_line(msg: &str) {
    let line = format!("[{}] [pid {}] {msg}\n", timestamp(), std::process::id());
    #[cfg(debug_assertions)]
    eprint!("{line}");
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(path) = log_file() else { return };
    if let Ok(m) = std::fs::metadata(&path) {
        if m.len() > LOG_MAX_BYTES {
            let _ = std::fs::remove_file(&path);
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = f.write_all(line.as_bytes());
    }
}

/// 错误弹窗里附带的诊断信息（日志路径、Windows 版本、程序版本）。
fn diag_footer() -> String {
    format!(
        "诊断日志：{}\n系统：{}\n程序版本：OnePass {APP_VERSION}",
        log_file()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "（无法确定）".into()),
        os_label(),
    )
}

#[cfg(windows)]
fn timestamp() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds
    )
}

#[cfg(not(windows))]
fn timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    utc_string(secs)
}

/// UNIX 秒 → `YYYY-MM-DD HH:MM:SS.mmm`（UTC，用于非 Windows 平台日志时间戳）
#[cfg(not(windows))]
fn utc_string(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant 的 civil_from_days 算法
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}.000")
}

/// 准确的操作系统版本（RtlGetVersion 不受兼容性清单影响；GetVersionEx 在无清单时会谎报 Win8.1）。
#[cfg(windows)]
pub fn os_version() -> String {
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;
    let mut info: OSVERSIONINFOW = unsafe { std::mem::zeroed() };
    info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOW>() as u32;
    let status = unsafe { RtlGetVersion(&mut info) };
    if status == 0 {
        format!("{}.{}.{}", info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber)
    } else {
        format!("unknown (RtlGetVersion=0x{status:x})")
    }
}

#[cfg(not(windows))]
pub fn os_version() -> String {
    "non-windows".into()
}

/// 启动日志里的人类可读系统标识
pub fn os_label() -> String {
    #[cfg(windows)]
    {
        format!("Windows {}", os_version())
    }
    #[cfg(target_os = "macos")]
    {
        format!(
            "macOS {}",
            std::process::Command::new("sw_vers")
                .arg("-productVersion")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".into())
        )
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        "Unix/Linux".to_string()
    }
}

/// 是否运行在远程桌面会话中（RDP / 远程协助），此时显卡加速往往不可用。
#[cfg(windows)]
pub fn is_remote_session() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

#[cfg(not(windows))]
pub fn is_remote_session() -> bool {
    false
}

#[cfg(windows)]
fn show_error_dialog(title: &str, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND,
    };
    let mut body: String = text.chars().take(3000).collect();
    if body.len() < text.len() {
        body.push_str("\n…（内容过长已截断，完整信息见诊断日志）");
    }
    let t: Vec<u16> = body.encode_utf16().chain(std::iter::once(0)).collect();
    let c: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            t.as_ptr(),
            c.as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
        );
    }
}

#[cfg(not(windows))]
fn show_error_dialog(title: &str, text: &str) {
    eprintln!("{title}: {text}");
    #[cfg(target_os = "macos")]
    {
        let body: String = text.chars().take(2000).collect();
        let _ = std::process::Command::new("osascript")
            .arg("-e")
            .arg("on run argv")
            .arg("-e")
            .arg("display dialog (item 1 of argv) with title (item 2 of argv) buttons {\"好\"} default button 1 with icon stop")
            .arg("-e")
            .arg("end run")
            .arg(&body)
            .arg(title)
            .status();
    }
}

#[cfg(windows)]
mod single_instance {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxW};

    /// 通过命名互斥体保证单实例运行；重复启动时弹窗提示并退出。
    pub fn already_running() -> bool {
        let name: Vec<u16> = "Local\\OnePass.SingleInstance.v1\0".encode_utf16().collect();
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if handle.is_null() {
                return false;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                let text: Vec<u16> = "OnePass 已在运行，请查看系统托盘图标。\0"
                    .encode_utf16()
                    .collect();
                let caption: Vec<u16> = "OnePass\0".encode_utf16().collect();
                MessageBoxW(
                    std::ptr::null_mut(),
                    text.as_ptr(),
                    caption.as_ptr(),
                    MB_OK | MB_ICONINFORMATION,
                );
                // 句柄故意不关闭：进程退出时由系统回收
                return true;
            }
        }
        false
    }
}

#[cfg(target_os = "macos")]
mod single_instance {
    //! macOS 单实例：数据目录下的 `onepass.lock` 记录运行中进程的 PID。
    //! 旧实例已退出（PID 不存在）时覆盖锁文件；新实例检测到存活 PID 则弹窗提示后退出。

    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::PathBuf;

    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    fn lock_path() -> Option<PathBuf> {
        let dir = directories::ProjectDirs::from("com", "OnePass", "OnePass")?
            .data_dir()
            .to_path_buf();
        let _ = std::fs::create_dir_all(&dir);
        Some(dir.join("onepass.lock"))
    }

    fn pid_alive(pid: i32) -> bool {
        pid > 0 && unsafe { kill(pid, 0) == 0 }
    }

    pub fn already_running() -> bool {
        let Some(path) = lock_path() else {
            return false;
        };
        if let Ok(s) = std::fs::read_to_string(&path) {
            if let Ok(pid) = s.trim().parse::<i32>() {
                if pid != std::process::id() as i32 && pid_alive(pid) {
                    notify_running();
                    return true;
                }
            }
        }
        if let Ok(mut f) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
        {
            let _ = write!(f, "{}", std::process::id());
        }
        false
    }

    fn notify_running() {
        let _ = std::process::Command::new("osascript")
            .arg("-e")
            .arg("display dialog \"OnePass 已在运行，请查看 Dock 中的窗口。\" with title \"OnePass\" buttons {\"好\"} default button 1 with icon note")
            .spawn();
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
mod single_instance {
    pub fn already_running() -> bool {
        false
    }
}
