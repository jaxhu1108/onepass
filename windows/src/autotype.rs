//! Auto-Type 执行层：全局热键线程 + 安全键盘模拟（对齐 KeePass / MacPass 行为）。
//!
//! - 热键：Windows 为 `Ctrl+Alt+X`（独立线程 `RegisterHotKey`，事件入共享队列并唤醒界面）；
//!   macOS 为 `Option+Command+X`（主线程 `RegisterEventHotKey`，Carbon 回调唤醒界面）；
//! - 实际输入由 `run()` 在后台线程完成：等待修饰键松开 → 校验/恢复目标窗口前台 →
//!   用 `SendInput` 逐动作执行编译好的序列（Unicode 注入，不经剪贴板、不受输入法影响）；
//! - 输入前校验前台窗口仍是目标窗口且不是 OnePass 自身，避免把凭据敲进错误程序；
//! - 序列明文在输入完成后用 `zeroize` 擦除。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use eframe::egui;

use crate::scheme::CompiledPlan;
use crate::sequence::{self, Action};

/// 全局热键文案（界面提示与设置页共用）
///
/// - Windows / Linux：`Ctrl+Alt+X`
/// - macOS：`Option+Command+X`（`⌥⌘X`）
#[cfg(target_os = "macos")]
pub const HOTKEY_LABEL: &str = "Option+Command+X";
#[cfg(not(target_os = "macos"))]
pub const HOTKEY_LABEL: &str = "Ctrl+Alt+X";

/// 后台线程 → 界面线程的事件
#[derive(Debug, Clone)]
pub enum AutoTypeEvent {
    /// 热键被按下
    Triggered,
    /// 一次自动输入正常完成
    Finished,
    /// 自动输入被中止（附带原因）
    Failed(String),
    /// 热键注册失败（被其他程序占用等）
    HotkeyError(String),
    /// 热键已成功注册
    HotkeyOk,
    /// 方案某一步开始执行（`step` 为 1-based 序号）
    StepStarted { step: usize, total: usize, name: String },
    /// 方案某一步完成
    StepCompleted { step: usize, total: usize },
    /// 整个方案执行完成
    SchemeFinished { executed: usize, skipped: Vec<usize>, elapsed_ms: u128 },
    /// 方案被停止（手动点停止，或执行中前台窗口被切走）
    SchemeStopped { step: usize, total: usize, name: String, reason: StopReason, in_step: bool },
    /// 方案未能开始或执行失败（`step == 0` 表示尚未开始任何一步）
    SchemeFailed { step: usize, total: usize, name: String, reason: String, hint: String },
}

/// 方案执行被停止的原因
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// 用户点了「停止」（或再次按下热键）
    User,
    /// 执行过程中前台窗口被切走
    FocusLost,
}

impl StopReason {
    /// 报告里用的简短原因
    pub fn label(self) -> &'static str {
        match self {
            StopReason::User => "已手动停止",
            StopReason::FocusLost => "前台窗口已切换，已停止输入",
        }
    }
}

/// 前台窗口信息
#[derive(Debug, Clone)]
pub struct ForegroundInfo {
    pub title: String,
    /// 前台窗口是否属于 OnePass 自身
    pub is_ours: bool,
    /// 前台窗口句柄（0 表示无窗口）
    pub hwnd: isize,
}

static TYPING: AtomicBool = AtomicBool::new(false);
/// 方案执行期间用户请求停止（由「停止」按钮或再次按下热键设置）
static CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);

/// `TYPING` / `CANCEL_REQUESTED` 的兜底守卫：执行线程因 panic 等任何方式提前退出时
/// 都会复位这两个标志，避免 `is_typing()` 永久为 true（热键被挡、自动锁失效）。
/// 正常结束时由执行线程先显式复位再 `disarm()`，保持「先复位、后推终态事件」的原有顺序。
struct TypingGuard {
    armed: bool,
}

impl TypingGuard {
    fn new() -> Self {
        Self { armed: true }
    }

    /// 正常复位完成后解除守卫，避免在下一轮自动输入已开始时误复位标志
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for TypingGuard {
    fn drop(&mut self) {
        if self.armed {
            CANCEL_REQUESTED.store(false, Ordering::SeqCst);
            TYPING.store(false, Ordering::SeqCst);
        }
    }
}

static LAST_TARGET: Mutex<Option<TargetInfo>> = Mutex::new(None);

struct TargetInfo {
    hwnd: isize,
    title: String,
}

/// 当前是否有一次自动输入正在进行
pub fn is_typing() -> bool {
    TYPING.load(Ordering::SeqCst)
}

/// 请求停止当前正在执行的方案（下一步开始前或延时中生效；不会立刻中断正在注入的按键）
pub fn request_stop() {
    if TYPING.load(Ordering::SeqCst) {
        CANCEL_REQUESTED.store(true, Ordering::SeqCst);
    }
}

/// 请求停止并等待执行线程结束（最多 `timeout_ms` 毫秒）；返回是否已停止。
///
/// 用于锁定/退出前确保不再有按键注入。
pub fn stop_and_wait(timeout_ms: u64) -> bool {
    if !is_typing() {
        return true;
    }
    CANCEL_REQUESTED.store(true, Ordering::SeqCst);
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(timeout_ms) {
        if !is_typing() {
            return true;
        }
        sleep_ms(10);
    }
    !is_typing()
}

/// 最近一次热键触发时记录的目标窗口（用于选择/确认弹窗后恢复前台）
pub fn last_target() -> Option<(isize, String)> {
    LAST_TARGET
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|t| (t.hwnd, t.title.clone())))
}

pub fn set_last_target(hwnd: isize, title: &str) {
    if let Ok(mut g) = LAST_TARGET.lock() {
        *g = Some(TargetInfo {
            hwnd,
            title: title.to_string(),
        });
    }
}

pub struct AutoTypeHandle {
    queue: Arc<Mutex<Vec<AutoTypeEvent>>>,
    ctx: egui::Context,
    #[cfg(windows)]
    thread_id: u32,
    #[cfg(target_os = "macos")]
    hotkey: imp::MacHotkey,
}

/// 启动热键线程。`enabled == false` 时线程照常启动但不注册热键，之后可通过
/// [`AutoTypeHandle::set_enabled`] 动态开启。
pub fn start(ctx: egui::Context, enabled: bool) -> AutoTypeHandle {
    let queue: Arc<Mutex<Vec<AutoTypeEvent>>> = Arc::new(Mutex::new(Vec::new()));
    #[cfg(windows)]
    {
        use std::sync::mpsc;
        use windows_sys::Win32::UI::WindowsAndMessaging::{MSG, PeekMessageW};

        let q = Arc::clone(&queue);
        let c = ctx.clone();
        let (tx, rx) = mpsc::channel::<u32>();
        std::thread::spawn(move || unsafe {
            // 先 Peek 一次以创建线程消息队列，保证 PostThreadMessageW 能送达
            let mut msg: MSG = std::mem::zeroed();
            PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, 0);
            let tid = imp::current_thread_id();
            let _ = tx.send(tid);

            let mut active = false;
            if enabled {
                match imp::register_hotkey() {
                    Ok(()) => {
                        active = true;
                        imp::push(&q, AutoTypeEvent::HotkeyOk);
                        c.request_repaint();
                    }
                    Err(e) => {
                        imp::push(&q, AutoTypeEvent::HotkeyError(e));
                        c.request_repaint();
                    }
                }
            }

            loop {
                let r = imp::get_message(&mut msg);
                if r <= 0 {
                    break; // WM_QUIT 或出错
                }
                if msg.message == imp::WM_HOTKEY && msg.wParam == imp::HOTKEY_ID as usize {
                    imp::push(&q, AutoTypeEvent::Triggered);
                    c.request_repaint();
                } else if msg.message == imp::WM_HOTKEY_TOGGLE {
                    let want = msg.wParam != 0;
                    if want && !active {
                        match imp::register_hotkey() {
                            Ok(()) => {
                                active = true;
                                imp::push(&q, AutoTypeEvent::HotkeyOk);
                                c.request_repaint();
                            }
                            Err(e) => {
                                imp::push(&q, AutoTypeEvent::HotkeyError(e));
                                c.request_repaint();
                            }
                        }
                    } else if !want && active {
                        imp::unregister_hotkey();
                        active = false;
                    }
                }
            }
        });
        let thread_id = rx.recv_timeout(Duration::from_millis(800)).unwrap_or(0);
        AutoTypeHandle {
            queue,
            ctx,
            thread_id,
        }
    }
    #[cfg(target_os = "macos")]
    {
        // Carbon 热键处理器必须在主线程安装（由 NSApplication 的主事件循环派发回调）
        let hotkey = imp::MacHotkey::install(Arc::clone(&queue), ctx.clone(), enabled);
        AutoTypeHandle {
            queue,
            ctx,
            hotkey,
        }
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = enabled;
        AutoTypeHandle { queue, ctx }
    }
}

impl AutoTypeHandle {
    /// 取出后台线程投递的全部事件
    pub fn drain(&self) -> Vec<AutoTypeEvent> {
        match self.queue.lock() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => Vec::new(),
        }
    }

    /// 动态开启 / 关闭全局热键（设置页切换时调用）
    pub fn set_enabled(&self, enabled: bool) {
        #[cfg(windows)]
        if self.thread_id != 0 {
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                    self.thread_id,
                    imp::WM_HOTKEY_TOGGLE,
                    if enabled { 1 } else { 0 },
                    0,
                );
            }
        }
        #[cfg(target_os = "macos")]
        self.hotkey.set_enabled(enabled);
        #[cfg(all(not(windows), not(target_os = "macos")))]
        let _ = enabled;
    }

    /// 在后台线程中执行已编译的 Auto-Type 序列。
    ///
    /// - `target_hwnd`：期望的接收窗口句柄；非 0 时会在开始输入前恢复其前台并校验，
    ///   若前台已改变则中止并回报 `Failed`，避免把密码输入到错误窗口。
    /// - `initial_delay_ms`：开始输入前的等待（从界面弹窗确认后需要等待窗口切换）。
    pub fn run(&self, mut actions: Vec<Action>, target_hwnd: isize, initial_delay_ms: u64) {
        if TYPING.swap(true, Ordering::SeqCst) {
            return;
        }
        CANCEL_REQUESTED.store(false, Ordering::SeqCst);
        let queue = Arc::clone(&self.queue);
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            sleep_ms(initial_delay_ms);
            // 等用户松开 Ctrl/Alt/Shift/Win，否则会被目标程序当成组合快捷键
            wait_modifiers_released(2500);

            let mut result: Result<(), String> = Ok(());

            // macOS：没有「辅助功能」权限时 CGEvent 注入会被系统丢弃，提前明确报错
            if !is_trusted() {
                result = Err(permission_hint().unwrap_or_else(|| {
                    "缺少模拟键盘输入所需的系统权限，已取消自动输入".to_string()
                }));
            }

            if target_hwnd != 0 {
                if !is_foreground(target_hwnd) {
                    focus_window(target_hwnd);
                    sleep_ms(180);
                }
                if !is_foreground(target_hwnd) {
                    result = Err("目标窗口未能回到前台，已取消自动输入".to_string());
                }
            }

            if result.is_ok() {
                let fg = foreground_info();
                if fg.is_ours {
                    result = Err("前台窗口是 OnePass 自身，已取消自动输入".to_string());
                } else if target_hwnd != 0 && fg.hwnd != target_hwnd {
                    result = Err("前台窗口已切换，已取消自动输入（未输入任何内容）".to_string());
                } else if !actions.is_empty() {
                    #[cfg(any(windows, target_os = "macos"))]
                    imp::execute_actions(&actions);
                }
            }

            sequence::wipe_actions(&mut actions);
            TYPING.store(false, Ordering::SeqCst);
            if let Ok(mut q) = queue.lock() {
                q.push(match result {
                    Ok(()) => AutoTypeEvent::Finished,
                    Err(msg) => AutoTypeEvent::Failed(msg),
                });
            }
            ctx.request_repaint();
        });
    }

    /// 在后台线程中执行一个已编译的自动化方案。
    ///
    /// - 条件不满足的步骤被跳过（不发送任何按键）；
    /// - 每一步开始/完成都会发事件给界面，用于显示进度；
    /// - 用户点「停止」（[`request_stop`]）或执行中前台窗口被切走时尽早停下，
    ///   并上报停在了哪一步（`step == 0` 表示尚未开始任何一步）；
    /// - 前奏校验失败或某一步执行失败时上报 `SchemeFailed`，带步骤序号与名称，便于定位；
    /// - 结束后擦除计划里的明文动作并关闭 `is_typing()`。
    pub fn run_scheme(&self, mut plan: CompiledPlan, target_hwnd: isize, initial_delay_ms: u64) {
        if TYPING.swap(true, Ordering::SeqCst) {
            // 已经有一次自动输入在进行：不接管，并立即擦除这次递进来的计划明文
            plan.wipe();
            return;
        }
        CANCEL_REQUESTED.store(false, Ordering::SeqCst);
        let queue = Arc::clone(&self.queue);
        let ctx = self.ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("onepass-autotype".into())
            .spawn(move || {
            // 兜底：闭包内任何提前退出（含 panic）都会在 drop 时复位 TYPING / CANCEL_REQUESTED
            let guard = TypingGuard::new();
            let started = Instant::now();
            let total = plan.steps.len();
            let push = |ev: AutoTypeEvent| {
                if let Ok(mut q) = queue.lock() {
                    q.push(ev);
                }
                ctx.request_repaint();
            };

            enum Outcome {
                Finished {
                    executed: usize,
                    skipped: Vec<usize>,
                },
                Stopped {
                    step: usize,
                    name: String,
                    reason: StopReason,
                    in_step: bool,
                },
                Failed {
                    step: usize,
                    name: String,
                    reason: String,
                    hint: String,
                },
            }

            let outcome = (|| -> Outcome {
                // —— 前奏：等待界面隐藏 / 用户松开修饰键，期间可被「停止」打断 ——
                if let Some(reason) = sleep_interruptible(initial_delay_ms, 0) {
                    return Outcome::Stopped {
                        step: 0,
                        name: String::new(),
                        reason,
                        in_step: false,
                    };
                }
                if !wait_modifiers_released_interruptible(2500) {
                    return Outcome::Stopped {
                        step: 0,
                        name: String::new(),
                        reason: StopReason::User,
                        in_step: false,
                    };
                }
                // macOS：没有「辅助功能」权限时 CGEvent 注入会被系统丢弃，提前明确报错
                if !is_trusted() {
                    let reason = permission_hint().unwrap_or_else(|| {
                        "缺少模拟键盘输入所需的系统权限，已取消自动输入".to_string()
                    });
                    return Outcome::Failed {
                        step: 0,
                        name: String::new(),
                        reason,
                        hint: "请授予权限后重试；也可以在设置里先关闭自动输入".to_string(),
                    };
                }
                if target_hwnd != 0 {
                    if !is_foreground(target_hwnd) {
                        focus_window(target_hwnd);
                        sleep_ms(180);
                    }
                    if !is_foreground(target_hwnd) {
                        return Outcome::Failed {
                            step: 0,
                            name: String::new(),
                            reason: "目标窗口未能回到前台，已取消自动输入".to_string(),
                            hint: "请切回目标窗口后重试".to_string(),
                        };
                    }
                }
                let fg = foreground_info();
                if fg.is_ours {
                    return Outcome::Failed {
                        step: 0,
                        name: String::new(),
                        reason: "前台窗口是 OnePass 自身，已取消自动输入".to_string(),
                        hint: "请先切换到要输入的目标窗口，再触发自动输入".to_string(),
                    };
                }
                if target_hwnd != 0 && fg.hwnd != target_hwnd {
                    return Outcome::Failed {
                        step: 0,
                        name: String::new(),
                        reason: "前台窗口已切换，已取消自动输入（未输入任何内容）".to_string(),
                        hint: "请切回目标窗口后重试".to_string(),
                    };
                }

                // —— 逐步执行：条件不满足的步骤直接跳过，只上报真正执行过的步骤 ——
                let mut executed = 0usize;
                let mut skipped: Vec<usize> = Vec::new();
                for (i, step) in plan.steps.iter().enumerate() {
                    let number = i + 1;
                    if let Some(reason) = interrupt_reason(target_hwnd) {
                        return Outcome::Stopped {
                            step: number,
                            name: step.name.clone(),
                            reason,
                            in_step: false,
                        };
                    }
                    if !step.condition_met {
                        skipped.push(number);
                        continue;
                    }
                    push(AutoTypeEvent::StepStarted {
                        step: number,
                        total,
                        name: step.name.clone(),
                    });
                    #[cfg(any(windows, target_os = "macos"))]
                    let stop = imp::execute_step_actions(&step.actions, target_hwnd);
                    #[cfg(not(any(windows, target_os = "macos")))]
                    let stop = {
                        let _ = &step.actions;
                        interrupt_reason(target_hwnd)
                    };
                    if let Some(reason) = stop {
                        return Outcome::Stopped {
                            step: number,
                            name: step.name.clone(),
                            reason,
                            in_step: true,
                        };
                    }
                    executed += 1;
                    push(AutoTypeEvent::StepCompleted {
                        step: number,
                        total,
                    });
                }
                Outcome::Finished { executed, skipped }
            })();

            let elapsed_ms = started.elapsed().as_millis();
            // 擦除计划里的明文（密码等），再关闭 typing 标志
            plan.wipe();
            CANCEL_REQUESTED.store(false, Ordering::SeqCst);
            TYPING.store(false, Ordering::SeqCst);
            guard.disarm();
            match outcome {
                Outcome::Finished { executed, skipped } => push(AutoTypeEvent::SchemeFinished {
                    executed,
                    skipped,
                    elapsed_ms,
                }),
                Outcome::Stopped {
                    step,
                    name,
                    reason,
                    in_step,
                } => push(AutoTypeEvent::SchemeStopped {
                    step,
                    total,
                    name,
                    reason,
                    in_step,
                }),
                Outcome::Failed {
                    step,
                    name,
                    reason,
                    hint,
                } => push(AutoTypeEvent::SchemeFailed {
                    step,
                    total,
                    name,
                    reason,
                    hint,
                }),
            }
        });
        if let Err(e) = spawned {
            // 执行线程没能启动：复位标志并上报失败（计划明文已随闭包析构被兜底擦除）
            CANCEL_REQUESTED.store(false, Ordering::SeqCst);
            TYPING.store(false, Ordering::SeqCst);
            if let Ok(mut q) = self.queue.lock() {
                q.push(AutoTypeEvent::SchemeFailed {
                    step: 0,
                    total: 0,
                    name: String::new(),
                    reason: format!("无法启动自动输入线程：{e}"),
                    hint: "请重试；如果反复出现，请重启 OnePass".to_string(),
                });
            }
            self.ctx.request_repaint();
        }
    }
}

/// 返回当前前台窗口的信息
pub fn foreground_info() -> ForegroundInfo {
    #[cfg(any(windows, target_os = "macos"))]
    {
        imp::foreground_info()
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        ForegroundInfo {
            title: String::new(),
            is_ours: false,
            hwnd: 0,
        }
    }
}

/// 当前进程是否具备执行自动输入所需的系统权限。
///
/// Windows 无需额外权限（恒为 `true`）；macOS 需要在「系统设置 → 隐私与安全性 → 辅助功能」
/// 中勾选 OnePass，否则无法读取前台窗口标题，也无法注入键盘事件。
pub fn is_trusted() -> bool {
    #[cfg(target_os = "macos")]
    {
        imp::is_ax_trusted()
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

/// macOS 系统设置里「辅助功能」权限所在面板的名称。
///
/// macOS 26 起该面板改名为「设备控制和数据访问」，更早的系统叫「辅助功能」；
/// 文案要跟着系统走，否则会把用户指到一个找不到的面板。
pub fn privacy_pane_label() -> &'static str {
    static LABEL: OnceLock<&'static str> = OnceLock::new();
    LABEL.get_or_init(|| {
        #[cfg(target_os = "macos")]
        {
            if let Ok(out) = std::process::Command::new("sw_vers")
                .arg("-productVersion")
                .output()
            {
                let v = String::from_utf8_lossy(&out.stdout);
                if let Some(major) = v.trim().split('.').next().and_then(|s| s.parse::<u32>().ok())
                {
                    if major >= 26 {
                        return "设备控制和数据访问";
                    }
                }
            }
        }
        "辅助功能"
    })
}

/// 缺少权限时的中文提示（Windows / Linux 恒为 `None`）
pub fn permission_hint() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if !imp::is_ax_trusted() {
            return Some(format!(
                "macOS 需要「辅助功能」权限才能执行自动输入与读取窗口标题：请在 系统设置 → 隐私与安全性 → {} 中打开 OnePass 开关后重试（开关已打开可先关掉再开一次）",
                privacy_pane_label()
            ));
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// 权限问题的运行环境诊断（macOS 用来识别 App Translocation 等导致授权无法生效的情况）
#[derive(Clone, Debug, Default)]
pub struct PermissionEnv {
    /// 当前可执行文件路径
    pub exe: String,
    /// 是否从 App Translocation 临时路径运行（直接从下载目录 / 压缩包内打开时出现）
    pub translocated: bool,
    /// 是否位于「应用程序」目录（/Applications 或 ~/Applications）
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub in_applications: bool,
}

/// 当前进程的运行环境诊断（进程内只计算一次）
pub fn permission_env() -> &'static PermissionEnv {
    static ENV: OnceLock<PermissionEnv> = OnceLock::new();
    ENV.get_or_init(|| {
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let translocated = exe.contains("/AppTranslocation/");
        let in_applications = exe.contains("/Applications/");
        PermissionEnv {
            exe,
            translocated,
            in_applications,
        }
    })
}

/// 弹出系统原生的「辅助功能」授权提示并返回当前授权状态（仅 macOS 有实际动作）。
///
/// 提示由系统异步展示：会把当前应用（按代码签名身份）注册进「系统设置」对应面板，
/// 用户打开开关后即可生效，避免出现「列表里开关是开的、应用却检测不到授权」。
pub fn request_permission_prompt() -> bool {
    #[cfg(target_os = "macos")]
    {
        imp::request_ax_trust_prompt()
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

static PERMISSION_PROMPTED: AtomicBool = AtomicBool::new(false);

/// 自动流程（按热键 / 点自动输入）里每次运行只弹一次系统授权提示，避免反复弹窗
pub fn request_permission_prompt_once() -> bool {
    if PERMISSION_PROMPTED.swap(true, Ordering::SeqCst) {
        return is_trusted();
    }
    request_permission_prompt()
}

/// 在访达中显示当前应用（仅 macOS；用于引导用户把 OnePass.app 从下载目录移到「应用程序」）
pub fn reveal_app_in_finder() {
    #[cfg(target_os = "macos")]
    {
        let exe = permission_env().exe.as_str();
        if !exe.is_empty() {
            let _ = std::process::Command::new("open")
                .arg("-R")
                .arg(exe)
                .spawn();
        }
    }
}

/// 打开系统设置里授予「辅助功能」权限的页面（仅 macOS 有实际动作）
pub fn open_permission_settings() {
    #[cfg(target_os = "macos")]
    {
        imp::open_ax_settings();
    }
}

/// 当前应用的代码签名类型（决定 macOS 辅助功能授权能否跨版本保留）
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SigningKind {
    /// 证书签名（含免费的自签名证书）：TCC 按「标识符 + 证书」记账，
    /// 同一张证书签名的后续版本会被系统视为同一个应用，授权保留
    Certificate(String),
    /// ad-hoc 签名：TCC 按二进制 CDHash 记账，每次重新构建都会被当成新应用
    AdHoc,
    /// 未签名或无法识别
    Unsigned,
}

#[allow(dead_code)]
impl SigningKind {
    /// 面向界面的简短说明
    pub fn label(&self) -> String {
        match self {
            SigningKind::Certificate(name) => format!("证书签名（{name}）"),
            SigningKind::AdHoc => "ad-hoc 临时签名".to_string(),
            SigningKind::Unsigned => "未签名".to_string(),
        }
    }
}

/// 解析 `codesign -dv --verbose=2` 的输出（stderr），判断签名类型
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_signing(output: &str) -> SigningKind {
    let mut authority: Option<String> = None;
    let mut adhoc = false;
    for line in output.lines() {
        let line = line.trim();
        if let Some(a) = line.strip_prefix("Authority=") {
            if authority.is_none() && !a.trim().is_empty() {
                authority = Some(a.trim().to_string());
            }
        } else if line == "Signature=adhoc" {
            adhoc = true;
        }
    }
    match (authority, adhoc) {
        (Some(a), _) => SigningKind::Certificate(a),
        (None, true) => SigningKind::AdHoc,
        (None, false) => SigningKind::Unsigned,
    }
}

/// 探测当前可执行文件的代码签名类型（进程内只探测一次，仅 macOS 有实际探测）
#[cfg(target_os = "macos")]
pub fn signing_kind() -> &'static SigningKind {
    static KIND: OnceLock<SigningKind> = OnceLock::new();
    KIND.get_or_init(|| {
        let exe = permission_env().exe.as_str();
        if exe.is_empty() {
            return SigningKind::Unsigned;
        }
        match std::process::Command::new("/usr/bin/codesign")
            .args(["-dv", "--verbose=2", exe])
            .output()
        {
            Ok(out) => parse_signing(&String::from_utf8_lossy(&out.stderr)),
            Err(_) => SigningKind::Unsigned,
        }
    })
}

/// 清除本应用在「辅助功能」面板里的旧授权记录，并重新弹出系统原生授权提示。
///
/// 用于「开关已打开但应用仍提示未授权」：旧记录绑定的是旧二进制（ad-hoc 签名每次构建
/// CDHash 都会变），面板里的开关看起来是开的，实际与新进程对不上。清除后系统会把
/// OnePass 重新登记为「未授权」，这时再打开开关即可生效。返回是否重置成功。
pub fn reset_permission_and_prompt() -> bool {
    #[cfg(target_os = "macos")]
    {
        let ok = std::process::Command::new("/usr/bin/tccutil")
            .args(["reset", "Accessibility", "com.onepass.desktop"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        request_permission_prompt();
        ok
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

/// 记录最近一次前台的非 OnePass 应用（macOS 界面按钮触发自动输入用；Windows 为空操作）
pub fn poll_foreground() {
    #[cfg(target_os = "macos")]
    {
        imp::poll_foreground();
    }
}

/// 把指定窗口带到前台
pub fn focus_window(hwnd: isize) {
    #[cfg(any(windows, target_os = "macos"))]
    imp::focus_hwnd(hwnd);
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let _ = hwnd;
}

/// 按 Z 序查找位于 OnePass 窗口之下的第一个可见窗口（即界面按钮触发 Auto-Type 的目标）
pub fn window_below_ours() -> Option<(isize, String)> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        imp::window_below_ours()
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        None
    }
}

/// 探测浏览器当前页面的真实 URL（仅当前台窗口是浏览器时返回 Some）。
///
/// 不少浏览器（Chrome / Edge / Firefox 等）的窗口标题只包含网页标题，
/// 与条目标题、网址都没有关系。这里**只读**读取页面地址：
/// - Windows：UI Automation 读取文档元素（ControlType=Document）的 Value（即页面 URL）；
/// - macOS：Accessibility 读取网页区域（`AXWebArea`）的 `AXURL`。
///
/// 全程不发送任何按键、不移动输入焦点、不读写剪贴板。
/// （旧实现通过 `Ctrl+L` / `Cmd+L` 聚焦地址栏再复制，会把用户正在输入的登录框焦点
/// 带到地址栏，导致随后输入的用户名 / 密码被敲进地址栏，已移除。）
/// 接口不可用或浏览器未暴露时返回 None，匹配自动退回窗口标题规则。
pub fn probe_browser_url(hwnd: isize) -> Option<String> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        if hwnd == 0 || !imp::is_browser_window(hwnd) {
            return None;
        }
        imp::page_url(hwnd).filter(|u| !u.trim().is_empty())
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = hwnd;
        None
    }
}

/// 页面地址形态过滤：只接受带 scheme 的 URL（过滤空串、错误文本等噪声）
fn looks_like_page_url(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    matches!(
        lower.split_once("://").map(|(scheme, _)| scheme),
        Some("http" | "https" | "file" | "ftp")
    ) || [
        "about:",
        "chrome:",
        "edge:",
        "view-source:",
        "moz-extension:",
        "chrome-extension:",
        "safari-extension:",
        "webkit-extension:",
        "brave:",
        "vivaldi:",
        "opera:",
    ]
    .iter()
    .any(|p| lower.starts_with(p))
}

/// 把浏览器地址栏显示文本规范化为带 scheme 的页面 URL。
///
/// Chrome / Edge 的地址栏会省略 `https://`（显示为 `example.com/login`），
/// Windows 本地文件显示为 `C:/Users/...`；这里补全为可解析的 URL。
/// 不像网址的文本（搜索词、含空白等）返回 None。
fn normalize_browser_address(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || t.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    if let Some((scheme, _)) = lower.split_once("://") {
        if matches!(scheme, "http" | "https" | "ftp" | "file") {
            return Some(t.to_string());
        }
    }
    const SCHEMES: [&str; 12] = [
        "about:",
        "chrome:",
        "edge:",
        "brave:",
        "vivaldi:",
        "opera:",
        "view-source:",
        "moz-extension:",
        "chrome-extension:",
        "safari-extension:",
        "webkit-extension:",
        "data:",
    ];
    if SCHEMES.iter().any(|p| lower.starts_with(p)) {
        return Some(t.to_string());
    }
    // Windows 盘符路径（地址栏显示 C:/Users/... 或 C:\Users\...）
    let b = t.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\') {
        return Some(format!("file:///{}", t.replace('\\', "/")));
    }
    // 省略了 scheme 的站点地址：仅在能解析出合法主机时补 https://（排除搜索词）
    let candidate = format!("https://{t}");
    if crate::urlmatch::parse(&candidate).is_some() {
        Some(candidate)
    } else {
        None
    }
}

pub fn is_foreground(hwnd: isize) -> bool {
    #[cfg(any(windows, target_os = "macos"))]
    {
        imp::is_foreground(hwnd)
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = hwnd;
        false
    }
}

fn sleep_ms(ms: u64) {
    if ms > 0 {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn wait_modifiers_released(timeout_ms: u64) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(timeout_ms) {
        if !imp::any_modifier_down() {
            return;
        }
        sleep_ms(15);
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn wait_modifiers_released(_timeout_ms: u64) {}

/// 检查是否应该中止当前方案：用户点了「停止」/ 执行中前台窗口已不是目标窗口。
fn interrupt_reason(target_hwnd: isize) -> Option<StopReason> {
    if CANCEL_REQUESTED.load(Ordering::SeqCst) {
        return Some(StopReason::User);
    }
    if target_hwnd != 0 && !is_foreground(target_hwnd) {
        return Some(StopReason::FocusLost);
    }
    None
}

/// 可被「停止」打断的等待：分片睡眠，每片都检查中断条件。
fn sleep_interruptible(ms: u64, target_hwnd: isize) -> Option<StopReason> {
    let mut remaining = ms;
    while remaining > 0 {
        if let Some(r) = interrupt_reason(target_hwnd) {
            return Some(r);
        }
        let step = remaining.min(25);
        sleep_ms(step);
        remaining -= step;
    }
    None
}

/// 等待用户松开修饰键（Ctrl/Alt/Shift/Win），期间可被「停止」打断。
/// 返回 `true` 表示修饰键已松开；`false` 表示等待期间用户请求停止。
#[cfg(any(windows, target_os = "macos"))]
fn wait_modifiers_released_interruptible(timeout_ms: u64) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(timeout_ms) {
        if CANCEL_REQUESTED.load(Ordering::SeqCst) {
            return false;
        }
        if !imp::any_modifier_down() {
            return true;
        }
        sleep_ms(15);
    }
    true
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn wait_modifiers_released_interruptible(_timeout_ms: u64) -> bool {
    !CANCEL_REQUESTED.load(Ordering::SeqCst)
}

#[cfg(windows)]
mod imp {
    use super::{AutoTypeEvent, ForegroundInfo};
    use std::sync::{Arc, Mutex};
    use windows_sys::Win32::Foundation::{CloseHandle, HWND};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, GetCurrentThreadId, OpenProcess, QueryFullProcessImageNameW,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, MapVirtualKeyW, RegisterHotKey, SendInput, UnregisterHotKey, INPUT,
        INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MAPVK_VK_TO_VSC,
        MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, VIRTUAL_KEY, VK_BACK, VK_CONTROL, VK_LWIN, VK_MENU,
        VK_RETURN, VK_RWIN, VK_SHIFT, VK_TAB,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetClassNameW, GetForegroundWindow, GetMessageW, GetTopWindow, GetWindow, GetWindowLongW,
        GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, SetForegroundWindow,
        ShowWindow, GWL_EXSTYLE, GW_HWNDNEXT, MSG, SW_RESTORE, WM_APP, WS_EX_TOOLWINDOW,
    };

    use std::collections::VecDeque;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
    };
    use windows::Win32::UI::Accessibility::{
        CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationValuePattern,
        TreeScope_Children, UIA_DocumentControlTypeId, UIA_EditControlTypeId, UIA_ValuePatternId,
    };

    use crate::sequence::Action;

    pub const HOTKEY_ID: i32 = 0x5750; // 任意唯一 ID
    pub const WM_HOTKEY_TOGGLE: u32 = WM_APP + 0x2A;
    pub const WM_HOTKEY: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_HOTKEY;
    const HOTKEY_MODS: u32 = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
    const HOTKEY_VK: u32 = b'X' as u32;

    pub fn push(queue: &Arc<Mutex<Vec<AutoTypeEvent>>>, ev: AutoTypeEvent) {
        if let Ok(mut q) = queue.lock() {
            q.push(ev);
        }
    }

    pub fn current_thread_id() -> u32 {
        unsafe { GetCurrentThreadId() }
    }

    /// 阻塞读取一条线程消息（返回 0 表示收到 WM_QUIT，<0 表示出错）
    pub fn get_message(msg: &mut MSG) -> i32 {
        unsafe { GetMessageW(msg, std::ptr::null_mut(), 0, 0) }
    }

    pub fn register_hotkey() -> Result<(), String> {
        let ok = unsafe {
            RegisterHotKey(
                std::ptr::null_mut(),
                HOTKEY_ID,
                HOTKEY_MODS,
                HOTKEY_VK,
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(format!(
                "全局热键 {} 注册失败（可能已被其他程序占用）",
                super::HOTKEY_LABEL
            ))
        }
    }

    pub fn unregister_hotkey() {
        unsafe {
            UnregisterHotKey(std::ptr::null_mut(), HOTKEY_ID);
        }
    }

    pub fn foreground_info() -> ForegroundInfo {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return ForegroundInfo {
                    title: String::new(),
                    is_ours: false,
                    hwnd: 0,
                };
            }
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            let is_ours = pid == GetCurrentProcessId();
            let mut buf = [0u16; 512];
            let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            let title = if n > 0 {
                String::from_utf16_lossy(&buf[..n as usize])
            } else {
                String::new()
            };
            ForegroundInfo {
                title,
                is_ours,
                hwnd: hwnd as isize,
            }
        }
    }

    pub fn focus_hwnd(hwnd: isize) {
        if hwnd == 0 {
            return;
        }
        unsafe {
            let h = hwnd as HWND;
            if IsIconic(h) != 0 {
                ShowWindow(h, SW_RESTORE);
            }
            SetForegroundWindow(h);
        }
    }
pub fn is_foreground(hwnd: isize) -> bool {
        if hwnd == 0 {
            return false;
        }
        unsafe { GetForegroundWindow() == hwnd as HWND }
    }

    /// 按 Z 序查找位于 OnePass 之下的第一个可见顶层窗口。
    /// 用于界面按钮触发的 Auto-Type：隐藏 OnePass 后，该窗口会成为前台接收者。
    pub fn window_below_ours() -> Option<(isize, String)> {
        unsafe {
            let ours = GetCurrentProcessId();
            let mut buf = [0u16; 512];
            let mut h = GetTopWindow(std::ptr::null_mut());
            while !h.is_null() {
                let mut pid: u32 = 0;
                GetWindowThreadProcessId(h, &mut pid);
                if pid != ours && IsWindowVisible(h) != 0 {
                    let ex = GetWindowLongW(h, GWL_EXSTYLE) as u32;
                    if ex & WS_EX_TOOLWINDOW as u32 == 0 {
                        let n = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32);
                        let title = if n > 0 {
                            String::from_utf16_lossy(&buf[..n as usize])
                        } else {
                            String::new()
                        };
                        if !title.trim().is_empty() {
                            return Some((h as isize, title));
                        }
                    }
                }
                h = GetWindow(h, GW_HWNDNEXT);
            }
            None
        }
    }

    pub fn any_modifier_down() -> bool {
        const KEYS: [VIRTUAL_KEY; 5] = [VK_CONTROL, VK_MENU, VK_SHIFT, VK_LWIN, VK_RWIN];
        KEYS.iter()
            .any(|&k| unsafe { (GetAsyncKeyState(k as i32) as u16) & 0x8000 != 0 })
    }

    fn send_input(input: &INPUT) {
        unsafe {
            SendInput(1, input, std::mem::size_of::<INPUT>() as i32);
        }
    }

    fn send_unicode(unit: u16, up: bool) {
        let mut input: INPUT = unsafe { std::mem::zeroed() };
        input.r#type = INPUT_KEYBOARD;
        input.Anonymous = INPUT_0 {
            ki: KEYBDINPUT {
                wVk: 0,
                wScan: unit,
                dwFlags: KEYEVENTF_UNICODE | if up { KEYEVENTF_KEYUP } else { 0 },
                time: 0,
                dwExtraInfo: 0,
            },
        };
        send_input(&input);
    }

    fn key_event(vk: u16, up: bool) {
        let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) as u16 };
        let mut input: INPUT = unsafe { std::mem::zeroed() };
        input.r#type = INPUT_KEYBOARD;
        input.Anonymous = INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: if up { KEYEVENTF_KEYUP } else { 0 },
                time: 0,
                dwExtraInfo: 0,
            },
        };
        send_input(&input);
    }

    fn tap_vk(vk: u16) {
        key_event(vk, false);
        super::sleep_ms(12);
        key_event(vk, true);
        super::sleep_ms(12);
    }

    fn send_text(text: &str) {
        for ch in text.chars() {
            match ch {
                '\n' | '\r' => {
                    tap_vk(VK_RETURN);
                    continue;
                }
                '\t' => {
                    tap_vk(VK_TAB);
                    continue;
                }
                _ => {}
            }
            for unit in ch.encode_utf16(&mut [0u16; 2]).iter() {
                send_unicode(*unit, false);
                send_unicode(*unit, true);
            }
            super::sleep_ms(6);
        }
    }

    fn send_key(vk: u16, shift: bool, ctrl: bool, alt: bool) {
        let mut mods: Vec<u16> = Vec::new();
        if ctrl {
            mods.push(VK_CONTROL as u16);
        }
        if alt {
            mods.push(VK_MENU as u16);
        }
        if shift {
            mods.push(VK_SHIFT as u16);
        }
        for m in &mods {
            key_event(*m, false);
            super::sleep_ms(8);
        }
        tap_vk(vk);
        for m in mods.iter().rev() {
            key_event(*m, true);
            super::sleep_ms(8);
        }
    }

    fn clear_field() {
        // Ctrl+A 选中全部，再 Backspace 删除
        send_key(b'A' as u16, false, true, false);
        super::sleep_ms(25);
        tap_vk(VK_BACK);
    }


    fn process_file_name(pid: u32) -> Option<String> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 520];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            if ok == 0 {
                return None;
            }
            let full = String::from_utf16_lossy(&buf[..len as usize]);
            Some(
                std::path::Path::new(&full)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or(full),
            )
        }
    }

    /// 判断窗口是否属于浏览器（按窗口类 + 进程可执行文件名，排除 VS Code 等 Electron 应用）
    pub fn is_browser_window(hwnd: isize) -> bool {
        unsafe {
            let h = hwnd as HWND;
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(h, &mut pid);
            if pid == 0 {
                return false;
            }
            let mut cls = [0u16; 128];
            let n = GetClassNameW(h, cls.as_mut_ptr(), cls.len() as i32);
            let class = String::from_utf16_lossy(&cls[..n.max(0) as usize]).to_ascii_lowercase();
            let class_ok = class.starts_with("chrome_widgetwin") || class == "mozillawindowclass";
            if !class_ok {
                return false;
            }
            let exe = process_file_name(pid)
                .unwrap_or_default()
                .to_ascii_lowercase();
            const KEYS: [&str; 16] = [
                "chrome", "edge", "firefox", "browser", "360", "qq", "sogou", "opera", "vivaldi",
                "brave", "cent", "maxthon", "liebao", "2345", "uc", "quark",
            ];
            KEYS.iter().any(|k| exe.contains(k))
        }
    }

    /// 用 UI Automation 只读读取当前页面 URL（不发送按键、不改变焦点、不碰剪贴板）。
    ///
    /// 从窗口元素树里找地址栏（ControlType=Edit）元素，读取其 ValuePattern 显示文本
    /// （Chrome / Edge 会省略 `https://`），规范化为带 scheme 的 URL。
    /// 只遍历网页文档（ControlType=Document）之外的浏览器界面节点：网页内容在
    /// 未开启无障碍模式时本就不暴露，即使暴露也跳过，避免把页面输入框的内容当成地址。
    pub fn page_url(hwnd: isize) -> Option<String> {
        if hwnd == 0 {
            return None;
        }
        unsafe {
            // 界面线程可能已以 STA 初始化 COM；RPC_E_CHANGED_MODE 可忽略（COM 已可用）
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let uia: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).ok()?;
            let root = uia
                .ElementFromHandle(windows::Win32::Foundation::HWND(hwnd as *mut _))
                .ok()?;
            let cond = uia.CreateTrueCondition().ok()?;
            let mut queue: VecDeque<IUIAutomationElement> = VecDeque::new();
            queue.push_back(root);
            let mut visited = 0usize;
            let mut best: Option<(i32, String)> = None;
            while let Some(el) = queue.pop_front() {
                visited += 1;
                if visited > 240 {
                    break;
                }
                match el.CurrentControlType() {
                    // 不进入网页内容（Document 子树）
                    Ok(ct) if ct == UIA_DocumentControlTypeId => continue,
                    Ok(ct) if ct == UIA_EditControlTypeId => {
                        if let Ok(pat) = el
                            .GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                        {
                            if let Ok(v) = pat.CurrentValue() {
                                if let Some(url) = super::normalize_browser_address(&v.to_string())
                                {
                                    let name = el
                                        .CurrentName()
                                        .map(|s| s.to_string().to_ascii_lowercase())
                                        .unwrap_or_default();
                                    // 地址栏在中文/英文界面下名为「地址和搜索栏」/「Address and search bar」
                                    let hint = ["地址", "address", "搜索", "search", "url", "adress"]
                                        .iter()
                                        .any(|k| name.contains(k));
                                    if hint {
                                        return Some(url);
                                    }
                                    if best.is_none() {
                                        best = Some((1, url));
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
                if let Ok(children) = el.FindAll(TreeScope_Children, &cond) {
                    if let Ok(len) = children.Length() {
                        for i in 0..len.min(120) {
                            if let Ok(c) = children.GetElement(i) {
                                queue.push_back(c);
                            }
                        }
                    }
                }
            }
            best.map(|(_, u)| u)
        }
    }

    /// 按编译后的动作序列模拟键盘输入
    pub fn execute_actions(actions: &[Action]) {
        for action in actions {
            match action {
                Action::Text(s) => {
                    if !s.is_empty() {
                        send_text(s);
                        super::sleep_ms(12);
                    }
                }
                Action::Key {
                    vk,
                    shift,
                    ctrl,
                    alt,
                } => send_key(*vk, *shift, *ctrl, *alt),
                Action::Delay(ms) => super::sleep_ms((*ms).min(10_000)),
                Action::ClearField => clear_field(),
            }
        }
    }

    /// 执行方案中的一步：与 `execute_actions` 相同，但每段等待都会被切成小片，
    /// 每片（以及每个动作开始前）检查是否该停止 / 前台是否仍是目标窗口。
    /// 返回 `Some(reason)` 表示中途停止（后续动作不再发送），`None` 表示本步完成。
    pub fn execute_step_actions(actions: &[Action], target_hwnd: isize) -> Option<super::StopReason> {
        for action in actions {
            if let Some(r) = super::interrupt_reason(target_hwnd) {
                return Some(r);
            }
            match action {
                Action::Text(s) => {
                    if !s.is_empty() {
                        send_text(s);
                        if let Some(r) = super::sleep_interruptible(12, target_hwnd) {
                            return Some(r);
                        }
                    }
                }
                Action::Key {
                    vk,
                    shift,
                    ctrl,
                    alt,
                } => send_key(*vk, *shift, *ctrl, *alt),
                Action::Delay(ms) => {
                    if let Some(r) =
                        super::sleep_interruptible((*ms).min(crate::scheme::MAX_WAIT_MS), target_hwnd)
                    {
                        return Some(r);
                    }
                }
                Action::ClearField => clear_field(),
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// macOS 实现：Carbon 全局热键 + Accessibility（AXUIElement）+ CGEvent 键盘注入
// ---------------------------------------------------------------------------

/// macOS 需要用户授予「辅助功能」权限，才能读取前台窗口标题与注入键盘事件；
/// 热键本身走 Carbon RegisterEventHotKey，不需要该权限。
#[cfg(target_os = "macos")]
mod imp {
    use super::{AutoTypeEvent, ForegroundInfo};
    use std::ffi::c_void;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use eframe::egui;
    use core_foundation::base::{CFType, CFTypeRef, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::CFString;
    use core_foundation::url::CFURL;
    use core_foundation_sys::array::{CFArrayGetCount, CFArrayGetValueAtIndex, CFArrayRef};
    use core_foundation_sys::base::{CFGetTypeID, CFRelease};
    use core_foundation_sys::dictionary::CFDictionaryRef;
    use core_foundation_sys::string::CFStringRef;
    use core_foundation_sys::url::CFURLRef;
    use objc2_app_kit::{NSApplicationActivationOptions, NSRunningApplication, NSWorkspace};
    use objc2_core_graphics::{
        CGEvent, CGEventFlags, CGEventSource, CGEventSourceStateID, CGEventTapLocation,
    };

    use crate::sequence::Action;

    // ---------------- 全局热键（Carbon，无需辅助功能权限） ----------------

    type OSStatus = i32;
    type EventHandlerRef = *mut c_void;
    type EventHotKeyRef = *mut c_void;
    type EventTargetRef = *mut c_void;

    #[repr(C)]
    struct EventTypeSpec {
        event_class: u32,
        event_kind: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct EventHotKeyID {
        signature: u32,
        id: u32,
    }

    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn GetApplicationEventTarget() -> EventTargetRef;
        fn InstallEventHandler(
            target: EventTargetRef,
            handler: Option<unsafe extern "C" fn(i32, *mut c_void, *mut c_void) -> OSStatus>,
            num_types: usize,
            types: *const EventTypeSpec,
            user_data: *mut c_void,
            out: *mut EventHandlerRef,
        ) -> OSStatus;
        fn RegisterEventHotKey(
            hot_key_code: u32,
            modifiers: u32,
            id: EventHotKeyID,
            target: EventTargetRef,
            options: u32,
            out: *mut EventHotKeyRef,
        ) -> OSStatus;
        fn UnregisterEventHotKey(hk: EventHotKeyRef) -> OSStatus;
    }

    const K_EVENT_CLASS_KEYBOARD: u32 = 0x6B65_7962; // 'keyb'
    const K_EVENT_HOTKEY_PRESSED: u32 = 5;
    const CMD_KEY: u32 = 0x0100;
    const OPTION_KEY: u32 = 0x0800;
    const HOTKEY_SIGNATURE: u32 = 0x5750_4153; // 'WPAS'
    const HOTKEY_ID: u32 = 1;
    /// kVK_ANSI_X：macOS 上 X 键的虚拟键码
    const KVK_ANSI_X: u32 = 0x07;

    fn push(queue: &Arc<Mutex<Vec<AutoTypeEvent>>>, ev: AutoTypeEvent) {
        if let Ok(mut q) = queue.lock() {
            q.push(ev);
        }
    }

    struct HotkeyUserData {
        queue: Arc<Mutex<Vec<AutoTypeEvent>>>,
        ctx: egui::Context,
    }

    unsafe extern "C" fn hotkey_callback(
        _call_ref: i32,
        _event: *mut c_void,
        user_data: *mut c_void,
    ) -> OSStatus {
        if user_data.is_null() {
            return 0;
        }
        let data = unsafe { &*(user_data as *const HotkeyUserData) };
        push(&data.queue, AutoTypeEvent::Triggered);
        data.ctx.request_repaint();
        0
    }

    fn register_hotkey() -> Result<EventHotKeyRef, String> {
        let id = EventHotKeyID {
            signature: HOTKEY_SIGNATURE,
            id: HOTKEY_ID,
        };
        let mut hk: EventHotKeyRef = std::ptr::null_mut();
        let status = unsafe {
            RegisterEventHotKey(
                KVK_ANSI_X,
                CMD_KEY | OPTION_KEY,
                id,
                GetApplicationEventTarget(),
                0,
                &mut hk,
            )
        };
        if status == 0 && !hk.is_null() {
            Ok(hk)
        } else {
            Err(format!(
                "全局热键 {} 注册失败（可能已被其他程序占用，错误码 {status}）",
                super::HOTKEY_LABEL
            ))
        }
    }

    /// 主线程持有的 macOS 全局热键状态：处理器只安装一次，注册 / 注销可动态切换
    pub struct MacHotkey {
        inner: Arc<MacHotkeyInner>,
    }

    struct MacHotkeyInner {
        queue: Arc<Mutex<Vec<AutoTypeEvent>>>,
        ctx: egui::Context,
        /// 当前已注册的 EventHotKeyRef（0 表示未注册）
        slot: Mutex<isize>,
    }

    impl MacHotkey {
        /// 在调用线程（必须是主线程）安装 Carbon 事件处理器；`enabled` 为真时立即注册热键。
        pub fn install(
            queue: Arc<Mutex<Vec<AutoTypeEvent>>>,
            ctx: egui::Context,
            enabled: bool,
        ) -> Self {
            let inner = Arc::new(MacHotkeyInner {
                queue: Arc::clone(&queue),
                ctx: ctx.clone(),
                slot: Mutex::new(0),
            });
            let data = Box::into_raw(Box::new(HotkeyUserData {
                queue: Arc::clone(&queue),
                ctx: ctx.clone(),
            }));
            let spec = EventTypeSpec {
                event_class: K_EVENT_CLASS_KEYBOARD,
                event_kind: K_EVENT_HOTKEY_PRESSED,
            };
            let mut handler: EventHandlerRef = std::ptr::null_mut();
            let ok = unsafe {
                InstallEventHandler(
                    GetApplicationEventTarget(),
                    Some(hotkey_callback),
                    1,
                    &spec,
                    data as *mut c_void,
                    &mut handler,
                ) == 0
            };
            if !ok {
                push(
                    &queue,
                    AutoTypeEvent::HotkeyError("热键事件处理器安装失败".to_string()),
                );
                ctx.request_repaint();
            }
            let me = Self { inner };
            if enabled && ok {
                me.set_enabled(true);
            }
            me
        }

        pub fn set_enabled(&self, enabled: bool) {
            let mut slot = self.inner.slot.lock().unwrap_or_else(|e| e.into_inner());
            if enabled && *slot == 0 {
                match register_hotkey() {
                    Ok(hk) => {
                        *slot = hk as isize;
                        push(&self.inner.queue, AutoTypeEvent::HotkeyOk);
                        self.inner.ctx.request_repaint();
                    }
                    Err(e) => {
                        push(&self.inner.queue, AutoTypeEvent::HotkeyError(e));
                        self.inner.ctx.request_repaint();
                    }
                }
            } else if !enabled && *slot != 0 {
                let hk = *slot as EventHotKeyRef;
                unsafe {
                    UnregisterEventHotKey(hk);
                }
                *slot = 0;
            }
        }
    }

    // ---------------- 辅助功能（AXUIElement） ----------------

    type AXUIElementRef = *const c_void;
    type AXError = i32;

    #[link(name = "ApplicationServices", kind = "framework")]
    unsafe extern "C" {
        fn AXUIElementCreateApplication(pid: i32) -> AXUIElementRef;
        fn AXUIElementCopyAttributeValue(
            element: AXUIElementRef,
            attribute: *const c_void,
            value: *mut *const c_void,
        ) -> AXError;
        fn AXIsProcessTrusted() -> u8;
        fn AXIsProcessTrustedWithOptions(options: CFDictionaryRef) -> u8;
    }

    pub fn is_ax_trusted() -> bool {
        unsafe { AXIsProcessTrusted() != 0 }
    }

    /// 弹系统原生授权提示（`AXTrustedCheckOptionPrompt = true`）。
    ///
    /// 提示为异步展示，返回值只代表当前信任状态；系统会把当前应用按源码签名身份
    /// 登记到「系统设置」的辅助功能面板。仅当应用以合法签名的 .app 运行时，
    /// 授权记录才能与运行中的进程对应上（见 build-macos.sh 的 codesign 步骤）。
    pub fn request_ax_trust_prompt() -> bool {
        let key = CFString::new("AXTrustedCheckOptionPrompt");
        let options = CFDictionary::from_CFType_pairs(&[(
            key.as_CFType(),
            CFBoolean::true_value().as_CFType(),
        )]);
        unsafe {
            AXIsProcessTrustedWithOptions(options.as_concrete_TypeRef() as CFDictionaryRef) != 0
        }
    }

    pub fn open_ax_settings() {
        let _ = std::process::Command::new("open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
            .spawn();
    }

    /// 读取 AX 属性的原始值（返回拥有所有权的 CFTypeRef，调用方需用 CFType guard 释放）
    fn ax_copy(element: AXUIElementRef, attribute: &str) -> Option<*const c_void> {
        let attr = CFString::new(attribute);
        let mut value: *const c_void = std::ptr::null();
        let st = unsafe {
            AXUIElementCopyAttributeValue(element, attr.as_concrete_TypeRef() as *const c_void, &mut value)
        };
        if st != 0 || value.is_null() {
            None
        } else {
            Some(value)
        }
    }

    /// 取指定进程当前聚焦窗口的标题（浏览器里即当前标签页标题）
    fn focused_window_title(pid: i32) -> Option<String> {
        unsafe {
            let app = AXUIElementCreateApplication(pid);
            if app.is_null() {
                return None;
            }
            let _app_guard = CFType::wrap_under_create_rule(app as CFTypeRef);
            let win = ax_copy(app, "AXFocusedWindow")?;
            let _win_guard = CFType::wrap_under_create_rule(win as CFTypeRef);
            let title = ax_copy(win, "AXTitle")?;
            let s: CFString = TCFType::wrap_under_create_rule(title as CFStringRef);
            Some(s.to_string())
        }
    }

    // ---------------- 页面 URL 只读探测（AXWebArea.AXURL） ----------------

    fn ax_role(el: AXUIElementRef) -> Option<String> {
        let raw = ax_copy(el, "AXRole")?;
        unsafe {
            if CFGetTypeID(raw) != CFString::type_id() {
                CFRelease(raw);
                return None;
            }
            let s: CFString = TCFType::wrap_under_create_rule(raw as CFStringRef);
            Some(s.to_string())
        }
    }

    /// 读取 AXURL：标准为 CFURL，个别实现返回 CFString
    fn ax_url(el: AXUIElementRef) -> Option<String> {
        let raw = ax_copy(el, "AXURL")?;
        unsafe {
            let tid = CFGetTypeID(raw);
            if tid == CFURL::type_id() {
                let u: CFURL = TCFType::wrap_under_create_rule(raw as CFURLRef);
                Some(u.get_string().to_string())
            } else if tid == CFString::type_id() {
                let s: CFString = TCFType::wrap_under_create_rule(raw as CFStringRef);
                Some(s.to_string())
            } else {
                CFRelease(raw);
                None
            }
        }
    }

    /// 读取字符串类 AX 属性（AXValue 等）
    fn ax_string_attr(el: AXUIElementRef, attr: &str) -> Option<String> {
        let raw = ax_copy(el, attr)?;
        unsafe {
            if CFGetTypeID(raw) != CFString::type_id() {
                CFRelease(raw);
                return None;
            }
            let s: CFString = TCFType::wrap_under_create_rule(raw as CFStringRef);
            Some(s.to_string())
        }
    }

    /// 在窗口的 AX 子树中查找当前页面 URL（只读，不发送按键、不改变焦点）：
    /// - 网页区域（AXWebArea）：读 `AXURL` 后即停止深入网页内部，避免把页面输入框里的
    ///   网址样文本误当页面地址；
    /// - 工具栏地址栏（AXTextField / AXComboBox）：`AXValue` 为显示中的网址，补全 scheme。
    /// 深度与节点数有上限，避免异常树形拖慢热键响应。
    fn find_page_url(el: AXUIElementRef, depth: usize, visited: &mut usize) -> Option<String> {
        if depth > 10 || *visited > 400 {
            return None;
        }
        *visited += 1;
        match ax_role(el).as_deref() {
            Some("AXWebArea") => {
                return ax_url(el)
                    .filter(|u| super::looks_like_page_url(u))
                    .map(|u| u.trim().to_string());
            }
            Some("AXTextField") | Some("AXComboBox") => {
                if let Some(v) = ax_string_attr(el, "AXValue") {
                    if let Some(url) = super::normalize_browser_address(&v) {
                        return Some(url);
                    }
                }
            }
            _ => {}
        }
        if depth >= 10 {
            return None;
        }
        let children = ax_copy(el, "AXChildren")?;
        unsafe {
            let _arr_guard = CFType::wrap_under_create_rule(children as CFTypeRef);
            let arr = children as CFArrayRef;
            let count = CFArrayGetCount(arr).min(120);
            for i in 0..count {
                let child = CFArrayGetValueAtIndex(arr, i) as AXUIElementRef;
                if child.is_null() {
                    continue;
                }
                if let Some(u) = find_page_url(child, depth + 1, visited) {
                    return Some(u);
                }
            }
        }
        None
    }

    /// 用 Accessibility 只读读取当前页面 URL（前台浏览器 pid 传入 hwnd）。
    pub fn page_url(hwnd: isize) -> Option<String> {
        if hwnd <= 0 {
            return None;
        }
        unsafe {
            let app = AXUIElementCreateApplication(hwnd as i32);
            if app.is_null() {
                return None;
            }
            let _app_guard = CFType::wrap_under_create_rule(app as CFTypeRef);
            let win = ax_copy(app, "AXFocusedWindow")?;
            let _win_guard = CFType::wrap_under_create_rule(win as CFTypeRef);
            let mut visited = 0usize;
            find_page_url(win, 0, &mut visited)
        }
    }

    // ---------------- 前台应用 ----------------

    fn frontmost_app() -> Option<(i32, String)> {
        let ws = NSWorkspace::sharedWorkspace();
        let app = ws.frontmostApplication()?;
        let pid = app.processIdentifier();
        let name = app
            .localizedName()
            .map(|s| s.to_string())
            .unwrap_or_default();
        Some((pid, name))
    }

    pub fn foreground_info() -> ForegroundInfo {
        match frontmost_app() {
            Some((pid, _name)) => {
                let is_ours = pid == std::process::id() as i32;
                let title = if is_ours {
                    String::new()
                } else {
                    focused_window_title(pid).unwrap_or_default()
                };
                ForegroundInfo {
                    title,
                    is_ours,
                    hwnd: pid as isize,
                }
            }
            None => ForegroundInfo {
                title: String::new(),
                is_ours: false,
                hwnd: 0,
            },
        }
    }

    pub fn focus_hwnd(hwnd: isize) {
        if hwnd <= 0 {
            return;
        }
        if let Some(app) = NSRunningApplication::runningApplicationWithProcessIdentifier(hwnd as i32)
        {
            let _ = app.activateWithOptions(NSApplicationActivationOptions::ActivateAllWindows);
        }
    }

    pub fn is_foreground(hwnd: isize) -> bool {
        if hwnd <= 0 {
            return false;
        }
        frontmost_app().map(|(pid, _)| pid == hwnd as i32).unwrap_or(false)
    }

    // 最近一次前台的非 OnePass 应用（pid, 窗口标题）：界面按钮触发的自动输入用
    static LAST_FOREIGN: Mutex<Option<(i32, String)>> = Mutex::new(None);
    static LAST_POLL: Mutex<Option<std::time::Instant>> = Mutex::new(None);

    /// 由 UI 主循环周期性调用（内部 400ms 节流）：记录当前前台的外部应用。
    pub fn poll_foreground() {
        {
            let mut last = LAST_POLL.lock().unwrap();
            let now = std::time::Instant::now();
            if let Some(t) = *last {
                if now.duration_since(t) < Duration::from_millis(400) {
                    return;
                }
            }
            *last = Some(now);
        }
        let Some((pid, _)) = frontmost_app() else { return };
        if pid == std::process::id() as i32 {
            return;
        }
        let title = focused_window_title(pid).unwrap_or_default();
        if title.trim().is_empty() {
            return;
        }
        if let Ok(mut g) = LAST_FOREIGN.lock() {
            *g = Some((pid, title));
        }
    }

    pub fn window_below_ours() -> Option<(isize, String)> {
        LAST_FOREIGN
            .lock()
            .ok()
            .and_then(|g| g.clone().map(|(pid, title)| (pid as isize, title)))
    }

    // ---------------- 键盘事件注入（CGEvent） ----------------

    fn post_key(keycode: u16, down: bool, flags: CGEventFlags) {
        let src = CGEventSource::new(CGEventSourceStateID::CombinedSessionState);
        if let Some(ev) = CGEvent::new_keyboard_event(src.as_deref(), keycode, down) {
            if !flags.is_empty() {
                CGEvent::set_flags(Some(&ev), flags);
            }
            CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&ev));
        }
    }

    fn tap_key(keycode: u16, flags: CGEventFlags) {
        post_key(keycode, true, flags);
        super::sleep_ms(12);
        post_key(keycode, false, flags);
        super::sleep_ms(12);
    }

    /// 用 Unicode 文本事件输入（不经输入法，不受键盘布局影响）
    fn post_unicode(units: &[u16]) {
        let src = CGEventSource::new(CGEventSourceStateID::CombinedSessionState);
        for down in [true, false] {
            if let Some(ev) = CGEvent::new_keyboard_event(src.as_deref(), 0, down) {
                unsafe {
                    CGEvent::keyboard_set_unicode_string(Some(&ev), units.len() as _, units.as_ptr());
                }
                CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&ev));
            }
        }
    }

    /// Win32 虚拟键码 → macOS 虚拟键码（kVK_*，美式 ANSI 布局）
    fn vk_to_mac_keycode(vk: u16) -> Option<u16> {
        Some(match vk {
            0x08 => 51,  // Backspace
            0x09 => 48,  // Tab
            0x0D => 36,  // Return
            0x1B => 53,  // Esc
            0x20 => 49,  // Space
            0x21 => 116, // PageUp
            0x22 => 121, // PageDown
            0x23 => 119, // End
            0x24 => 115, // Home
            0x25 => 123, // Left
            0x26 => 126, // Up
            0x27 => 124, // Right
            0x28 => 125, // Down
            0x2E => 117, // Forward Delete
            0x2F => 114, // Help / Insert
            0x30 => 29,
            0x31 => 18,
            0x32 => 19,
            0x33 => 20,
            0x34 => 21,
            0x35 => 23,
            0x36 => 22,
            0x37 => 26,
            0x38 => 28,
            0x39 => 25,
            0x41..=0x5A => letter_keycode(vk),
            0x5B | 0x5C => 55, // Win 键 → Command
            0x60..=0x69 => [82, 83, 84, 85, 86, 87, 88, 89, 91, 92][(vk - 0x60) as usize],
            0x6A => 67, // 小键盘 *
            0x6B => 69, // 小键盘 +
            0x6D => 78, // 小键盘 -
            0x6F => 75, // 小键盘 /
            0x70..=0x7F => [
                122, 120, 99, 118, 96, 97, 98, 100, 101, 109, 103, 111, 105, 107, 113, 106,
            ][(vk - 0x70) as usize],
            _ => return None,
        })
    }

    fn letter_keycode(vk: u16) -> u16 {
        const MAP: [u16; 26] = [
            0, 11, 8, 2, 14, 3, 5, 4, 34, 38, 40, 37, 46, 45, 31, 35, 12, 15, 1, 17, 32, 9, 13,
            7, 16, 6,
        ];
        MAP[(vk - 0x41) as usize]
    }

    fn send_text(text: &str) {
        let mut buf = [0u16; 2];
        for ch in text.chars() {
            match ch {
                '\n' | '\r' => {
                    tap_key(36, CGEventFlags::empty());
                    continue;
                }
                '\t' => {
                    tap_key(48, CGEventFlags::empty());
                    continue;
                }
                _ => {}
            }
            let units = ch.encode_utf16(&mut buf);
            post_unicode(units);
            super::sleep_ms(6);
        }
    }

    fn send_key(vk: u16, shift: bool, ctrl: bool, alt: bool) {
        let Some(code) = vk_to_mac_keycode(vk) else {
            return;
        };
        let mut flags = CGEventFlags::empty();
        if shift {
            flags |= CGEventFlags::MaskShift;
        }
        if ctrl {
            flags |= CGEventFlags::MaskControl;
        }
        if alt {
            flags |= CGEventFlags::MaskAlternate;
        }
        if vk == 0x5B || vk == 0x5C {
            flags |= CGEventFlags::MaskCommand;
        }
        tap_key(code, flags);
    }

    fn clear_field() {
        // Cmd+A 全选，再 Backspace 删除
        tap_key(letter_keycode(b'A' as u16), CGEventFlags::MaskCommand);
        super::sleep_ms(25);
        tap_key(51, CGEventFlags::empty());
    }

    pub fn any_modifier_down() -> bool {
        let f = CGEventSource::flags_state(CGEventSourceStateID::CombinedSessionState);
        f.intersects(
            CGEventFlags::MaskShift
                | CGEventFlags::MaskControl
                | CGEventFlags::MaskAlternate
                | CGEventFlags::MaskCommand,
        )
    }

    /// 目标应用是否为浏览器（按 bundle id 与显示名判断）
    pub fn is_browser_window(hwnd: isize) -> bool {
        if hwnd <= 0 {
            return false;
        }
        let pid = hwnd as i32;
        let Some(app) = NSRunningApplication::runningApplicationWithProcessIdentifier(pid) else {
            return false;
        };
        let bid = app
            .bundleIdentifier()
            .map(|s| s.to_string().to_ascii_lowercase())
            .unwrap_or_default();
        let name = app
            .localizedName()
            .map(|s| s.to_string().to_ascii_lowercase())
            .unwrap_or_default();
        const BUNDLES: [&str; 14] = [
            "com.google.chrome",
            "com.microsoft.edgemac",
            "org.mozilla.firefox",
            "com.apple.safari",
            "com.brave.browser",
            "com.vivaldi.vivaldi",
            "com.operasoftware.opera",
            "com.kagi.kagimac",
            "company.thebrowser.browser",
            "com.tencent.qqbrowser",
            "com.360.browser",
            "com.sogou.browser",
            "com.naver.whale",
            "com.arc.browser",
        ];
        if BUNDLES.iter().any(|b| bid.starts_with(b)) {
            return true;
        }
        const KEYS: [&str; 9] = [
            "chrome", "edge", "firefox", "safari", "opera", "brave", "vivaldi", "browser", "浏览器",
        ];
        KEYS.iter().any(|k| name.contains(k) || bid.contains(k))
    }

    /// 按编译后的动作序列模拟键盘输入
    pub fn execute_actions(actions: &[Action]) {
        for action in actions {
            match action {
                Action::Text(s) => {
                    if !s.is_empty() {
                        send_text(s);
                        super::sleep_ms(12);
                    }
                }
                Action::Key {
                    vk,
                    shift,
                    ctrl,
                    alt,
                } => send_key(*vk, *shift, *ctrl, *alt),
                Action::Delay(ms) => super::sleep_ms((*ms).min(10_000)),
                Action::ClearField => clear_field(),
            }
        }
    }

    /// 执行方案中的一步：每段等待切成小片，逐片检查是否该停止 / 前台是否仍是目标窗口。
    /// 返回 `Some(reason)` 表示中途停止，`None` 表示本步完成。
    pub fn execute_step_actions(actions: &[Action], target_hwnd: isize) -> Option<super::StopReason> {
        for action in actions {
            if let Some(r) = super::interrupt_reason(target_hwnd) {
                return Some(r);
            }
            match action {
                Action::Text(s) => {
                    if !s.is_empty() {
                        send_text(s);
                        if let Some(r) = super::sleep_interruptible(12, target_hwnd) {
                            return Some(r);
                        }
                    }
                }
                Action::Key {
                    vk,
                    shift,
                    ctrl,
                    alt,
                } => send_key(*vk, *shift, *ctrl, *alt),
                Action::Delay(ms) => {
                    if let Some(r) =
                        super::sleep_interruptible((*ms).min(crate::scheme::MAX_WAIT_MS), target_hwnd)
                    {
                        return Some(r);
                    }
                }
                Action::ClearField => clear_field(),
            }
        }
        None
    }
}

/// 地址栏文本规范化 / 只读浏览器 URL 探针的测试。
#[cfg(test)]
mod url_probe_tests {
    use super::*;

    #[test]
    fn normalizes_address_bar_text() {
        // 完整 URL 原样返回
        assert_eq!(
            normalize_browser_address("https://example.com/login?next=1").as_deref(),
            Some("https://example.com/login?next=1")
        );
        assert_eq!(
            normalize_browser_address("http://127.0.0.1:8765/a.html").as_deref(),
            Some("http://127.0.0.1:8765/a.html")
        );
        // Chrome / Edge 地址栏省略 https://
        assert_eq!(
            normalize_browser_address("example.com/login").as_deref(),
            Some("https://example.com/login")
        );
        assert_eq!(
            normalize_browser_address("localhost:3000/login").as_deref(),
            Some("https://localhost:3000/login")
        );
        assert_eq!(
            normalize_browser_address("127.0.0.1:8765/wp_uia_probe.html").as_deref(),
            Some("https://127.0.0.1:8765/wp_uia_probe.html")
        );
        // Windows 本地路径 → file:///
        assert_eq!(
            normalize_browser_address("C:/Users/Administrator/AppData/Local/Temp/wp_uia_probe.html").as_deref(),
            Some("file:///C:/Users/Administrator/AppData/Local/Temp/wp_uia_probe.html")
        );
        assert_eq!(
            normalize_browser_address(r"C:/Users/Administrator/a.html").as_deref(),
            Some("file:///C:/Users/Administrator/a.html")
        );
        // 浏览器内部页
        assert_eq!(normalize_browser_address("about:blank").as_deref(), Some("about:blank"));
        assert_eq!(
            normalize_browser_address("chrome://settings").as_deref(),
            Some("chrome://settings")
        );
        // 不是网址：空格、搜索词、单词语句
        assert!(normalize_browser_address("").is_none());
        assert!(normalize_browser_address("   ").is_none());
        assert!(normalize_browser_address("hello world").is_none());
        assert!(normalize_browser_address("how to reset password").is_none());
        assert!(normalize_browser_address("搜索词").is_none());
        assert!(normalize_browser_address("not_a_url").is_none());
    }

    /// 手动验证：需要真实浏览器窗口，默认忽略。
    ///
    /// 先让 Edge / Chrome 打开一个标题含 `OnePassUIAProbe` 的页面，再执行：
    ///   cargo test --bin onepass manual_probe_browser_url -- --ignored --nocapture
    #[cfg(windows)]
    #[test]
    #[ignore = "需要真实浏览器窗口（标题含 OnePassUIAProbe）"]
    fn manual_probe_browser_url() {
        use windows_sys::core::BOOL;
        use windows_sys::Win32::Foundation::{HWND, LPARAM, TRUE};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            EnumWindows, GetClassNameW, GetWindowTextW, IsWindowVisible,
        };

        unsafe extern "system" fn collect(hwnd: HWND, lp: LPARAM) -> BOOL {
            let out = unsafe { &mut *(lp as *mut Vec<(isize, String, String)>) };
            unsafe {
                if IsWindowVisible(hwnd) != 0 {
                    let mut buf = [0u16; 256];
                    let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
                    let title = String::from_utf16_lossy(&buf[..n.max(0) as usize]);
                    let mut cbuf = [0u16; 128];
                    let m = GetClassNameW(hwnd, cbuf.as_mut_ptr(), cbuf.len() as i32);
                    let class = String::from_utf16_lossy(&cbuf[..m.max(0) as usize]);
                    out.push((hwnd as isize, class, title));
                }
            }
            TRUE
        }

        let mut wins: Vec<(isize, String, String)> = Vec::new();
        unsafe {
            EnumWindows(Some(collect), &mut wins as *mut _ as LPARAM);
        }
        let hits: Vec<(isize, String, String)> = wins
            .into_iter()
            .filter(|(_, class, title)| {
                class.to_ascii_lowercase().starts_with("chrome_widgetwin")
                    && title.contains("OnePassUIAProbe")
            })
            .collect();
        println!("candidate windows: {:?}", hits.iter().map(|w| &w.2).collect::<Vec<_>>());
        assert!(!hits.is_empty(), "未找到标题包含 OnePassUIAProbe 的浏览器窗口");
        let mut urls = Vec::new();
        for (hwnd, _, title) in &hits {
            let t0 = std::time::Instant::now();
            let url = probe_browser_url(*hwnd);
            println!("[{title}] probed url = {:?} ({} ms)", url, t0.elapsed().as_millis());
            if let Some(u) = url {
                urls.push(u);
            }
        }
        assert!(
            urls.iter().any(|u| u.contains("wp_uia_probe")),
            "未能只读读取页面 URL: {urls:?}"
        );
    }

    /// 权限诊断信息：可执行文件路径必须可读；macOS 26 起辅助功能面板改名为「设备控制和数据访问」
    #[test]
    fn permission_env_and_pane_label_have_sane_defaults() {
        let env = permission_env();
        assert!(!env.exe.is_empty(), "应能取得当前可执行文件路径");
        assert!(!env.translocated, "测试进程不应位于 AppTranslocation 路径");
        let label = privacy_pane_label();
        #[cfg(not(target_os = "macos"))]
        assert_eq!(label, "辅助功能");
        #[cfg(target_os = "macos")]
        assert!(label == "辅助功能" || label == "设备控制和数据访问");
    }

    /// 解析 `codesign -dv --verbose=2` 输出：区分 ad-hoc 与证书签名，供设置页给出正确指引
    #[test]
    fn parses_codesign_identity_output() {
        let adhoc = "Executable=OnePass\nIdentifier=com.onepass.desktop\nFormat=app bundle with Mach-O universal (x86_64 arm64)\nSignature=adhoc\nTeamIdentifier=not set\n";
        assert_eq!(parse_signing(adhoc), SigningKind::AdHoc);
        let cert = "Executable=OnePass\nIdentifier=com.onepass.desktop\nAuthority=OnePass Local Signing\nAuthority=OnePass Local Signing\nTeamIdentifier=not set\n";
        assert_eq!(
            parse_signing(cert),
            SigningKind::Certificate("OnePass Local Signing".to_string())
        );
        assert_eq!(parse_signing(""), SigningKind::Unsigned);
        assert_eq!(parse_signing("Identifier=com.onepass.desktop\n").label(), "未签名");
        assert_eq!(SigningKind::AdHoc.label(), "ad-hoc 临时签名");
        assert_eq!(
            SigningKind::Certificate("OnePass Local Signing".into()).label(),
            "证书签名（OnePass Local Signing）"
        );
    }
}
