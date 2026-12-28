//! OnePass 主界面与业务逻辑（egui / eframe）。
//!
//! 视觉与布局遵循 Apple HIG（macOS 浅色外观）：
//!   - macOS 使用系统原生标题栏（原生圆角 / 阴影 / 交通灯，内容铺满窗口）；
//!     Windows / Linux 为无边框窗口 + 右上角自绘窗口控制按钮（最小化 / 最大化·还原 / 关闭）+ 顶部拖拽 + 边缘缩放；
//!   - 云同步快捷入口：工具栏「同步」按钮与侧栏底部状态行，一键上传本地更改并拉取合并远端；
//!   - 工作区为三栏：毛玻璃侧栏（分组树）｜条目列表（搜索）｜详情编辑器（卡片分组）；
//!   - 低频操作收进工具栏「⋯」溢出菜单；所有弹窗为居中 Sheet 卡片。
//!
//! Auto-Type（对齐 MacPass 0.8）：
//!   - 全局热键触发 → 按前台窗口标题匹配（窗口关联 / 标题 / URL / 主机 / 标签）；
//!   - 单候选直接输入（可配置执行前确认），多候选弹出选择列表；
//!   - 序列由 `sequence` 引擎编译（占位符、URL 变量、按键命令、分组继承）。

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, Id, Layout, Margin, Order, Rect,
    Response, RichText, Sense, Stroke, StrokeKind, Ui, pos2, vec2,
};
use keepass::Database;
use keepass::db::{EntryId, GroupId};
use tray_icon::menu::{MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconEvent};
use zeroize::{Zeroize, Zeroizing};

use crate::autotype::{self, AutoTypeEvent, AutoTypeHandle};
use crate::config::AppConfig;
use crate::kdbx::{self, AutoTypeCandidate, EntryFields, EntryRow, GroupInfo, KeyfileFormat};
use crate::passgen::{self, GenOptions};
use crate::scheme::{self, EffectiveScheme, Scheme, SchemeError};
use crate::scheme_ui::{
    self, AtProgress, AtReport, EditorAction, GlobalSchemeAct, PlanPreview, RestorePrompt,
    SchemeEditor, SchemeTarget,
};
use crate::sync;
use crate::theme::{self, BtnKind, Icon, WindowAction};
use crate::totp;
use crate::update;
use crate::urlmatch;

const TRAY_SHOW: &str = "onepass.show";
const TRAY_LOCK: &str = "onepass.lock";
const TRAY_QUIT: &str = "onepass.quit";

// macOS 风格度量（8pt 网格）
const SIDEBAR_W: f32 = 230.0;
const LIST_W: f32 = 300.0;
const TOOLBAR_H: f32 = 52.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Locked,
    NewDb,
    Unlocked,
}

/// 保存某一层自动输入方案的结果（区分「已写入」「内容没变」「写入失败」）
enum SchemeSaveOutcome {
    /// 已写入数据库（需要标记未保存并提示已保存）
    Saved,
    /// 内容与已保存的完全一致，未写入
    Unchanged,
    /// 写入失败（目标已不存在 / 序列化失败等），需要让编辑器保持打开并说明原因
    Failed(String),
}

/// 已解锁的数据库（主密码保存在 Zeroizing 中，锁定时随对象一起销毁并擦除）
struct OpenDb {
    db: Database,
    path: PathBuf,
    password: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    dirty: bool,
}

struct TrayState {
    _icon: TrayIcon,
    _show: MenuItem,
    _lock: MenuItem,
    _sep: PredefinedMenuItem,
    _quit: MenuItem,
}

/// 托盘线程转发给界面线程的消息。
/// 托盘事件来自 tray-icon 自己的线程；窗口隐藏或空闲时 egui 不再重绘，
/// 因此必须由后台线程把事件入队并唤醒界面，否则「退出」等菜单项会没有响应。
enum TrayMsg {
    Icon(TrayIconEvent),
    Menu(MenuEvent),
}

fn spawn_tray_bridge(ctx: egui::Context, queue: Arc<Mutex<Vec<TrayMsg>>>) {
    let q1 = Arc::clone(&queue);
    let c1 = ctx.clone();
    std::thread::spawn(move || {
        while let Ok(ev) = TrayIconEvent::receiver().recv() {
            if let Ok(mut q) = q1.lock() {
                q.push(TrayMsg::Icon(ev));
            }
            c1.request_repaint();
        }
    });
    let q2 = queue;
    let c2 = ctx;
    std::thread::spawn(move || {
        while let Ok(ev) = MenuEvent::receiver().recv() {
            if let Ok(mut q) = q2.lock() {
                q.push(TrayMsg::Menu(ev));
            }
            c2.request_repaint();
        }
    });
}

// ============================ 弹窗数据 ============================

enum GroupEditKind {
    NewTop,
    NewChild(GroupId, String),
    Rename(GroupId, String),
}

struct GroupEdit {
    kind: GroupEditKind,
    name: String,
    error: Option<String>,
    focus: bool,
}

impl GroupEdit {
    fn new_top() -> Self {
        Self {
            kind: GroupEditKind::NewTop,
            name: String::new(),
            error: None,
            focus: true,
        }
    }
    fn new_child(parent: GroupId, parent_name: &str) -> Self {
        Self {
            kind: GroupEditKind::NewChild(parent, parent_name.to_string()),
            name: String::new(),
            error: None,
            focus: true,
        }
    }
    fn rename(id: GroupId, old: &str) -> Self {
        Self {
            kind: GroupEditKind::Rename(id, old.to_string()),
            name: old.to_string(),
            error: None,
            focus: true,
        }
    }
}

struct DeleteGroup {
    id: GroupId,
    name: String,
    entry_count: usize,
}

/// 多候选选择弹窗（热键匹配到多条时显示）
struct AutoTypePick {
    window_title: String,
    hwnd: isize,
    candidates: Vec<AutoTypeCandidate>,
    filter: String,
    was_hidden: bool,
    focus_filter: bool,
}

/// 执行前确认弹窗（MacPass「始终显示确认」）
struct AutoTypeConfirm {
    window_title: String,
    hwnd: isize,
    entry_id: EntryId,
    entry_title: String,
    username: String,
    reasons: String,
    /// 本次执行生效的方案（含来源）；点击「自动输入」前会按数据库最新状态重算
    effective: EffectiveScheme,
    /// 按当前窗口标题预编译的预览（失败时为 None，错误在 plan_error）
    plan: Option<PlanPreview>,
    plan_error: Option<SchemeError>,
    was_hidden: bool,
}

enum GroupMenu {
    NewChild(GroupId),
    Rename(GroupId, String),
    Delete(GroupId, String, usize),
    NewEntry(GroupId),
    Scheme(GroupId),
}

pub struct OnePassApp {
    config: AppConfig,
    _tray: Option<TrayState>,
    tray_queue: Arc<Mutex<Vec<TrayMsg>>>,
    autotype: AutoTypeHandle,
    hotkey_error: Option<String>,
    app_icon: Option<egui::TextureHandle>,
    mode: Mode,
    open: Option<OpenDb>,

    // ---- 锁定 / 解锁表单
    login_path: String,
    login_password: String,
    login_keyfile: Option<PathBuf>,
    login_error: Option<String>,
    /// 解锁页的提示信息（例如刚从云端拉取到本地后提示输入主密码）
    login_notice: Option<String>,
    login_show_pw: bool,
    login_focus: bool,

    // ---- 新建数据库表单
    new_path: String,
    new_password: String,
    new_confirm: String,
    new_keyfile: Option<PathBuf>,
    new_kf_format: KeyfileFormat,
    new_error: Option<String>,
    new_info: Option<String>,
    new_show_pw: bool,

    // ---- 工作区
    rows: Vec<EntryRow>,
    groups: Vec<GroupInfo>,
    need_refresh: bool,
    selected: Option<EntryId>,
    draft: EntryFields,
    draft_group: GroupId,
    show_pw: bool,
    show_totp: bool,
    search: String,
    filter_group: Option<GroupId>,
    collapsed: HashSet<GroupId>,
    sidebar_open: bool,
    focus_title: bool,
    focus_search: bool,
    enter_pressed: bool,

    // ---- 弹窗状态
    more_open: bool,
    confirm_delete: Option<EntryId>,
    confirm_delete_group: Option<DeleteGroup>,
    group_edit: Option<GroupEdit>,
    show_change_key: bool,
    ck_password: String,
    ck_confirm: String,
    ck_keyfile: Option<PathBuf>,
    ck_error: Option<String>,
    ck_show_pw: bool,
    ck_focus: bool,
    show_settings: bool,
    show_generator: bool,
    gen_opts: GenOptions,
    gen_result: String,
    at_pick: Option<AutoTypePick>,
    at_confirm: Option<AutoTypeConfirm>,
    /// 自动输入方案编辑器（条目 / 分组 / 全局）
    scheme_editor: Option<SchemeEditor>,
    /// 「恢复跟随 / 恢复默认」确认弹窗
    restore_confirm: Option<RestorePrompt>,
    /// 「方案怎么用？」帮助弹窗
    show_scheme_help: bool,
    /// 正在执行自动输入的进度卡
    at_progress: Option<AtProgress>,
    /// 上一次自动输入的结果报告
    at_report: Option<AtReport>,
    /// 从确认弹窗点「编辑方案…」时暂存的确认内容，编辑器关闭后恢复
    at_confirm_after_edit: Option<AutoTypeConfirm>,

    // ---- 运行状态
    toast: Option<(String, Instant)>,
    last_activity: Instant,
    clipboard_deadline: Option<Instant>,
    clipboard_marker: String,
    hidden: bool,
    quitting: bool,
    maximized: bool,

    // ---- 云同步
    /// 后台同步线程句柄
    sync: Option<sync::SyncHandle>,
    /// 同步状态
    sync_state: sync::engine::SyncState,
    /// 后台同步线程当前使用的 (base_url, token)
    sync_engine_creds: (String, String),
    /// 远端库列表
    sync_vaults: Vec<sync::api::Vault>,
    /// 远端库列表是否已成功加载（区分「尚未加载」与「确实为空」）
    sync_vaults_loaded: bool,
    /// 账号与配额
    sync_account: Option<sync::api::MeResponse>,
    /// 同步相关提示（显示在设置面板）
    sync_message: Option<String>,
    /// 同步错误
    sync_error: Option<String>,
    /// 令牌输入框（设置面板）
    sync_token_input: String,
    /// 是否显示令牌
    sync_show_token: bool,
    /// 同步弹窗：创建新库 / 下载远端库 / 改名 / 删除 / 版本历史
    sync_dialog: Option<SyncDialog>,
    /// 冲突处理提示
    sync_conflict: Option<SyncConflict>,
    /// 同步口令（仅保存在内存，用于纯密钥库的 passphrase 信封与密钥文件解密）
    sync_passphrase: String,
    /// 是否显示同步口令
    sync_show_passphrase: bool,
    /// 云端库列表是否包含回收站（已软删的库）
    sync_show_deleted: bool,
    /// 本次解锁后是否已做过「自动检查远端是否有更新」
    auto_pull_checked: bool,

    // ---- 应用更新
    /// 更新状态
    update_phase: UpdatePhase,
    /// 后台更新线程消息接收端（检查或下载任一时刻只有一个在跑）
    update_rx: Option<std::sync::mpsc::Receiver<update::UpdateEvent>>,
    /// 是否显示更新详情弹窗
    show_update: bool,
}

/// 同步弹窗类型
#[derive(Clone)]
enum SyncDialog {
    /// 上传当前数据库为新库
    Upload {
        /// 库名
        name: String,
        /// 错误提示
        error: Option<String>,
    },
    /// 从远端拉取一个库到指定文件
    Download {
        /// 远端库列表
        vaults: Vec<sync::api::Vault>,
        /// 选中的库 ID
        selected: Option<String>,
        /// 本地目标路径
        target: Option<PathBuf>,
        /// 需要解密密钥文件时的同步口令
        passphrase: String,
        /// 错误提示
        error: Option<String>,
    },
    /// 重命名云端库
    Rename {
        /// 库 ID
        vault_id: String,
        /// 新名称
        name: String,
        /// 错误提示
        error: Option<String>,
    },
    /// 删除云端库确认
    Delete {
        /// 库 ID
        vault_id: String,
        /// 库名
        name: String,
    },
    /// 版本历史
    History {
        /// 库 ID
        vault_id: String,
        /// 库名
        name: String,
        /// 版本列表（None = 尚未加载）
        versions: Option<Vec<sync::api::Revision>>,
        /// 已请求加载
        requested: bool,
        /// 错误
        error: Option<String>,
    },
    /// 锁定页：连接同步服务器，把云端库拉取到本地以初始化
    LoginFetch {
        /// 服务器地址
        base_url: String,
        /// 访问令牌
        token: String,
        /// 是否明文显示访问令牌
        show_token: bool,
        /// 同步口令（纯密钥库 / passphrase 信封使用）
        passphrase: String,
        /// 主密码（还原受主密码保护的密钥文件信封时使用）
        master_password: String,
        /// 是否明文显示口令与主密码
        show_secret: bool,
        /// 本次连接由用户点击「连接服务器」发起（校验成功后写入并启用同步配置）
        manual: bool,
        /// 正在连接 / 校验
        connecting: bool,
        /// 账号校验已通过
        connected: bool,
        /// 云端库列表已加载
        loaded: bool,
        /// 选中的云端库 ID
        selected: Option<String>,
        /// 本地保存路径
        target: Option<PathBuf>,
        /// 保存路径是否为自动填入（切换云端库时随之更新）
        target_auto: bool,
        /// 正在下载
        downloading: bool,
        /// 错误提示
        error: Option<String>,
    },
}

/// 应用内更新状态
#[derive(Clone)]
enum UpdatePhase {
    /// 本次运行尚未检查
    Idle,
    /// 正在查询更新服务器
    Checking,
    /// 已是最新版本
    UpToDate,
    /// 发现新版本，等待用户确认
    Available(update::Release),
    /// 正在下载安装包
    Downloading {
        release: update::Release,
        downloaded: u64,
        total: u64,
    },
    /// 下载校验完成，正在安装并退出重启
    Installing,
    /// 检查 / 下载 / 安装失败
    Failed(String),
}

/// 冲突处理信息
#[derive(Clone)]
struct SyncConflict {
    /// 库 ID
    vault_id: String,
    /// 远端版本
    remote_version: i64,
    /// 说明
    message: String,
    /// 冲突副本路径（合并失败时）
    conflict_copy: Option<PathBuf>,
}

impl OnePassApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let ctx = cc.egui_ctx.clone();
        theme::apply(&ctx);
        let tray = build_tray();
        let tray_queue: Arc<Mutex<Vec<TrayMsg>>> = Arc::new(Mutex::new(Vec::new()));
        if tray.is_some() {
            spawn_tray_bridge(ctx.clone(), Arc::clone(&tray_queue));
        }
        let config = AppConfig::load();
        theme::apply_appearance(&ctx, &config.theme);
        let sync_token_input = config.sync.token.clone();
        let autotype = autotype::start(ctx.clone(), config.autotype_enabled);
        let login_path = config.recent_files.first().cloned().unwrap_or_default();
        let gen_opts = config.gen_opts.clone();
        let app_icon = theme::icon_rgba(128).map(|(rgba, w, h)| {
            ctx.load_texture(
                "onepass-app-icon",
                egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba),
                egui::TextureOptions::LINEAR,
            )
        });
        let mut app = Self {
            config,
            _tray: tray,
            tray_queue,
            autotype,
            hotkey_error: None,
            app_icon,
            mode: Mode::Locked,
            open: None,
            login_path,
            login_password: String::new(),
            login_keyfile: None,
            login_error: None,
            login_notice: None,
            login_show_pw: false,
            login_focus: true,
            new_path: String::new(),
            new_password: String::new(),
            new_confirm: String::new(),
            new_keyfile: None,
            new_kf_format: KeyfileFormat::XmlV2,
            new_error: None,
            new_info: None,
            new_show_pw: false,
            rows: Vec::new(),
            groups: Vec::new(),
            need_refresh: false,
            selected: None,
            draft: EntryFields::default(),
            draft_group: GroupId::new(),
            show_pw: false,
            show_totp: false,
            search: String::new(),
            filter_group: None,
            collapsed: HashSet::new(),
            sidebar_open: true,
            focus_title: false,
            focus_search: false,
            enter_pressed: false,
            more_open: false,
            confirm_delete: None,
            confirm_delete_group: None,
            group_edit: None,
            show_change_key: false,
            ck_password: String::new(),
            ck_confirm: String::new(),
            ck_keyfile: None,
            ck_error: None,
            ck_show_pw: false,
            ck_focus: false,
            show_settings: false,
            show_generator: false,
            gen_opts,
            gen_result: String::new(),
            at_pick: None,
            at_confirm: None,
            scheme_editor: None,
            restore_confirm: None,
            show_scheme_help: false,
            at_progress: None,
            at_report: None,
            at_confirm_after_edit: None,
            toast: None,
            last_activity: Instant::now(),
            clipboard_deadline: None,
            clipboard_marker: String::new(),
            hidden: false,
            quitting: false,
            maximized: false,
            sync: None,
            sync_state: sync::engine::SyncState::Disabled,
            sync_engine_creds: (String::new(), String::new()),
            sync_vaults: Vec::new(),
            sync_vaults_loaded: false,
            sync_account: None,
            sync_message: None,
            sync_error: None,
            sync_token_input: sync_token_input,
            sync_show_token: false,
            sync_dialog: None,
            sync_conflict: None,
            sync_passphrase: String::new(),
            sync_show_passphrase: false,
            sync_show_deleted: false,
            auto_pull_checked: false,
            update_phase: UpdatePhase::Idle,
            update_rx: None,
            show_update: false,
        };
        // 若配置中已启用云同步，启动时即拉起后台同步线程并验证凭据
        app.apply_sync_config_change();
        // 启动时后台检查新版本（不弹窗，发现后只在工具栏与设置页提示）；未配置更新服务器时跳过
        if app.config.auto_check_update && !update::bases().is_empty() {
            app.start_update_check(&ctx);
        }
        app
    }

    fn modal_open(&self) -> bool {
        self.at_pick.is_some()
            || self.at_confirm.is_some()
            || self.scheme_editor.is_some()
            || self.restore_confirm.is_some()
            || self.show_scheme_help
            || self.group_edit.is_some()
            || self.confirm_delete.is_some()
            || self.confirm_delete_group.is_some()
            || self.show_change_key
            || self.show_settings
            || self.show_generator
            || self.show_update
            || self.sync_dialog.is_some()
    }

    // ================= 生命周期：逻辑帧（窗口隐藏时也会被调用） =================

    fn pump_tray(&mut self, ctx: &egui::Context) {
        let batch: Vec<TrayMsg> = match self.tray_queue.lock() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => return,
        };
        for msg in batch {
            match msg {
                TrayMsg::Icon(TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                })
                | TrayMsg::Icon(TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }) => self.show_window(ctx),
                TrayMsg::Icon(_) => {}
                TrayMsg::Menu(ev) => {
                    if ev.id.0 == TRAY_SHOW {
                        self.show_window(ctx);
                    } else if ev.id.0 == TRAY_LOCK {
                        if self.open.is_some() {
                            self.lock();
                            self.show_window(ctx);
                            self.toast("数据库已锁定");
                        } else {
                            self.show_window(ctx);
                        }
                    } else if ev.id.0 == TRAY_QUIT {
                        self.save_before_exit();
                        self.quitting = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
        }
    }

    fn save_before_exit(&mut self) {
        if let Some(open) = &mut self.open {
            if open.dirty {
                let _ = kdbx::save_database(
                    &mut open.db,
                    &open.path,
                    &open.password,
                    open.keyfile.as_deref(),
                );
                open.dirty = false;
            }
        }
    }

    /// 是否创建了系统托盘：没有托盘时（macOS 不创建菜单栏图标）不能「隐藏到托盘」，
    /// 否则窗口会藏到一个找不回来的地方。
    fn has_tray(&self) -> bool {
        self._tray.is_some()
    }

    fn handle_viewport(&mut self, ctx: &egui::Context) {
        let (close_req, minimized) = ctx.input(|i| {
            let vp = i.viewport();
            (vp.close_requested(), vp.minimized)
        });
        self.maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

        if close_req {
            if self.quitting {
                return;
            }
            if self.config.minimize_to_tray && self.has_tray() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.hide_to_tray(ctx);
            } else {
                self.quitting = true;
                self.save_before_exit();
            }
            return;
        }

        // 通过任务栏等方式最小化时：工作区按偏好隐藏到托盘
        if !self.hidden
            && self.mode == Mode::Unlocked
            && self.config.minimize_on_minimize
            && self.has_tray()
            && minimized == Some(true)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            self.hide_to_tray(ctx);
        }
    }

    fn hide_to_tray(&mut self, ctx: &egui::Context) {
        if self.config.lock_on_hide && self.open.is_some() {
            self.lock();
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        self.hidden = true;
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        self.hidden = false;
        self.last_activity = Instant::now();
        ctx.request_repaint();
    }

    /// 无边框窗口的边缘缩放：指针进入窗口边缘 5px 区域时切换光标，按下即交由系统处理缩放
    fn handle_resize_zones(&self, ctx: &egui::Context) {
        // macOS 有原生标题栏与窗口边框，缩放 / 圆角 / 阴影都交给系统处理
        if cfg!(target_os = "macos") || self.maximized {
            return;
        }
        let Some(pos) = ctx.pointer_latest_pos() else {
            return;
        };
        let screen = ctx.content_rect();
        let edge = 5.0;
        let left = pos.x <= screen.left() + edge;
        let right = pos.x >= screen.right() - edge;
        let top = pos.y <= screen.top() + edge;
        let bottom = pos.y >= screen.bottom() - edge;
        if !(left || right || top || bottom) {
            return;
        }
        use egui::viewport::ResizeDirection as D;
        let (dir, cursor) = match (left, right, top, bottom) {
            (true, _, true, _) => (D::NorthWest, CursorIcon::ResizeNwSe),
            (_, true, true, _) => (D::NorthEast, CursorIcon::ResizeNeSw),
            (true, _, _, true) => (D::SouthWest, CursorIcon::ResizeNeSw),
            (_, true, _, true) => (D::SouthEast, CursorIcon::ResizeNwSe),
            (true, _, _, _) => (D::West, CursorIcon::ResizeHorizontal),
            (_, true, _, _) => (D::East, CursorIcon::ResizeHorizontal),
            (_, _, true, _) => (D::North, CursorIcon::ResizeVertical),
            _ => (D::South, CursorIcon::ResizeVertical),
        };
        ctx.set_cursor_icon(cursor);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(dir));
        }
    }

    fn on_window_action(&mut self, ctx: &egui::Context, act: WindowAction) {
        match act {
            WindowAction::Close => {
                if self.config.minimize_to_tray && self.has_tray() {
                    self.hide_to_tray(ctx);
                } else {
                    self.quitting = true;
                    self.save_before_exit();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
            WindowAction::Minimize => {
                if self.mode == Mode::Unlocked && self.config.minimize_on_minimize && self.has_tray() {
                    self.hide_to_tray(ctx);
                } else {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                }
            }
            WindowAction::Maximize => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!self.maximized));
            }
            WindowAction::None => {}
        }
    }

    fn tick(&mut self, ctx: &egui::Context) {
        // 处理后台同步线程的消息
        self.pump_sync(ctx);
        // 处理应用更新线程的消息
        self.pump_update(ctx);
        // 在 UI 绘制前记录回车：单行 TextEdit 获得焦点时会消费 Enter 事件
        self.enter_pressed = ctx.input(|i| i.key_pressed(egui::Key::Enter));
        self.pump_tray(ctx);
        self.pump_autotype(ctx);
        // macOS：记录最近一次前台的非 OnePass 应用，供界面「自动输入」按钮定位目标窗口
        autotype::poll_foreground();
        self.handle_viewport(ctx);
        self.handle_resize_zones(ctx);
        if self.need_refresh {
            self.refresh_rows();
        }

        // 活动检测：仅在窗口可见时重置空闲计时
        if !self.hidden && self.open.is_some() {
            let active = ctx.input(|i| !i.events.is_empty());
            if active {
                self.last_activity = Instant::now();
            }
        }

        // 空闲自动锁定（正在自动输入时不锁，避免输入到一半被锁屏打断）
        if self.open.is_some() && self.config.auto_lock_minutes > 0 && !autotype::is_typing() {
            let limit = Duration::from_secs(self.config.auto_lock_minutes.saturating_mul(60));
            if self.last_activity.elapsed() >= limit {
                self.lock();
                self.toast("已因空闲超时自动锁定");
            }
        }

        // 剪贴板定时清空（仅当内容仍是本应用写入的内容时才清空）
        if let Some(deadline) = self.clipboard_deadline {
            if Instant::now() >= deadline {
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    if let Ok(cur) = cb.get_text() {
                        if cur == self.clipboard_marker {
                            let _ = cb.set_text(String::new());
                        }
                    }
                }
                self.clipboard_deadline = None;
                self.clipboard_marker.zeroize();
                self.clipboard_marker.clear();
            }
        }

        // 有计时任务时保持 500ms 的心跳
        if self.open.is_some()
            || self.clipboard_deadline.is_some()
            || self.toast.is_some()
            || autotype::is_typing()
            || matches!(
                self.update_phase,
                UpdatePhase::Checking
                    | UpdatePhase::Downloading { .. }
                    | UpdatePhase::Installing
            )
        {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }

    fn toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    // ================= 应用内更新 =================

    fn start_update_check(&mut self, ctx: &egui::Context) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.update_rx = Some(rx);
        self.update_phase = UpdatePhase::Checking;
        update::check_async(ctx.clone(), tx);
    }

    fn start_update_download(&mut self, ctx: &egui::Context, release: update::Release) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.update_rx = Some(rx);
        let dir = update::download_dir();
        let _ = std::fs::remove_dir_all(&dir);
        let total = release.file_size;
        self.update_phase = UpdatePhase::Downloading {
            release: release.clone(),
            downloaded: 0,
            total,
        };
        update::download_async(ctx.clone(), tx, release, dir);
    }

    fn pump_update(&mut self, ctx: &egui::Context) {
        let mut events = Vec::new();
        if let Some(rx) = &self.update_rx {
            while let Ok(ev) = rx.try_recv() {
                events.push(ev);
            }
        } else {
            return;
        }
        for ev in events {
            match ev {
                update::UpdateEvent::Checked(Ok(Some(rel))) => {
                    self.update_rx = None;
                    let name = rel.version_name.clone();
                    self.update_phase = UpdatePhase::Available(rel);
                    self.toast(format!("发现新版本 v{name}，可在工具栏或设置中更新"));
                }
                update::UpdateEvent::Checked(Ok(None)) => {
                    self.update_rx = None;
                    self.update_phase = UpdatePhase::UpToDate;
                }
                update::UpdateEvent::Checked(Err(e)) => {
                    self.update_rx = None;
                    self.update_phase = UpdatePhase::Failed(e);
                }
                update::UpdateEvent::Progress { downloaded, total } => {
                    if let UpdatePhase::Downloading {
                        downloaded: d,
                        total: t,
                        ..
                    } = &mut self.update_phase
                    {
                        *d = downloaded;
                        if total > 0 {
                            *t = total;
                        }
                    }
                }
                update::UpdateEvent::Downloaded(Ok(file)) => {
                    self.update_rx = None;
                    let release = match &self.update_phase {
                        UpdatePhase::Downloading { release, .. } => release.clone(),
                        _ => continue,
                    };
                    self.update_phase = UpdatePhase::Installing;
                    match update::install(&release, &file) {
                        Ok(()) => {
                            // 安装脚本（Windows）等本进程退出；macOS 已替换 .app 并安排重新打开
                            self.save_before_exit();
                            self.quitting = true;
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        Err(e) => {
                            self.update_phase = UpdatePhase::Failed(e);
                        }
                    }
                }
                update::UpdateEvent::Downloaded(Err(e)) => {
                    self.update_rx = None;
                    self.update_phase = UpdatePhase::Failed(e);
                }
            }
        }
    }

    // ================= Auto-Type 流程 =================

    fn pump_autotype(&mut self, ctx: &egui::Context) {
        for ev in self.autotype.drain() {
            match ev {
                AutoTypeEvent::Triggered => self.on_autotype_hotkey(ctx),
                AutoTypeEvent::Finished => {
                    // 从界面按钮触发的「隐藏后自动输入」：若设置了隐藏即锁定，输入完成后再补锁
                    if self.hidden && self.config.lock_on_hide && self.open.is_some() {
                        self.lock();
                    } else if !self.hidden {
                        self.toast("自动输入完成");
                    }
                }
                AutoTypeEvent::Failed(msg) => {
                    self.show_window(ctx);
                    self.toast(msg);
                }
                AutoTypeEvent::HotkeyError(msg) => {
                    self.hotkey_error = Some(msg.clone());
                    self.toast(msg);
                }
                AutoTypeEvent::HotkeyOk => {
                    self.hotkey_error = None;
                }
                // ---------- 方案化自动输入的进度与结果 ----------
                AutoTypeEvent::StepStarted { step, name, .. } => {
                    if let Some(p) = self.at_progress.as_mut() {
                        p.current_step = step;
                        p.current_name = name;
                    }
                    ctx.request_repaint();
                }
                AutoTypeEvent::StepCompleted { step, .. } => {
                    if let Some(p) = self.at_progress.as_mut() {
                        p.completed = p.completed.max(step).min(p.total);
                    }
                    ctx.request_repaint();
                }
                AutoTypeEvent::SchemeFinished {
                    executed,
                    skipped,
                    elapsed_ms,
                } => {
                    let (entry_title, window_title, total, notes) = match self.at_progress.take() {
                        Some(p) => (p.entry_title, p.window_title, p.total, p.skipped_notes),
                        None => (String::new(), String::new(), 0, Vec::new()),
                    };
                    if self.hidden && self.config.lock_on_hide && self.open.is_some() {
                        // 隐藏后自动输入：输入完成即补锁，不再显示报告
                        self.lock();
                    } else {
                        if self.hidden {
                            self.show_window(ctx);
                        }
                        self.at_report = Some(if executed == 0 {
                            AtReport::nothing(&entry_title, &window_title, total, skipped, notes)
                        } else {
                            AtReport::success(
                                &entry_title,
                                &window_title,
                                executed,
                                total,
                                skipped,
                                notes,
                                elapsed_ms,
                            )
                        });
                    }
                    ctx.request_repaint();
                }
                AutoTypeEvent::SchemeStopped {
                    step,
                    total,
                    name,
                    reason,
                    in_step,
                } => {
                    let (entry_title, window_title) = match self.at_progress.take() {
                        Some(p) => (p.entry_title, p.window_title),
                        None => (String::new(), String::new()),
                    };
                    if self.hidden && self.config.lock_on_hide && self.open.is_some() {
                        // 与「输入完成」一致：隐藏后触发且开启了「隐藏到托盘时锁定」，先锁定；
                        // 不把可能含窗口标题 / 条目名的停止报告亮出来（锁定后这些内容不应留在屏幕上）。
                        self.lock();
                    } else {
                        if self.hidden {
                            self.show_window(ctx);
                        }
                        self.at_report = Some(AtReport::stopped(
                            &entry_title,
                            &window_title,
                            step,
                            total,
                            &name,
                            reason,
                            in_step,
                        ));
                    }
                    ctx.request_repaint();
                }
                AutoTypeEvent::SchemeFailed {
                    step,
                    total,
                    name,
                    reason,
                    hint,
                } => {
                    let (entry_title, window_title) = match self.at_progress.take() {
                        Some(p) => (p.entry_title, p.window_title),
                        None => (String::new(), String::new()),
                    };
                    if self.hidden && self.config.lock_on_hide && self.open.is_some() {
                        // 隐藏后触发且开启了「隐藏到托盘时锁定」：失败也按同一规则先锁定，不再亮出窗口。
                        self.lock();
                    } else {
                        self.show_window(ctx);
                        self.at_report = Some(AtReport::failed(
                            &entry_title,
                            &window_title,
                            step,
                            total,
                            &name,
                            &reason,
                            &hint,
                        ));
                    }
                    ctx.request_repaint();
                }
            }
        }
    }

    /// 全局热键触发：按前台窗口标题匹配条目（MacPass 规则），
    /// 单候选直接输入或确认，多候选弹出选择列表。
    fn on_autotype_hotkey(&mut self, ctx: &egui::Context) {
        if autotype::is_typing() {
            // 上一次自动输入还在进行：再按一次热键视为「停止」，并回到 OnePass 查看进度。
            // 必须放在「有弹窗就忽略热键」之前：进度卡可能盖在确认弹窗 / 编辑器上，此时仍要能停。
            autotype::request_stop();
            if let Some(p) = self.at_progress.as_mut() {
                p.stopping = true;
            }
            self.show_window(ctx);
            self.toast("已请求停止当前自动输入，等待它结束");
            return;
        }
        if self.modal_open() {
            return;
        }
        if self.mode != Mode::Unlocked || self.open.is_none() {
            self.show_window(ctx);
            self.toast("请先解锁数据库，再使用 Auto-Type 自动输入");
            return;
        }
        if let Some(hint) = autotype::permission_hint() {
            self.show_window(ctx);
            // 弹一次系统原生授权提示，让 macOS 把当前构建登记进「系统设置」的辅助功能面板
            autotype::request_permission_prompt_once();
            self.toast(hint);
            return;
        }
        let fg = autotype::foreground_info();
        if fg.is_ours || fg.title.trim().is_empty() {
            if self.hidden {
                self.show_window(ctx);
            }
            self.toast(format!(
                "请先切换到要输入的目标窗口（如浏览器登录页），再按 {} 自动输入",
                autotype::HOTKEY_LABEL
            ));
            return;
        }
        let was_hidden = self.hidden;
        autotype::set_last_target(fg.hwnd, &fg.title);
        let preferred = self.selected;
        // 前台是浏览器时，只读读取当前页面真实 URL（Windows: UI Automation / macOS: AXWebArea.AXURL，
        // 不发送按键、不改变输入焦点），让网址 / 主机规则按页面地址精确匹配，不再依赖网页标题里是否恰好含有站点名。
        let page_url: Option<String> = if self.config.autotype_match.url || self.config.autotype_match.host {
            autotype::probe_browser_url(fg.hwnd)
        } else {
            None
        };
        let matched = match &self.open {
            Some(open) => kdbx::match_autotype(
                &open.db,
                &fg.title,
                page_url.as_deref(),
                &self.config.autotype_match,
                preferred,
            ),
            None => Vec::new(),
        };
        self.last_activity = Instant::now();

        if matched.is_empty() {
            self.show_window(ctx);
            let rules = describe_rules(&self.config.autotype_match);
            let page_hint = match &page_url {
                Some(u) => format!("已读取浏览器当前页面 {}，", truncate(u, 48)),
                None => String::new(),
            };
            self.toast(format!(
                "未找到与窗口「{}」匹配的条目（{}已启用规则：{}）。可在条目中填写与窗口标题相关的标题 / 网址 / 标签，或为该窗口添加 Auto-Type 窗口关联。",
                truncate(&fg.title, 26),
                page_hint,
                rules
            ));
            return;
        }

        if matched.len() == 1 {
            let c = matched.into_iter().next().unwrap();
            self.begin_autotype_entry(ctx, c, fg.hwnd, &fg.title, was_hidden);
        } else {
            self.at_confirm = None;
            self.at_pick = Some(AutoTypePick {
                window_title: fg.title.clone(),
                hwnd: fg.hwnd,
                candidates: matched,
                filter: String::new(),
                was_hidden,
                focus_filter: false,
            });
            self.show_window(ctx);
        }
    }

    /// 已确定唯一条目：按「执行前确认」设置决定弹确认框或直接开始输入
    fn begin_autotype_entry(
        &mut self,
        ctx: &egui::Context,
        c: AutoTypeCandidate,
        hwnd: isize,
        window_title: &str,
        was_hidden: bool,
    ) {
        if self.config.autotype_confirm {
            // 预览：按当前窗口标题与条目数据编译一次方案，只保留展示文字
            let (plan, plan_error) = match &self.open {
                Some(open) => {
                    match kdbx::compile_effective_plan(&open.db, c.id, &open.path, &c.effective, window_title) {
                        Ok(p) => {
                            let prev = scheme_ui::preview_plan(&p);
                            (Some(prev), None)
                        }
                        Err(e) => (None, Some(e)),
                    }
                }
                None => (
                    None,
                    Some(SchemeError::whole("数据库未解锁", "请先解锁数据库")),
                ),
            };
            self.at_confirm = Some(AutoTypeConfirm {
                window_title: window_title.to_string(),
                hwnd,
                entry_id: c.id,
                entry_title: c.title.clone(),
                username: c.username.clone(),
                reasons: c.reasons.join(" · "),
                effective: c.effective.clone(),
                plan,
                plan_error,
                was_hidden,
            });
            self.show_window(ctx);
        } else {
            self.run_autotype_for(ctx, c.id, hwnd, &c.effective, window_title, &c.title, was_hidden);
        }
    }

    /// 编译生效方案并在后台线程执行。
    /// `hide_after == true` 时先隐藏 OnePass（从弹窗确认后或点击界面按钮触发的场景），
    /// 执行完成后若开启「隐藏即锁定」则补锁，否则回到窗口显示结果报告。
    fn run_autotype_for(
        &mut self,
        ctx: &egui::Context,
        entry_id: EntryId,
        hwnd: isize,
        eff: &EffectiveScheme,
        window_title: &str,
        entry_title: &str,
        hide_after: bool,
    ) {
        if autotype::is_typing() {
            self.toast("上一次自动输入尚未完成，请稍候");
            return;
        }
        let compiled = match &self.open {
            Some(open) => kdbx::compile_effective_plan(&open.db, entry_id, &open.path, eff, window_title),
            None => Err(SchemeError::whole("数据库未解锁", "请先解锁数据库")),
        };
        let plan = match compiled {
            Ok(p) => p,
            Err(e) => {
                self.show_window(ctx);
                self.toast(format!("无法执行自动输入：{e}"));
                return;
            }
        };
        if !plan.has_work() {
            self.show_window(ctx);
            if plan.steps.iter().all(|s| !s.condition_met) {
                self.toast("方案里所有步骤的条件都不满足，没有可输入的内容。请检查方案条件，或点「方案怎么用？」了解条件写法");
            } else {
                self.toast("方案里没有可输入的内容（步骤都是等待或空文本）");
            }
            return;
        }
        let total = plan.steps.len();
        let skipped = plan.skipped.clone();
        let notes = scheme_ui::skipped_notes(&plan);
        let hide_now = hide_after || self.hidden;
        if hide_now {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.hidden = true;
        }
        let delay = if hide_now { 420 } else { 90 };
        // 先把本计划记入进度，再启动线程，避免事件先于状态到达
        self.at_report = None;
        self.at_progress = Some(AtProgress::new(entry_title, window_title, total, skipped, notes));
        self.autotype.run_scheme(plan, hwnd, delay);
        self.last_activity = Instant::now();
        if !self.hidden {
            self.toast(format!(
                "正在向「{}」自动输入条目「{}」",
                truncate(window_title, 22),
                truncate(entry_title, 18)
            ));
        }
    }

    /// 编辑区「自动输入」按钮：把上一个活动窗口作为目标，隐藏 OnePass 后输入当前条目
    fn autotype_selected(&mut self, ctx: &egui::Context) {
        if self.mode != Mode::Unlocked {
            return;
        }
        let Some(id) = self.selected else {
            self.toast("请先选择一个条目");
            return;
        };
        if autotype::is_typing() {
            self.toast("上一次自动输入尚未完成，请稍候");
            return;
        }
        if let Some(hint) = autotype::permission_hint() {
            autotype::request_permission_prompt_once();
            self.toast(hint);
            return;
        }
        // 先把最新草稿写入内存数据库，保证使用刚改过的用户名 / 密码 / 方案
        self.apply_draft();
        let Some((hwnd, wtitle)) = autotype::window_below_ours() else {
            self.toast("找不到目标窗口：请先打开要登录的程序或网页，再回到 OnePass 点击「自动输入」");
            return;
        };
        let Some(eff) = self
            .open
            .as_ref()
            .and_then(|open| kdbx::effective_scheme(&open.db, id))
        else {
            self.toast("找不到当前条目");
            return;
        };
        if let Some(err) = &eff.error {
            self.toast(format!("无法执行自动输入：{err}"));
            return;
        }
        let title = match &self.open {
            Some(open) => kdbx::entry_fields(&open.db, id)
                .map(|f| f.title)
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| "未命名条目".to_string()),
            None => "未命名条目".to_string(),
        };
        self.run_autotype_for(ctx, id, hwnd, &eff, &wtitle, &title, true);
    }

    // ================= 数据操作 =================

    fn refresh_rows(&mut self) {
        self.need_refresh = false;
        if let Some(open) = &self.open {
            let (rows, groups) = kdbx::collect_rows(&open.db);
            self.rows = rows;
            self.groups = groups;
        } else {
            self.rows.clear();
            self.groups.clear();
        }
        if let Some(sel) = self.selected {
            if !self.rows.iter().any(|r| r.id == sel) {
                self.selected = None;
                self.draft.clear_secrets();
                self.draft = EntryFields::default();
            }
        }
        if let Some(g) = self.filter_group {
            if !self.groups.iter().any(|x| x.id == g) {
                self.filter_group = None;
            }
        }
    }

    fn select_entry(&mut self, id: EntryId) {
        if self.selected == Some(id) {
            return;
        }
        self.selected = Some(id);
        self.show_pw = false;
        self.show_totp = false;
        self.draft_group = self
            .rows
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.group_id)
            .unwrap_or_else(|| self.groups.first().map(|g| g.id).unwrap_or_else(GroupId::new));
        self.draft = match &self.open {
            Some(open) => kdbx::entry_fields(&open.db, id).unwrap_or_default(),
            None => EntryFields::default(),
        };
        self.last_activity = Instant::now();
    }

    fn apply_draft(&mut self) {
        let Some(id) = self.selected else { return };
        let Some(open) = &mut self.open else { return };
        if kdbx::update_entry(&mut open.db, id, &self.draft) {
            open.dirty = true;
            self.need_refresh = true;
        }
    }

    fn new_entry(&mut self) {
        if self.open.is_none() {
            return;
        }
        let group = self
            .filter_group
            .unwrap_or_else(|| self.open.as_ref().unwrap().db.root().id());
        let fields = EntryFields {
            title: "新建条目".to_string(),
            ..Default::default()
        };
        let new_id = {
            let Some(open) = &mut self.open else { return };
            match kdbx::add_entry(&mut open.db, group, &fields) {
                Some(id) => {
                    open.dirty = true;
                    Some(id)
                }
                None => None,
            }
        };
        if let Some(id) = new_id {
            self.refresh_rows();
            self.selected = None;
            self.select_entry(id);
            self.focus_title = true;
            self.toast(format!("已新建条目，编辑后按 {} 保存到文件", save_key()));
        }
    }

    fn delete_selected(&mut self, id: EntryId) {
        let Some(open) = &mut self.open else { return };
        if kdbx::move_entry_to_recycle_bin(&mut open.db, id) {
            open.dirty = true;
            self.selected = None;
            self.draft.clear_secrets();
            self.draft = EntryFields::default();
            self.show_pw = false;
            self.refresh_rows();
            self.toast(format!("已移到回收站，按 {} 写入数据库文件", save_key()));
        } else {
            self.toast("移到回收站失败");
        }
    }

    fn move_selected(&mut self, gid: GroupId) {
        let Some(id) = self.selected else { return };
        let Some(open) = &mut self.open else { return };
        if open.db.group(gid).is_none() {
            return;
        }
        if kdbx::move_entry(&mut open.db, id, gid) {
            open.dirty = true;
            self.draft_group = gid;
            self.refresh_rows();
            self.toast("已移动到新分组");
        }
    }

    /// 把当前内存数据库原子写回磁盘（不触发自动上传）；返回需要额外提示的信息
    fn persist_open(&mut self) -> Result<Option<String>, String> {
        let Some(open) = &mut self.open else {
            return Err("请先解锁一个数据库".to_string());
        };
        let was_legacy = !matches!(
            open.db.config.version,
            keepass::DatabaseVersion::KDB4(_)
        );
        kdbx::save_database(
            &mut open.db,
            &open.path,
            &open.password,
            open.keyfile.as_deref(),
        )?;
        open.dirty = false;
        Ok(if was_legacy {
            Some(
                "已保存（原 KDBX 3.1 数据库已升级为 KDBX 4.1，旧文件备份在同名 .bak）"
                    .to_string(),
            )
        } else {
            None
        })
    }

    fn save_current(&mut self) -> bool {
        self.save_current_ex(false)
    }

    /// 保存当前数据库；`force` 用于「另存为」——即使没有未保存修改也要写入新路径。
    ///
    /// 没有未保存修改时直接跳过：不重写文件（KDBX 每次加密随机盐不同，会得到全新字节），
    /// 也不触发「保存后自动上传」，否则连按保存键会不断制造重复的云端版本。
    fn save_current_ex(&mut self, force: bool) -> bool {
        if self.open.is_none() {
            self.toast("请先解锁一个数据库");
            return false;
        }
        if !should_write_on_save(self.open.as_ref().is_some_and(|o| o.dirty), force) {
            self.toast("没有需要保存的更改");
            return false;
        }
        let msg = match self.persist_open() {
            Ok(extra) => extra.unwrap_or_else(|| "已保存".to_string()),
            Err(e) => {
                self.toast(format!("保存失败：{e}"));
                return false;
            }
        };
        self.toast(msg);
        // 这次保存确实写入了变化：若已绑定云端库且开启了自动同步，则上传新版本
        if self.config.sync.enabled && self.config.sync.auto_sync_on_save {
            let path = self.open.as_ref().map(|o| o.path.clone());
            if let Some(p) = path {
                let key = path_key(&p);
                if self.config.sync.vault_bindings.contains_key(&key) {
                    self.sync_upload_revision();
                }
            }
        }
        true
    }

    /// 上传 / 拉取合并之前，把草稿里尚未保存到文件的修改先落盘
    ///
    /// 同步读写的是磁盘上的 KDBX 文件：若不先落盘，用户刚改的条目不会进入上传内容，
    /// 表面上就像「改了但没同步」。
    fn flush_dirty_before_sync(&mut self, action: &str) -> bool {
        if !self.open.as_ref().is_some_and(|o| o.dirty) {
            return true;
        }
        match self.persist_open() {
            Ok(_) => true,
            Err(e) => {
                let msg = format!("保存本地未保存的修改失败，已取消{action}：{e}");
                self.toast(msg.clone());
                self.sync_error = Some(msg);
                false
            }
        }
    }

    fn save_as(&mut self) {
        let Some(open) = &self.open else { return };
        let default_name = open
            .path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "passwords.kdbx".to_string());
        let start_dir = open.path.parent().map(|p| p.to_path_buf());
        let mut dialog = rfd::FileDialog::new()
            .set_title("另存数据库为")
            .add_filter("KeePass 数据库 (*.kdbx)", &["kdbx"])
            .set_file_name(&default_name);
        if let Some(dir) = start_dir {
            dialog = dialog.set_directory(dir);
        }
        let Some(mut path) = dialog.save_file() else {
            return;
        };
        if path.extension().is_none() {
            path.set_extension("kdbx");
        }
        if let Some(open) = &mut self.open {
            open.path = path.clone();
        }
        if self.save_current_ex(true) {
            let ps = path.to_string_lossy().to_string();
            self.login_path = ps.clone();
            self.config.push_recent(&ps);
            let _ = self.config.save();
        }
    }

    fn copy_text(&mut self, text: &str, what: &str) {
        match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(text.to_string())) {
            Ok(()) => {
                let secs = self.config.clipboard_clear_seconds;
                if secs > 0 && !text.is_empty() {
                    self.clipboard_marker = text.to_string();
                    self.clipboard_deadline = Some(Instant::now() + Duration::from_secs(secs));
                    self.toast(format!("已复制{what}，{secs} 秒后自动清空剪贴板"));
                } else {
                    self.toast(format!("已复制{what}"));
                }
            }
            Err(e) => self.toast(format!("复制失败：{e}")),
        }
    }

    fn open_url(&mut self, url: &str) {
        let u = url.trim();
        if u.is_empty() {
            return;
        }
        let Some(info) = urlmatch::parse(u) else {
            self.toast("网址格式无法识别：请填写 http(s):// 地址或形如 example.com 的域名");
            return;
        };
        let target = match info.scheme.as_str() {
            "http" | "https" => info.raw.clone(),
            _ => format!("https://{}", info.raw),
        };
        let (cmd, args) = open_url_command(&target);
        if let Err(e) = std::process::Command::new(cmd).args(&args).spawn() {
            self.toast(format!("无法调用系统浏览器：{e}"));
            return;
        }
        self.last_activity = Instant::now();
    }

    fn open_db_folder(&mut self) {
        if let Some(open) = &self.open {
            let p = open.path.clone();
            // 在系统文件管理器中定位当前数据库文件。各平台命令不同：
            //   Windows：explorer /select,<path>   macOS：open -R <path>   Linux：xdg-open <dir>
            #[cfg(windows)]
            let _ = std::process::Command::new("explorer")
                .arg(format!("/select,{}", p.display()))
                .spawn();

            #[cfg(target_os = "macos")]
            let _ = std::process::Command::new("open")
                .arg("-R")
                .arg(&p)
                .spawn();

            #[cfg(all(unix, not(target_os = "macos")))]
            {
                // xdg-open 只接受目录，定位到所在文件夹
                if let Some(dir) = p.parent() {
                    let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
                }
            }
        }
    }

    // ================= 解锁 / 锁定 / 新建数据库 =================

    fn do_unlock(&mut self) {
        self.login_notice = None;
        let path_str = self
            .login_path
            .trim()
            .trim_matches('"')
            .trim()
            .to_string();
        if path_str.is_empty() {
            self.login_error = Some("请先选择数据库文件（.kdbx）。".to_string());
            return;
        }
        let path = PathBuf::from(&path_str);
        if !path.exists() {
            self.login_error = Some(format!("找不到文件：{}", path.display()));
            return;
        }
        if self.login_password.is_empty() && self.login_keyfile.is_none() {
            self.login_error = Some("请输入主密码，或选择一个密钥文件。".to_string());
            return;
        }
        let kf = self.login_keyfile.clone();
        match kdbx::open_database(&path, &self.login_password, kf.as_deref()) {
            Ok(db) => {
                self.login_error = None;
                let pw = std::mem::take(&mut self.login_password);
                self.login_show_pw = false;
                self.enter_unlocked(path, pw, kf, db);
            }
            Err(e) => {
                self.login_error = Some(e);
            }
        }
    }

    fn enter_unlocked(
        &mut self,
        path: PathBuf,
        password: String,
        keyfile: Option<PathBuf>,
        db: Database,
    ) {
        self.open = Some(OpenDb {
            db,
            path: path.clone(),
            password: Zeroizing::new(password),
            keyfile,
            dirty: false,
        });
        self.mode = Mode::Unlocked;
        self.login_error = None;
        self.login_password.zeroize();
        self.login_password.clear();
        self.selected = None;
        self.draft.clear_secrets();
        self.draft = EntryFields::default();
        self.search.clear();
        self.filter_group = None;
        self.show_pw = false;
        self.more_open = false;
        self.last_activity = Instant::now();
        self.refresh_rows();
        // 解锁后自动检查一次云端：版本比本地基线新则自动拉取并合并，无需手动点「拉取并合并」
        self.auto_pull_checked = false;
        if self.config.sync.enabled && self.sync.is_some() {
            let key = path_key(&path);
            if self.config.sync.vault_bindings.contains_key(&key) {
                self.sync_fetch_vaults();
            }
        }
        let ps = path.to_string_lossy().to_string();
        self.login_path = ps.clone();
        self.config.push_recent(&ps);
        let _ = self.config.save();
    }

    fn lock(&mut self) {
        // 锁定前先请求停止正在进行的自动输入（后台线程会在当前按键后收尾）
        autotype::request_stop();
        // 丢弃 OpenDb：Zeroizing 主密码与 keepass 的 SecretBox 在 drop 时擦除内存
        drop(self.open.take());
        self.mode = Mode::Locked;
        self.login_notice = None;
        self.selected = None;
        self.confirm_delete = None;
        self.confirm_delete_group = None;
        self.group_edit = None;
        self.at_pick = None;
        self.at_confirm = None;
        self.scheme_editor = None;
        self.restore_confirm = None;
        self.show_scheme_help = false;
        self.at_progress = None;
        self.at_report = None;
        self.at_confirm_after_edit = None;
        self.show_change_key = false;
        self.ck_password.zeroize();
        self.ck_password.clear();
        self.ck_confirm.zeroize();
        self.ck_confirm.clear();
        self.ck_keyfile = None;
        self.ck_error = None;
        self.show_generator = false;
        self.show_settings = false;
        self.show_update = false;
        self.more_open = false;
        self.show_pw = false;
        self.filter_group = None;
        self.search.clear();
        self.draft.clear_secrets();
        self.draft = EntryFields::default();
        self.rows.clear();
        self.groups.clear();
        self.need_refresh = false;
        self.login_password.zeroize();
        self.login_password.clear();
        self.login_error = None;
        self.login_show_pw = false;
        self.login_focus = true;
        self.gen_result.zeroize();
        self.gen_result.clear();
        self.last_activity = Instant::now();
    }

    fn begin_new_db(&mut self) {
        self.new_path = default_new_db_path();
        self.new_password.zeroize();
        self.new_password.clear();
        self.new_confirm.zeroize();
        self.new_confirm.clear();
        self.new_keyfile = None;
        self.new_kf_format = KeyfileFormat::XmlV2;
        self.new_error = None;
        self.new_info = None;
        self.new_show_pw = false;
        self.login_error = None;
        self.login_notice = None;
        self.mode = Mode::NewDb;
    }

    fn create_database(&mut self) {
        let raw = self.new_path.trim().trim_matches('"').trim().to_string();
        if raw.is_empty() {
            self.new_error = Some("请选择数据库保存位置。".to_string());
            return;
        }
        let mut path = PathBuf::from(&raw);
        if path.extension().is_none() {
            path.set_extension("kdbx");
        }
        if path.exists() {
            self.new_error = Some("该文件已存在，请换一个文件名（避免覆盖已有密码库）。".to_string());
            return;
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    self.new_error = Some(format!("无法创建目标文件夹：{e}"));
                    return;
                }
            }
        }
        let kf = self.new_keyfile.clone();
        let pw_empty = self.new_password.is_empty();
        if pw_empty && kf.is_none() {
            self.new_error = Some(
                "请设置主密码，或生成 / 选择一个密钥文件；也可以两者同时使用（纯密钥模式：主密码留空）。"
                    .to_string(),
            );
            return;
        }
        if !pw_empty && self.new_password.chars().count() < 8 {
            self.new_error = Some("主密码至少需要 8 个字符（纯密钥模式可留空）。".to_string());
            return;
        }
        if !pw_empty && self.new_password != self.new_confirm {
            self.new_error = Some("两次输入的主密码不一致。".to_string());
            return;
        }
        if let Some(k) = &kf {
            if !k.exists() {
                self.new_error = Some(format!("找不到密钥文件：{}", k.display()));
                return;
            }
            if k == &path {
                self.new_error = Some("密钥文件不能与数据库文件是同一个文件。".to_string());
                return;
            }
        }
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "OnePass".to_string());
        let mut db = kdbx::new_database(&name);
        match kdbx::save_database(&mut db, &path, &self.new_password, kf.as_deref()) {
            Ok(()) => {
                let pw = std::mem::take(&mut self.new_password);
                self.new_confirm.zeroize();
                self.new_confirm.clear();
                self.new_error = None;
                self.new_info = None;
                self.new_keyfile = None;
                let used_kf = kf.is_some();
                self.enter_unlocked(path, pw, kf, db);
                if used_kf {
                    self.toast("数据库已创建（主密钥 = 主密码 + 密钥文件），请妥善备份密钥文件");
                } else {
                    self.toast("数据库已创建，开始添加你的第一条密码吧");
                }
            }
            Err(e) => {
                self.new_error = Some(format!("创建失败：{e}"));
            }
        }
    }

    fn open_generator(&mut self) {
        self.gen_opts = self.config.gen_opts.clone();
        self.gen_result = passgen::generate(&self.gen_opts);
        self.more_open = false;
        self.show_generator = true;
    }

    fn open_change_key(&mut self) {
        self.ck_password.zeroize();
        self.ck_password.clear();
        self.ck_confirm.zeroize();
        self.ck_confirm.clear();
        self.ck_keyfile = self.open.as_ref().and_then(|o| o.keyfile.clone());
        self.ck_error = None;
        self.ck_show_pw = false;
        self.ck_focus = true;
        self.more_open = false;
        self.show_change_key = true;
    }

    fn apply_change_key(&mut self) {
        let pw_empty = self.ck_password.is_empty();
        if pw_empty && self.ck_keyfile.is_none() {
            self.ck_error = Some("请设置新主密码，或保留 / 生成一个密钥文件（两者至少其一）。".to_string());
            return;
        }
        if !pw_empty && self.ck_password.chars().count() < 8 {
            self.ck_error = Some("新主密码至少需要 8 个字符（纯密钥模式可留空）。".to_string());
            return;
        }
        if !pw_empty && self.ck_password != self.ck_confirm {
            self.ck_error = Some("两次输入的新主密码不一致。".to_string());
            return;
        }
        let kf = self.ck_keyfile.clone();
        if let Some(k) = &kf {
            if !k.exists() {
                self.ck_error = Some(format!("找不到密钥文件：{}", k.display()));
                return;
            }
        }
        let new_pw = self.ck_password.clone();
        let result = {
            let Some(open) = &mut self.open else { return };
            if let Some(k) = &kf {
                if k == &open.path {
                    self.ck_error = Some("密钥文件不能与数据库文件是同一个文件。".to_string());
                    return;
                }
            }
            kdbx::save_database(&mut open.db, &open.path, &new_pw, kf.as_deref())
        };
        match result {
            Ok(()) => {
                if let Some(open) = &mut self.open {
                    open.password = Zeroizing::new(new_pw);
                    open.keyfile = kf;
                    open.dirty = false;
                }
                self.ck_password.zeroize();
                self.ck_password.clear();
                self.ck_confirm.zeroize();
                self.ck_confirm.clear();
                self.ck_error = None;
                self.show_change_key = false;
                self.toast("主密钥已更新，并已用新密钥重新加密数据库文件（旧文件备份为 .bak）");
            }
            Err(e) => {
                self.ck_error = Some(format!("保存失败：{e}"));
            }
        }
    }

    // ================= 分组操作 =================

    fn commit_group_edit(&mut self) {
        let Some(edit) = self.group_edit.take() else {
            return;
        };
        let name = edit.name.trim().to_string();
        if name.is_empty() {
            self.group_edit = Some(GroupEdit {
                error: Some("分组名不能为空。".to_string()),
                ..edit
            });
            return;
        }
        let mut ok = false;
        let mut focus_gid: Option<GroupId> = None;
        match &edit.kind {
            GroupEditKind::NewTop => {
                if let Some(open) = &mut self.open {
                    let root = open.db.root().id();
                    if let Some(id) = kdbx::add_group(&mut open.db, root, &name) {
                        open.dirty = true;
                        ok = true;
                        focus_gid = Some(id);
                        self.collapsed.remove(&root);
                    }
                }
            }
            GroupEditKind::NewChild(parent, _) => {
                if let Some(open) = &mut self.open {
                    if let Some(id) = kdbx::add_group(&mut open.db, *parent, &name) {
                        open.dirty = true;
                        ok = true;
                        focus_gid = Some(id);
                        self.collapsed.remove(parent);
                    }
                }
            }
            GroupEditKind::Rename(id, _) => {
                if let Some(open) = &mut self.open {
                    if kdbx::rename_group(&mut open.db, *id, &name) {
                        open.dirty = true;
                        ok = true;
                    }
                }
            }
        }
        if ok {
            self.refresh_rows();
            if let Some(gid) = focus_gid {
                self.filter_group = Some(gid);
            }
            self.toast(format!("分组已更新，按 {} 写入数据库文件", save_key()));
        } else {
            self.group_edit = Some(GroupEdit {
                error: Some("分组操作失败（分组不存在或名称无效）。".to_string()),
                ..edit
            });
        }
    }

    fn delete_group_now(&mut self, gid: GroupId) {
        let Some(open) = &mut self.open else { return };
        if kdbx::delete_group(&mut open.db, gid) {
            open.dirty = true;
            if self.filter_group == Some(gid) {
                self.filter_group = None;
            }
            self.selected = None;
            self.draft.clear_secrets();
            self.draft = EntryFields::default();
            self.refresh_rows();
            self.toast(format!("分组已删除，按 {} 写入数据库文件", save_key()));
        } else {
            self.toast("无法删除该分组");
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if self.mode != Mode::Unlocked || self.hidden || self.modal_open() {
            return;
        }
        let (save, new_entry, lock, search, gen_pass) = ctx.input(|i| {
            let m = i.modifiers.command;
            (
                m && i.key_pressed(egui::Key::S),
                m && i.key_pressed(egui::Key::N),
                m && i.key_pressed(egui::Key::L),
                m && i.key_pressed(egui::Key::F),
                m && i.key_pressed(egui::Key::G),
            )
        });
        if save {
            self.save_current();
        }
        if new_entry {
            self.new_entry();
        }
        if search {
            self.focus_search = true;
        }
        if gen_pass {
            self.open_generator();
        }
        if lock {
            self.lock();
            self.toast("数据库已锁定");
        }
    }
}

/// 工具栏右侧控件区域（宽 236）：非 macOS 时右端让出右上角窗口控制按钮的宽度，
/// 避免「新建条目 / 锁定 / 设置 / ⋯」被最小化 / 最大化 / 关闭按钮盖住。
fn toolbar_right_rect(rect: Rect) -> Rect {
    const RIGHT_W: f32 = 236.0;
    let inset = if cfg!(target_os = "macos") {
        0.0
    } else {
        theme::CAPTION_BAR_W
    };
    Rect::from_min_max(
        pos2(rect.right() - inset - RIGHT_W, rect.top()),
        pos2(rect.right() - inset, rect.bottom()),
    )
}

enum ToolbarMenuAct {
    Sync,
    Generator,
    ChangeKey,
    SaveAs,
    Folder,
    Hide,
}

impl OnePassApp {
    // ================= 绘制：根 =================

    fn draw(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        theme::sync_system_theme(&ctx);
        self.handle_shortcuts(&ctx);

        let mut win_action = WindowAction::None;
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ui, |ui| {
                let full = ui.max_rect();
                theme::paint_backdrop(ui.painter(), full);
                // 顶部标题栏拖拽区（稍后注册的控件会优先于它获得点击）
                let drag_rect = Rect::from_min_size(full.min, vec2(full.width(), TOOLBAR_H));
                theme::drag_region(ui, drag_rect, self.maximized);

                match self.mode {
                    Mode::Locked => self.ui_locked(ui, full),
                    Mode::NewDb => self.ui_new_db(ui, full),
                    Mode::Unlocked => self.ui_workspace(ui, full),
                }
                // 窗口控制按钮最后注册交互，确保优先响应（macOS 使用系统原生标题栏按钮，不重复绘制）
                if !cfg!(target_os = "macos") {
                    win_action = theme::window_controls(
                        ui,
                        pos2(full.right(), full.top()),
                        TOOLBAR_H,
                        self.maximized,
                    );
                }
            });
        if win_action != WindowAction::None {
            self.on_window_action(&ctx, win_action);
        }

        // 弹窗（后绘制的在上层）
        if self.confirm_delete.is_some() {
            self.ui_confirm_delete(&ctx);
        }
        if self.confirm_delete_group.is_some() {
            self.ui_confirm_delete_group(&ctx);
        }
        if self.group_edit.is_some() {
            self.ui_group_edit(&ctx);
        }
        if self.show_change_key {
            self.ui_change_key(&ctx);
        }
        if self.show_settings {
            self.ui_settings(&ctx);
        }
        if self.show_generator {
            self.ui_generator(&ctx);
        }
        if self.at_pick.is_some() {
            self.ui_autotype_pick(&ctx);
        }
        if self.at_confirm.is_some() {
            self.ui_autotype_confirm(&ctx);
        }
        // 自动输入方案：编辑器（可从条目卡片 / 分组菜单 / 设置 / 确认弹窗打开），
        // 恢复跟随确认与帮助依次盖在其上。上层弹窗打开时不渲染下层编辑器：
        // 否则 Esc 会被两层同时读到（恢复确认取消的同时编辑器也被关掉）。
        if self.scheme_editor.is_some()
            && self.restore_confirm.is_none()
            && !self.show_scheme_help
        {
            self.ui_scheme_editor(&ctx);
        }
        if self.restore_confirm.is_some() {
            self.ui_restore_confirm(&ctx);
        }
        if self.show_scheme_help {
            self.ui_scheme_help(&ctx);
        }
        if self.sync_dialog.is_some() {
            self.ui_sync_dialog(&ctx);
        }
        if self.show_update {
            self.ui_update_dialog(&ctx);
        }
        self.ui_toast(&ctx);
    }

    // ================= 绘制：锁定界面 =================

    fn ui_locked(&mut self, ui: &mut Ui, full: Rect) {
        let card_w = 400.0_f32;
        let x = (full.center().x - card_w / 2.0).max(full.left() + 16.0);
        let col = Rect::from_min_size(
            pos2(x, full.top() + 62.0),
            vec2(card_w, (full.height() - 70.0).max(60.0)),
        );
        let mut submit = false;
        let mut browse = false;
        let mut pick_kf = false;
        let mut clear_kf = false;
        let mut use_recent: Option<String> = None;
        let mut go_new = false;
        let mut go_sync = false;
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(col)
                .layout(Layout::top_down(Align::Center)),
            |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("locked_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(card_w);
                        ui.vertical_centered(|ui| {
                            if let Some(tex) = &self.app_icon {
                                ui.add(egui::Image::from_texture(egui::load::SizedTexture::new(
                                    tex.id(),
                                    vec2(62.0, 62.0),
                                )));
                            }
                            ui.add_space(6.0);
                            ui.label(RichText::new("OnePass").font(theme::bold(26.0)).color(theme::text()));
                            ui.add_space(1.0);
                            ui.label(
                                RichText::new("兼容 KeePass / MacPass 的密码管理器")
                                    .font(theme::regular(12.5))
                                    .color(theme::text2()),
                            );
                        });
                        ui.add_space(16.0);

                        theme::card_frame().show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                let fw = ui.available_width();
                                ui.label(
                                    RichText::new("数据库文件")
                                        .font(theme::medium(11.5))
                                        .color(theme::text2()),
                                );
                                ui.add_space(3.0);
                                ui.horizontal(|ui| {
                                    theme::input(
                                        ui,
                                        Id::new("login_path"),
                                        &mut self.login_path,
                                        "选择或输入 .kdbx 文件路径",
                                        (fw - 78.0).max(80.0),
                                        false,
                                        true,
                                    );
                                    if theme::btn(ui, "浏览…", BtnKind::Secondary).clicked() {
                                        browse = true;
                                    }
                                });
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new("主密码")
                                        .font(theme::medium(11.5))
                                        .color(theme::text2()),
                                );
                                ui.add_space(3.0);
                                ui.horizontal(|ui| {
                                    theme::input(
                                        ui,
                                        Id::new("login_pw"),
                                        &mut self.login_password,
                                        "纯密钥文件解锁时可留空",
                                        (fw - 40.0).max(80.0),
                                        !self.login_show_pw,
                                        true,
                                    );
                                    let eye = if self.login_show_pw {
                                        Icon::EyeOff
                                    } else {
                                        Icon::Eye
                                    };
                                    if theme::icon_btn(
                                        ui,
                                        eye,
                                        30.0,
                                        if self.login_show_pw { "隐藏密码" } else { "显示密码" },
                                        true,
                                    )
                                    .clicked()
                                    {
                                        self.login_show_pw = !self.login_show_pw;
                                    }
                                });
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new("密钥文件（可选）")
                                        .font(theme::medium(11.5))
                                        .color(theme::text2()),
                                );
                                ui.add_space(3.0);
                                if let Some(kf) = self.login_keyfile.clone() {
                                    let name = kf
                                        .file_name()
                                        .map(|s| s.to_string_lossy().to_string())
                                        .unwrap_or_else(|| kf.display().to_string());
                                    let tip = kf.to_string_lossy().to_string();
                                    soft_file_row(
                                        ui,
                                        Icon::Key,
                                        &truncate(&name, 26),
                                        Some(&tip),
                                        &mut clear_kf,
                                    );
                                } else if theme::btn_ex(
                                    ui,
                                    "选择密钥文件…",
                                    BtnKind::Secondary,
                                    None,
                                    Some(Icon::Key),
                                    true,
                                )
                                .clicked()
                                {
                                    pick_kf = true;
                                }
                                if let Some(err) = &self.login_error {
                                    ui.add_space(10.0);
                                    theme::error_banner(ui, err);
                                }
                                if let Some(msg) = &self.login_notice {
                                    ui.add_space(10.0);
                                    theme::info_banner(ui, msg);
                                }
                                ui.add_space(14.0);
                                let r = theme::btn_ex(
                                    ui,
                                    "解锁",
                                    BtnKind::Primary,
                                    Some(fw),
                                    Some(Icon::Unlock),
                                    true,
                                );
                                if r.clicked() {
                                    submit = true;
                                }
                                if self.login_focus {
                                    r.request_focus();
                                    self.login_focus = false;
                                }
                            });
                        });
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("还没有数据库？")
                                    .font(theme::regular(12.0))
                                    .color(theme::text2()),
                            );
                            if theme::btn(ui, "新建数据库…", BtnKind::Link).clicked() {
                                go_new = true;
                            }
                        });
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("已在其他设备同步？")
                                    .font(theme::regular(12.0))
                                    .color(theme::text2()),
                            );
                            if theme::btn(ui, "从同步服务器获取…", BtnKind::Link).clicked() {
                                go_sync = true;
                            }
                        });
                        if !self.config.recent_files.is_empty() {
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new("最近使用")
                                    .font(theme::semibold(11.0))
                                    .color(theme::text3()),
                            );
                            ui.add_space(4.0);
                            let recents = self.config.recent_files.clone();
                            for p in recents.iter().take(4) {
                                let name = Path::new(p)
                                    .file_name()
                                    .map(|s| s.to_string_lossy().to_string())
                                    .unwrap_or_else(|| p.clone());
                                let dir = Path::new(p)
                                    .parent()
                                    .map(|d| d.to_string_lossy().to_string())
                                    .unwrap_or_default();
                                if recent_row(ui, &name, &dir, card_w).clicked() {
                                    use_recent = Some(p.clone());
                                }
                                ui.add_space(2.0);
                            }
                        }
                        ui.add_space(10.0);
                    });
            },
        );

        if self.mode != Mode::Locked {
            return;
        }
        if browse {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("打开 KeePass 数据库")
                .add_filter("KeePass 数据库 (*.kdbx)", &["kdbx", "key"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                self.login_path = p.to_string_lossy().to_string();
                self.login_error = None;
                self.login_notice = None;
            }
        } else if pick_kf {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("选择密钥文件")
                .add_filter("密钥文件", &["key", "keyx", "txt"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                self.login_keyfile = Some(p);
                self.login_error = None;
                self.login_notice = None;
            }
        } else if clear_kf {
            self.login_keyfile = None;
            self.login_notice = None;
        } else if let Some(p) = use_recent {
            self.login_path = p;
            self.login_error = None;
            self.login_notice = None;
            self.login_keyfile = None;
            self.login_password.zeroize();
            self.login_password.clear();
        } else if go_new {
            self.begin_new_db();
        } else if go_sync {
            self.open_login_sync_dialog();
        } else if !self.modal_open() && (submit || self.enter_pressed) {
            self.do_unlock();
        }
    }

    // ================= 绘制：新建数据库 =================

    fn ui_new_db(&mut self, ui: &mut Ui, full: Rect) {
        let card_w = 460.0_f32;
        let x = (full.center().x - card_w / 2.0).max(full.left() + 16.0);
        let col = Rect::from_min_size(
            pos2(x, full.top() + 40.0),
            vec2(card_w, (full.height() - 52.0).max(40.0)),
        );
        let mut submit = false;
        let mut back = false;
        let mut browse = false;
        let mut gen_kf = false;
        let mut pick_kf = false;
        let mut remove_kf = false;
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(col)
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("newdb_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new("新建数据库").font(theme::bold(22.0)).color(theme::text()));
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new("以 KDBX 4.1（AES-256 + Argon2id）保存，KeePass / KeePassXC / MacPass 均可直接打开")
                                .font(theme::regular(12.0))
                                .color(theme::text2()),
                        );
                        ui.add_space(14.0);
                        theme::card_frame().show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                let fw = ui.available_width();
                                ui.label(
                                    RichText::new("保存位置")
                                        .font(theme::medium(11.5))
                                        .color(theme::text2()),
                                );
                                ui.add_space(3.0);
                                ui.horizontal(|ui| {
                                    theme::input(
                                        ui,
                                        Id::new("new_path"),
                                        &mut self.new_path,
                                        "例如：D:\\密码\\passwords.kdbx",
                                        (fw - 78.0).max(80.0),
                                        false,
                                        true,
                                    );
                                    if theme::btn(ui, "浏览…", BtnKind::Secondary).clicked() {
                                        browse = true;
                                    }
                                });
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new("主密码")
                                        .font(theme::medium(11.5))
                                        .color(theme::text2()),
                                );
                                ui.add_space(3.0);
                                ui.horizontal(|ui| {
                                    theme::input(
                                        ui,
                                        Id::new("new_pw"),
                                        &mut self.new_password,
                                        "至少 8 个字符；纯密钥模式可留空",
                                        (fw - 40.0).max(80.0),
                                        !self.new_show_pw,
                                        true,
                                    );
                                    let eye = if self.new_show_pw {
                                        Icon::EyeOff
                                    } else {
                                        Icon::Eye
                                    };
                                    if theme::icon_btn(
                                        ui,
                                        eye,
                                        30.0,
                                        if self.new_show_pw { "隐藏密码" } else { "显示密码" },
                                        true,
                                    )
                                    .clicked()
                                    {
                                        self.new_show_pw = !self.new_show_pw;
                                    }
                                });
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new("确认主密码")
                                        .font(theme::medium(11.5))
                                        .color(theme::text2()),
                                );
                                ui.add_space(3.0);
                                theme::input(
                                    ui,
                                    Id::new("new_pw2"),
                                    &mut self.new_confirm,
                                    "再次输入主密码",
                                    (fw - 4.0).max(80.0),
                                    !self.new_show_pw,
                                    true,
                                );
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new("密钥文件（可选）")
                                        .font(theme::medium(11.5))
                                        .color(theme::text2()),
                                );
                                ui.add_space(3.0);
                                if let Some(kf) = self.new_keyfile.clone() {
                                    let name = kf
                                        .file_name()
                                        .map(|s| s.to_string_lossy().to_string())
                                        .unwrap_or_else(|| kf.display().to_string());
                                    let tip = kf.to_string_lossy().to_string();
                                    soft_file_row(
                                        ui,
                                        Icon::Key,
                                        &truncate(&name, 32),
                                        Some(&tip),
                                        &mut remove_kf,
                                    );
                                    ui.add_space(5.0);
                                    ui.label(
                                        RichText::new("请把密钥文件另存到安全位置：纯密钥模式下丢失它将无法再解锁数据库。")
                                            .font(theme::regular(11.0))
                                            .color(theme::text3()),
                                    );
                                } else {
                                    ui.horizontal(|ui| {
                                        if theme::btn_ex(
                                            ui,
                                            "生成密钥文件",
                                            BtnKind::Secondary,
                                            None,
                                            Some(Icon::Key),
                                            true,
                                        )
                                        .clicked()
                                        {
                                            gen_kf = true;
                                        }
                                        if theme::btn(ui, "选择已有文件…", BtnKind::Secondary).clicked()
                                        {
                                            pick_kf = true;
                                        }
                                    });
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new("新生成密钥文件的格式")
                                            .font(theme::regular(11.0))
                                            .color(theme::text3()),
                                    );
                                    ui.add_space(2.0);
                                    let mut fmt = self.new_kf_format;
                                    egui::ComboBox::from_id_salt("new_kf_fmt")
                                        .width((fw - 4.0).min(320.0))
                                        .selected_text(
                                            RichText::new(fmt.label())
                                                .font(theme::regular(12.5))
                                                .color(theme::text()),
                                        )
                                        .show_ui(ui, |ui| {
                                            for f in KeyfileFormat::ALL {
                                                if ui.selectable_label(fmt == f, f.label()).clicked() {
                                                    fmt = f;
                                                }
                                            }
                                        });
                                    self.new_kf_format = fmt;
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new("纯密钥模式：主密码留空，只使用密钥文件解锁；也可以同时使用主密码 + 密钥文件。")
                                            .font(theme::regular(11.0))
                                            .color(theme::text3()),
                                    );
                                }
                                if let Some(err) = &self.new_error {
                                    ui.add_space(10.0);
                                    theme::error_banner(ui, err);
                                }
                                if let Some(info) = &self.new_info {
                                    ui.add_space(10.0);
                                    theme::info_banner(ui, info);
                                }
                                ui.add_space(14.0);
                                ui.horizontal(|ui| {
                                    let w = (fw - 92.0).max(120.0);
                                    if theme::btn_ex(
                                        ui,
                                        "创建并解锁",
                                        BtnKind::Primary,
                                        Some(w),
                                        Some(Icon::Shield),
                                        true,
                                    )
                                    .clicked()
                                    {
                                        submit = true;
                                    }
                                    if theme::btn(ui, "返回", BtnKind::Secondary).clicked() {
                                        back = true;
                                    }
                                });
                            });
                        });
                        ui.add_space(12.0);
                    });
            },
        );

        if self.mode != Mode::NewDb {
            return;
        }
        if back {
            self.back_to_login();
        } else if browse {
            let start = Path::new(self.new_path.trim())
                .parent()
                .filter(|p| !p.as_os_str().is_empty() && p.exists())
                .map(|p| p.to_path_buf());
            let mut dlg = rfd::FileDialog::new()
                .set_title("选择数据库保存位置")
                .add_filter("KeePass 数据库 (*.kdbx)", &["kdbx"])
                .set_file_name("passwords.kdbx");
            if let Some(d) = start {
                dlg = dlg.set_directory(d);
            }
            if let Some(mut p) = dlg.save_file() {
                if p.extension().is_none() {
                    p.set_extension("kdbx");
                }
                self.new_path = p.to_string_lossy().to_string();
                self.new_error = None;
            }
        } else if gen_kf {
            self.generate_new_db_keyfile();
        } else if pick_kf {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("选择已有密钥文件")
                .add_filter("密钥文件", &["key", "keyx", "txt"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                self.new_keyfile = Some(p);
                self.new_error = None;
                self.new_info = None;
            }
        } else if remove_kf {
            self.new_keyfile = None;
            self.new_info = None;
        } else if submit || self.enter_pressed {
            self.create_database();
        }
    }

    fn back_to_login(&mut self) {
        self.mode = Mode::Locked;
        self.new_password.zeroize();
        self.new_password.clear();
        self.new_confirm.zeroize();
        self.new_confirm.clear();
        self.new_keyfile = None;
        self.new_error = None;
        self.new_info = None;
        self.login_error = None;
    }

    fn generate_new_db_keyfile(&mut self) {
        let fmt = self.new_kf_format;
        let raw = self.new_path.trim().trim_matches('"').trim().to_string();
        let db_path = PathBuf::from(&raw);
        let dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && p.exists())
            .map(|p| p.to_path_buf());
        let stem = db_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.is_empty() && s != "passwords")
            .unwrap_or_else(|| "passwords".to_string());
        let ext = fmt.extension();
        let mut dlg = rfd::FileDialog::new()
            .set_title("保存新密钥文件")
            .add_filter("密钥文件", &[ext])
            .set_file_name(format!("{stem}.{ext}"));
        if let Some(d) = dir {
            dlg = dlg.set_directory(d);
        }
        let Some(mut kp) = dlg.save_file() else {
            return;
        };
        if kp.extension().is_none() {
            kp.set_extension(ext);
        }
        if !raw.is_empty() && (kp == db_path || kp == db_path.with_extension("kdbx")) {
            self.new_error = Some("密钥文件不能与数据库文件使用同一个路径。".to_string());
            return;
        }
        match kdbx::generate_keyfile(&kp, fmt) {
            Ok(()) => {
                self.new_keyfile = Some(kp.clone());
                self.new_error = None;
                self.new_info = Some(format!(
                    "已生成密钥文件：{}（请妥善备份；丢失后无法解锁）",
                    kp.display()
                ));
            }
            Err(e) => {
                self.new_error = Some(format!("生成密钥文件失败：{e}"));
            }
        }
    }

    // ================= 绘制：工作区 =================

    fn ui_workspace(&mut self, ui: &mut Ui, full: Rect) {
        let sidebar_w = if self.sidebar_open { SIDEBAR_W } else { 0.0 };
        if self.sidebar_open {
            let sb = Rect::from_min_max(full.min, pos2(full.left() + sidebar_w, full.bottom()));
            // 毛玻璃侧栏：半透明浅色底（透出底层色晕）+ 右侧发丝分隔线
            ui.painter().rect_filled(sb, 0.0, theme::sidebar_bg());
            ui.painter().line_segment(
                [pos2(sb.right() + 0.5, sb.top()), pos2(sb.right() + 0.5, sb.bottom())],
                Stroke::new(1.0, theme::overlay(16)),
            );
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(sb)
                    .layout(Layout::top_down(Align::Min)),
                |ui| {
                    self.ui_sidebar(ui, sb);
                },
            );
        }

        let main = Rect::from_min_max(pos2(full.left() + sidebar_w, full.top()), full.max);
        // 顶部工具栏：半透明底 + 底部发丝线（macOS 统一工具栏）
        let toolbar = Rect::from_min_size(main.min, vec2(main.width(), TOOLBAR_H));
        ui.painter().rect_filled(toolbar, 0.0, theme::toolbar_bg());
        ui.painter().line_segment(
            [
                pos2(toolbar.left(), toolbar.bottom() + 0.5),
                pos2(toolbar.right(), toolbar.bottom() + 0.5),
            ],
            Stroke::new(1.0, theme::sep()),
        );
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(toolbar)
                .layout(Layout::left_to_right(Align::Center)),
            |ui| {
                self.ui_toolbar(ui, toolbar);
            },
        );

        // 内容区：列表列 + 详情列
        let body = Rect::from_min_max(pos2(main.left(), main.top() + TOOLBAR_H), main.max);
        let list_w = if body.width() >= 720.0 { LIST_W } else { 264.0 };
        let list_rect = Rect::from_min_size(body.min, vec2(list_w, body.height()));
        let detail_rect = Rect::from_min_max(pos2(body.left() + list_w, body.top()), body.max);
        ui.painter().rect_filled(list_rect, 0.0, theme::list_bg());
        ui.painter().line_segment(
            [
                pos2(list_rect.right() + 0.5, body.top()),
                pos2(list_rect.right() + 0.5, body.bottom()),
            ],
            Stroke::new(1.0, theme::sep()),
        );
        let list_inner = Rect::from_min_max(
            pos2(list_rect.left() + 12.0, list_rect.top()),
            pos2(list_rect.right() - 12.0, list_rect.bottom() - 10.0),
        );
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(list_inner)
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                self.ui_list(ui);
            },
        );
        let detail_inner = Rect::from_min_max(
            pos2(detail_rect.left() + 20.0, detail_rect.top()),
            pos2(detail_rect.right() - 20.0, detail_rect.bottom() - 12.0),
        );
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(detail_inner)
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                self.ui_editor(ui);
            },
        );
    }

    // ================= 侧栏：分组树 =================

    fn ui_sidebar(&mut self, ui: &mut Ui, rect: Rect) {
        let inner = Rect::from_min_max(
            pos2(rect.left() + 12.0, rect.top() + TOOLBAR_H + 4.0),
            pos2(rect.right() - 10.0, rect.bottom() - 10.0),
        );
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(inner)
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                let mut new_top = false;
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("分组")
                            .font(theme::semibold(11.0))
                            .color(theme::text3()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::icon_btn(ui, Icon::Plus, 22.0, "新建分组", true).clicked() {
                            new_top = true;
                        }
                    });
                });
                ui.add_space(2.0);

                let groups = self.groups.clone();
                let collapsed = self.collapsed.clone();
                let filter = self.filter_group;
                let total = self.rows.len().to_string();
                let mut click_all = false;
                let mut click_group: Option<GroupId> = None;
                let mut toggle_group: Option<GroupId> = None;
                let mut menu: Option<GroupMenu> = None;
                let scroll_h = (ui.available_height() - 28.0).max(60.0);
                egui::ScrollArea::vertical()
                    .id_salt("sidebar_scroll")
                    .max_height(scroll_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let (resp, _) = sidebar_row(
                            ui,
                            0,
                            0,
                            Some(Icon::Key),
                            "全部条目",
                            &total,
                            filter.is_none(),
                            None,
                        );
                        if resp.clicked() {
                            click_all = true;
                        }
                        ui.add_space(2.0);
                        let mut hide_until: Option<usize> = None;
                        for (idx, g) in groups.iter().enumerate() {
                            if g.depth == 0 {
                                continue;
                            }
                            if let Some(hd) = hide_until {
                                if g.depth > hd {
                                    continue;
                                } else {
                                    hide_until = None;
                                }
                            }
                            let has_children = groups.get(idx + 1).is_some_and(|n| n.depth > g.depth);
                            let is_collapsed = has_children && collapsed.contains(&g.id);
                            if is_collapsed {
                                hide_until = Some(g.depth);
                            }
                            let (resp, toggled) = sidebar_row(
                                ui,
                                g.depth - 1,
                                idx + 1,
                                Some(Icon::Folder),
                                &g.name,
                                &g.entry_count.to_string(),
                                filter == Some(g.id),
                                has_children.then_some(is_collapsed),
                            );
                            if toggled {
                                toggle_group = Some(g.id);
                            }
                            if resp.clicked() {
                                click_group = Some(g.id);
                            }
                            let gid = g.id;
                            let gname = g.name.clone();
                            let gcount = g.entry_count;
                            resp.context_menu(|ui| {
                                ui.set_min_width(184.0);
                                if menu_item(ui, Icon::Plus, "新建子分组…", "").clicked() {
                                    menu = Some(GroupMenu::NewChild(gid));
                                    ui.close();
                                }
                                if menu_item(ui, Icon::Pencil, "重命名…", "").clicked() {
                                    menu = Some(GroupMenu::Rename(gid, gname.clone()));
                                    ui.close();
                                }
                                if menu_item(ui, Icon::Keyboard, "在此分组新建条目", "").clicked() {
                                    menu = Some(GroupMenu::NewEntry(gid));
                                    ui.close();
                                }
                                if menu_item(ui, Icon::Shield, "自动输入方案…", "").clicked() {
                                    menu = Some(GroupMenu::Scheme(gid));
                                    ui.close();
                                }
                                ui.separator();
                                if menu_item(ui, Icon::Trash, "删除分组…", "").clicked() {
                                    menu = Some(GroupMenu::Delete(gid, gname.clone(), gcount));
                                    ui.close();
                                }
                            });
                            ui.add_space(1.0);
                        }
                    });

                // 底部：云同步快捷入口（启用云同步后显示，点击立即同步）
                if self.config.sync.enabled {
                    ui.add_space(6.0);
                    let (text, color) = self.sync_quick_status();
                    let tip = self.sync_quick_tooltip();
                    if sync_footer_row(ui, &text, color, self.sync_state.is_busy())
                        .on_hover_text(tip)
                        .clicked()
                    {
                        self.quick_sync();
                    }
                }

                // 底部：数据库保存状态
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let dirty = self.open.as_ref().is_some_and(|o| o.dirty);
                    let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                    ui.painter()
                        .circle_filled(r.center(), 3.2, if dirty { theme::warn() } else { theme::ok() });
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(if dirty { "有未保存的更改" } else { "所有更改已保存" })
                            .font(theme::regular(11.0))
                            .color(theme::text2()),
                    );
                });

                if new_top {
                    self.group_edit = Some(GroupEdit::new_top());
                }
                if click_all {
                    self.filter_group = None;
                }
                if let Some(gid) = toggle_group {
                    if !self.collapsed.remove(&gid) {
                        self.collapsed.insert(gid);
                    }
                }
                if let Some(gid) = click_group {
                    self.filter_group = Some(gid);
                }
                match menu {
                    Some(GroupMenu::NewChild(gid)) => {
                        let name = self
                            .groups
                            .iter()
                            .find(|g| g.id == gid)
                            .map(|g| g.name.clone())
                            .unwrap_or_default();
                        self.group_edit = Some(GroupEdit::new_child(gid, &name));
                    }
                    Some(GroupMenu::Rename(gid, old)) => {
                        self.group_edit = Some(GroupEdit::rename(gid, &old));
                    }
                    Some(GroupMenu::Delete(gid, name, count)) => {
                        self.confirm_delete_group = Some(DeleteGroup {
                            id: gid,
                            name,
                            entry_count: count,
                        });
                    }
                    Some(GroupMenu::NewEntry(gid)) => {
                        self.filter_group = Some(gid);
                        self.new_entry();
                    }
                    Some(GroupMenu::Scheme(gid)) => {
                        self.open_scheme_editor(ui.ctx(), SchemeTarget::Group(gid));
                    }
                    None => {}
                }
            },
        );
    }

    // ================= 工具栏 =================

    fn ui_toolbar(&mut self, ui: &mut Ui, rect: Rect) {
        let db_name = self
            .open
            .as_ref()
            .and_then(|o| o.path.file_name())
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        // macOS 原生交通灯占据左上角：侧栏收起时工具栏左侧控件让位
        let left_pad = if cfg!(target_os = "macos") && !self.sidebar_open {
            72.0
        } else {
            0.0
        };
        let sync_on = self.config.sync.enabled;
        // 工具栏左侧「发现新版本」提示按钮（有可用更新时显示）
        let update_name = match &self.update_phase {
            UpdatePhase::Available(r) => Some(r.version_name.clone()),
            _ => None,
        };
        let left = Rect::from_min_max(
            pos2(rect.left() + left_pad, rect.top()),
            pos2(
                rect.left()
                    + left_pad
                    + if sync_on { 164.0 } else { 64.0 }
                    + if update_name.is_some() { 124.0 } else { 0.0 },
                rect.bottom(),
            ),
        );
        let right = toolbar_right_rect(rect);

        // 居中标题：按左右控件实际占用裁剪，避免与工具栏按钮重叠
        let half = (rect.center().x - left.right()).min(right.left() - rect.center().x);
        let title_avail = (half * 2.0 - 16.0).max(0.0);
        let title_full = format!("OnePass — {}", db_name);
        let est_w = |s: &str| -> f32 {
            s.chars()
                .map(|c| if c.is_ascii() { 7.2 } else { 13.0 })
                .sum()
        };
        if title_avail >= 40.0 {
            let shown = if est_w(&title_full) <= title_avail {
                title_full
            } else {
                let mut s = title_full;
                while !s.is_empty() && est_w(&format!("{s}…")) > title_avail {
                    s.pop();
                }
                if s.is_empty() {
                    String::new()
                } else {
                    format!("{s}…")
                }
            };
            if !shown.is_empty() {
                ui.painter().text(
                    pos2(rect.center().x, rect.center().y),
                    Align2::CENTER_CENTER,
                    shown,
                    theme::semibold(13.0),
                    theme::text2(),
                );
            }
        }

        let mut quick_sync = false;
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(left)
                .layout(Layout::left_to_right(Align::Center)),
            |ui| {
                ui.add_space(12.0);
                if theme::icon_btn(ui, Icon::Sidebar, 30.0, "显示 / 隐藏侧栏", true).clicked() {
                    self.sidebar_open = !self.sidebar_open;
                }
                // 云同步快捷入口（启用云同步后显示）：一键上传本地更改并拉取合并远端
                if sync_on {
                    ui.add_space(4.0);
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let label = self.sync_quick_label();
                    let tip = self.sync_quick_tooltip();
                    let btn = theme::btn_ex(
                        ui,
                        &label,
                        BtnKind::Secondary,
                        None,
                        Some(Icon::Refresh),
                        !self.sync_state.is_busy(),
                    )
                    .on_hover_text(tip);
                    if btn.clicked() {
                        quick_sync = true;
                    }
                }
                // 发现新版本：点开更新详情弹窗（下载与安装需用户再点一次「立即更新」）
                if let Some(version) = &update_name {
                    ui.add_space(4.0);
                    ui.spacing_mut().item_spacing.x = 0.0;
                    if theme::btn_ex(
                        ui,
                        "发现新版本",
                        BtnKind::Secondary,
                        None,
                        Some(Icon::Refresh),
                        true,
                    )
                    .on_hover_text(format!("发现新版本 v{version}，点击查看更新详情"))
                    .clicked()
                    {
                        self.show_update = true;
                    }
                }
            },
        );

        let mut act: Option<ToolbarMenuAct> = None;
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(right)
                .layout(Layout::right_to_left(Align::Center)),
            |ui| {
                ui.add_space(12.0);
                ui.spacing_mut().item_spacing.x = 4.0;
                let more = theme::icon_btn(ui, Icon::Ellipsis, 30.0, "更多操作", true);
                if theme::icon_btn(ui, Icon::Gear, 30.0, "设置", true).clicked() {
                    self.show_settings = true;
                }
                if theme::icon_btn(ui, Icon::Lock, 30.0, "锁定数据库 (Ctrl+L)", true).clicked() {
                    self.lock();
                    self.toast("数据库已锁定");
                }
                ui.add_space(4.0);
                if theme::btn_ex(ui, "新建条目", BtnKind::Primary, None, Some(Icon::Plus), true)
                    .clicked()
                {
                    self.new_entry();
                }
                let mut open = self.more_open;
                egui::Popup::menu(&more)
                    .open_bool(&mut open)
                    .close_behavior(egui::PopupCloseBehavior::CloseOnClick)
                    .gap(6.0)
                    .frame(theme::popup_menu_frame())
                    .show(|ui| {
                        ui.set_min_width(214.0);
                        if sync_on {
                            if menu_item(ui, Icon::Refresh, "立即同步", "").clicked() {
                                act = Some(ToolbarMenuAct::Sync);
                            }
                            ui.separator();
                        }
                        if menu_item(ui, Icon::Dice, "密码生成器…", "Ctrl+G").clicked() {
                            act = Some(ToolbarMenuAct::Generator);
                        }
                        if menu_item(ui, Icon::Shield, "更改主密钥…", "").clicked() {
                            act = Some(ToolbarMenuAct::ChangeKey);
                        }
                        ui.separator();
                        if menu_item(ui, Icon::Copy, "另存为…", "").clicked() {
                            act = Some(ToolbarMenuAct::SaveAs);
                        }
                        if menu_item(ui, Icon::Folder, "打开数据库所在文件夹", "").clicked() {
                            act = Some(ToolbarMenuAct::Folder);
                        }
                        if self.has_tray() {
                            ui.separator();
                            if menu_item(ui, Icon::Minus, "隐藏到托盘", "").clicked() {
                                act = Some(ToolbarMenuAct::Hide);
                            }
                        }
                    });
                self.more_open = open;
            },
        );
        match act {
            Some(ToolbarMenuAct::Sync) => self.quick_sync(),
            Some(ToolbarMenuAct::Generator) => self.open_generator(),
            Some(ToolbarMenuAct::ChangeKey) => self.open_change_key(),
            Some(ToolbarMenuAct::SaveAs) => self.save_as(),
            Some(ToolbarMenuAct::Folder) => self.open_db_folder(),
            Some(ToolbarMenuAct::Hide) => self.hide_to_tray(ui.ctx()),
            None => {}
        }
        if quick_sync {
            self.quick_sync();
        }
    }

    // ================= 列表列 =================

    fn visible_rows(&self) -> Vec<EntryRow> {
        let q = self.search.trim().to_lowercase();
        self.rows
            .iter()
            .filter(|r| {
                if let Some(g) = self.filter_group {
                    if r.group_id != g {
                        return false;
                    }
                }
                if q.is_empty() {
                    return true;
                }
                r.title.to_lowercase().contains(&q)
                    || r.username.to_lowercase().contains(&q)
                    || r.url.to_lowercase().contains(&q)
                    || r.tags.to_lowercase().contains(&q)
                    || r.group_path.to_lowercase().contains(&q)
            })
            .cloned()
            .collect()
    }

    fn ui_list(&mut self, ui: &mut Ui) {
        ui.add_space(14.0);
        let filter_info = self
            .filter_group
            .and_then(|gid| self.groups.iter().find(|g| g.id == gid).cloned());
        let title = filter_info
            .as_ref()
            .map(|g| g.path.clone())
            .unwrap_or_else(|| "全部条目".to_string());
        let mut new_child = false;
        let mut rename = false;
        let mut del = false;
        ui.horizontal(|ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(truncate(&title, 15))
                        .font(theme::bold(18.0))
                        .color(theme::text()),
                )
                .truncate(),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if filter_info.is_some() {
                    if theme::icon_btn(ui, Icon::Trash, 26.0, "删除分组", true).clicked() {
                        del = true;
                    }
                    if theme::icon_btn(ui, Icon::Pencil, 26.0, "重命名分组", true).clicked() {
                        rename = true;
                    }
                    if theme::icon_btn(ui, Icon::Plus, 26.0, "新建子分组", true).clicked() {
                        new_child = true;
                    }
                }
            });
        });
        if let Some(g) = &filter_info {
            if del {
                self.confirm_delete_group = Some(DeleteGroup {
                    id: g.id,
                    name: g.name.clone(),
                    entry_count: g.entry_count,
                });
            }
            if rename {
                self.group_edit = Some(GroupEdit::rename(g.id, &g.name));
            }
            if new_child {
                self.group_edit = Some(GroupEdit::new_child(g.id, &g.name));
            }
        }
        ui.add_space(8.0);
        let r = search_box(
            ui,
            Id::new("search"),
            &mut self.search,
            "搜索标题、用户名、网址、标签",
            self.focus_search,
        );
        if self.focus_search {
            r.request_focus();
            self.focus_search = false;
        }
        ui.add_space(8.0);

        let rows: Vec<(EntryRow, Option<Result<String, String>>)> = self
            .visible_rows()
            .into_iter()
            .map(|r| {
                let totp_state = self
                    .open
                    .as_ref()
                    .and_then(|o| kdbx::entry_fields(&o.db, r.id))
                    .map(|f| f.totp)
                    .filter(|t| !t.trim().is_empty())
                    .map(|t| {
                        totp::parse(&t).map(|cfg| totp::code(&cfg, totp::now_unix()))
                    });
                (r, totp_state)
            })
            .collect();
        let filtered = !self.search.trim().is_empty();
        ui.horizontal(|ui| {
            let (dot, _) = ui.allocate_exact_size(vec2(8.0, 8.0), Sense::hover());
            ui.painter().circle_filled(dot.center(), 2.4, theme::text3());
            ui.add_space(2.0);
            ui.label(
                RichText::new(if filtered {
                    format!("{} 个条目（已筛选）", rows.len())
                } else {
                    format!("{} 个条目", rows.len())
                })
                .font(theme::regular(11.0))
                .color(theme::text3()),
            );
        });
        ui.add_space(4.0);

        let mut clicked: Option<EntryId> = None;
        let mut copy_req: Option<(String, &'static str)> = None;
        egui::ScrollArea::vertical()
            .id_salt("entry_list")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if rows.is_empty() {
                    ui.add_space(30.0);
                    ui.vertical_centered(|ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(44.0, 44.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 22.0, theme::accent_soft());
                        theme::draw_icon(
                            ui.painter(),
                            if filtered { Icon::Search } else { Icon::Key },
                            r.center(),
                            20.0,
                            theme::accent(),
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(if filtered { "没有匹配的条目" } else { "暂无条目" })
                                .font(theme::semibold(14.0))
                                .color(theme::text()),
                        );
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(if filtered {
                                "换个关键词，或清空搜索框查看全部"
                            } else {
                                "点击工具栏「新建条目」或按 Ctrl+N 创建"
                            })
                            .font(theme::regular(11.5))
                            .color(theme::text2()),
                        );
                    });
                } else {
                    for (row, totp_state) in &rows {
                        let sub = if !row.username.is_empty() {
                            row.username.clone()
                        } else if !row.url.is_empty() {
                            urlmatch::parse(&row.url)
                                .map(|i| i.host)
                                .unwrap_or_else(|| row.url.clone())
                        } else {
                            "未填写用户名".to_string()
                        };
                        let resp = entry_row(ui, &row.title, &sub, self.selected == Some(row.id));
                        if resp.clicked() {
                            clicked = Some(row.id);
                        }
                        if let Some(state) = totp_state {
                            resp.context_menu(|ui| {
                                ui.set_min_width(184.0);
                                match state {
                                    Ok(code) => {
                                        if menu_item(ui, Icon::Copy, "复制验证码", "").clicked() {
                                            copy_req = Some((code.clone(), "验证码"));
                                            ui.close();
                                        }
                                    }
                                    Err(_) => {
                                        ui.label(
                                            RichText::new("验证码配置无法识别，请打开条目检查密钥")
                                                .font(theme::regular(11.5))
                                                .color(theme::text2()),
                                        );
                                    }
                                }
                            });
                        }
                        ui.add_space(3.0);
                    }
                    ui.add_space(8.0);
                }
            });
        if let Some((v, what)) = copy_req {
            self.copy_text(&v, what);
        }
        if let Some(id) = clicked {
            self.select_entry(id);
        }
    }
}

impl OnePassApp {
    // ================= 详情编辑器 =================

    fn ui_editor(&mut self, ui: &mut Ui) {
        ui.add_space(14.0);
        // 自动输入进度卡 / 结果报告卡（非模态，位于编辑列顶部）
        let banner = scheme_ui::at_banners(ui, &mut self.at_progress, &mut self.at_report);
        if banner.stop {
            autotype::request_stop();
            if let Some(p) = self.at_progress.as_mut() {
                p.stopping = true;
            }
        }
        if banner.dismiss {
            self.at_report = None;
        }
        let sel_ok = self
            .selected
            .is_some_and(|id| self.rows.iter().any(|r| r.id == id));
        if !sel_ok {
            let rect = ui.available_rect_before_wrap();
            let painter = ui.painter();
            let cx = rect.center().x;
            let cy = rect.center().y - 20.0;
            painter.circle_filled(pos2(cx, cy), 32.0, theme::accent_soft());
            theme::draw_icon(painter, Icon::Key, pos2(cx, cy), 28.0, theme::accent());
            painter.text(
                pos2(cx, cy + 56.0),
                Align2::CENTER_CENTER,
                "选择或新建一个条目",
                theme::semibold(15.0),
                theme::text(),
            );
            painter.text(
                pos2(cx, cy + 78.0),
                Align2::CENTER_CENTER,
                "这里会显示并编辑用户名、密码、网址与自动输入设置",
                theme::regular(12.0),
                theme::text2(),
            );
            return;
        }
        let id = self.selected.unwrap();

        // 取出草稿在局部编辑，帧末写回；避免与 self 的其它字段产生借用冲突
        let mut draft = std::mem::take(&mut self.draft);
        let mut changed = false;
        let mut want_autotype = false;
        let mut want_delete = false;
        let mut copy_val: Option<(String, &'static str)> = None;
        let mut open_url_val: Option<String> = None;
        let mut new_group: Option<GroupId> = None;
        let mut target_group = self.draft_group;
        // 自动输入方案卡片的动作（帧末统一处理，避免与 draft 借用冲突）
        let mut scheme_edit: Option<SchemeTarget> = None;
        let mut scheme_restore = false;
        let mut scheme_help = false;

        let title_disp = if draft.title.trim().is_empty() {
            "（无标题）".to_string()
        } else {
            truncate(draft.title.trim(), 30)
        };
        let gpath = self
            .rows
            .iter()
            .find(|r| r.id == id)
            .map(|r| {
                if r.group_path.is_empty() {
                    "根分组".to_string()
                } else {
                    r.group_path.clone()
                }
            })
            .unwrap_or_default();
        ui.horizontal(|ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(title_disp)
                        .font(theme::bold(20.0))
                        .color(theme::text()),
                )
                .truncate(),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::btn_ex(ui, "自动输入", BtnKind::Primary, None, Some(Icon::Keyboard), true)
                    .on_hover_text(format!(
                        "隐藏 OnePass，把用户名与密码输入到上一个活动窗口（全局热键 {}）",
                        autotype::HOTKEY_LABEL
                    ))
                    .clicked()
                {
                    want_autotype = true;
                }
                if theme::icon_btn(ui, Icon::Trash, 30.0, "删除条目（移到回收站）", true).clicked() {
                    want_delete = true;
                }
            });
        });
        ui.add_space(2.0);
        ui.label(
            RichText::new(format!(
                "{gpath} · 修改实时写入内存数据库，{} 保存到文件",
                save_key()
            ))
            .font(theme::regular(11.5))
            .color(theme::text3()),
        );
        ui.add_space(10.0);

        egui::ScrollArea::vertical()
            .id_salt("editor_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(ui.available_width());

                // ---------- 卡片：登录信息 ----------
                theme::card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        section_title(ui, "登录信息");
                        let fw = ui.available_width();

                        ui.label(RichText::new("标题").font(theme::medium(11.5)).color(theme::text2()));
                        ui.add_space(3.0);
                        let r = theme::input(
                            ui,
                            Id::new("ed_title"),
                            &mut draft.title,
                            "例如：GitHub、公司邮箱",
                            (fw - 4.0).max(80.0),
                            false,
                            true,
                        );
                        if self.focus_title {
                            r.request_focus();
                            self.focus_title = false;
                        }
                        if r.changed() {
                            changed = true;
                        }
                        ui.add_space(10.0);

                        ui.label(RichText::new("用户名").font(theme::medium(11.5)).color(theme::text2()));
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            let r = theme::input(
                                ui,
                                Id::new("ed_user"),
                                &mut draft.username,
                                "登录名 / 邮箱",
                                (fw - 36.0).max(80.0),
                                false,
                                true,
                            );
                            if r.changed() {
                                changed = true;
                            }
                            if theme::icon_btn(ui, Icon::Copy, 30.0, "复制用户名", !draft.username.is_empty())
                                .clicked()
                            {
                                copy_val = Some((draft.username.clone(), "用户名"));
                            }
                        });
                        ui.add_space(10.0);

                        ui.label(RichText::new("密码").font(theme::medium(11.5)).color(theme::text2()));
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            let r = theme::input(
                                ui,
                                Id::new("ed_pass"),
                                &mut draft.password,
                                "密码",
                                (fw - 72.0).max(80.0),
                                !self.show_pw,
                                true,
                            );
                            if r.changed() {
                                changed = true;
                            }
                            let eye = if self.show_pw { Icon::EyeOff } else { Icon::Eye };
                            if theme::icon_btn(
                                ui,
                                eye,
                                30.0,
                                if self.show_pw { "隐藏密码" } else { "显示密码" },
                                true,
                            )
                            .clicked()
                            {
                                self.show_pw = !self.show_pw;
                            }
                            if theme::icon_btn(ui, Icon::Copy, 30.0, "复制密码", !draft.password.is_empty())
                                .clicked()
                            {
                                copy_val = Some((draft.password.clone(), "密码"));
                            }
                        });
                        ui.add_space(10.0);

                        ui.label(
                            RichText::new("网址（用于自动填充时的窗口匹配）")
                                .font(theme::medium(11.5))
                                .color(theme::text2()),
                        );
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            let r = theme::input(
                                ui,
                                Id::new("ed_url"),
                                &mut draft.url,
                                "https://example.com/login",
                                (fw - 36.0).max(80.0),
                                false,
                                true,
                            );
                            if r.changed() {
                                changed = true;
                            }
                            if theme::icon_btn(
                                ui,
                                Icon::External,
                                30.0,
                                "在浏览器中打开",
                                !draft.url.trim().is_empty(),
                            )
                            .clicked()
                            {
                                open_url_val = Some(draft.url.clone());
                            }
                        });
                        if !draft.url.trim().is_empty() {
                            ui.add_space(4.0);
                            match urlmatch::parse(&draft.url) {
                                Some(info) => {
                                    ui.horizontal(|ui| {
                                        let (r, _) = ui.allocate_exact_size(vec2(14.0, 14.0), Sense::hover());
                                        theme::draw_icon(ui.painter(), Icon::Globe, r.center(), 13.0, theme::accent());
                                        ui.add_space(2.0);
                                        let msg = if info.registrable == info.host {
                                            format!(
                                                "识别为主机 {}：窗口标题包含该域名时即可自动匹配",
                                                info.host
                                            )
                                        } else {
                                            format!(
                                                "识别为主机 {}（可注册域名 {}）：窗口标题包含其中任一域名时即可自动匹配",
                                                info.host, info.registrable
                                            )
                                        };
                                        let w = ui.available_width().max(60.0);
                                        ui.allocate_ui_with_layout(
                                            vec2(w, 0.0),
                                            egui::Layout::top_down(egui::Align::Min),
                                            |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(msg)
                                                            .font(theme::regular(11.0))
                                                            .color(theme::text2()),
                                                    )
                                                    .wrap(),
                                                );
                                            },
                                        );
                                    });
                                }
                                None => {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new("未识别的网址格式：支持 http(s):// 地址或形如 example.com 的域名")
                                                .font(theme::regular(11.0))
                                                .color(theme::text3()),
                                        )
                                        .wrap(),
                                    );
                                }
                            }
                        }
                    });
                });

                // ---------- 卡片：两步验证（TOTP） ----------
                ui.add_space(10.0);
                theme::card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        section_title(ui, "两步验证（TOTP）");
                        let fw = ui.available_width();
                        let totp_in = draft.totp.trim().to_string();
                        if !totp_in.is_empty() {
                            match totp::parse(&totp_in) {
                                Ok(cfg) => {
                                    let now = totp::now_unix();
                                    let code = totp::code(&cfg, now);
                                    let rem = totp::remaining(&cfg, now);
                                    // 验证码按 3/4 位分组显示，便于对照输入
                                    let shown = if code.len() == 6 {
                                        format!("{} {}", &code[..3], &code[3..])
                                    } else if code.len() == 8 {
                                        format!("{} {}", &code[..4], &code[4..])
                                    } else {
                                        code.clone()
                                    };
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(shown)
                                                .font(theme::mono(28.0))
                                                .color(theme::text()),
                                        );
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if theme::btn_ex(
                                                ui,
                                                "复制验证码",
                                                BtnKind::Primary,
                                                None,
                                                Some(Icon::Copy),
                                                true,
                                            )
                                            .clicked()
                                            {
                                                copy_val = Some((code.clone(), "验证码"));
                                            }
                                        });
                                    });
                                    ui.add_space(4.0);
                                    // 倒计时进度条（剩余比例）
                                    let frac = (rem as f32 / cfg.period.max(1) as f32).clamp(0.0, 1.0);
                                    let (rect, _) =
                                        ui.allocate_exact_size(vec2(fw, 4.0), Sense::hover());
                                    ui.painter().rect_filled(rect, CornerRadius::same(2), theme::sep());
                                    let mut fill = rect;
                                    fill.set_width(rect.width() * frac);
                                    let bar_color = if rem <= 5 { theme::warn() } else { theme::accent() };
                                    ui.painter().rect_filled(fill, CornerRadius::same(2), bar_color);
                                    ui.add_space(4.0);
                                    let name = cfg.display_name();
                                    let line = if name.is_empty() {
                                        format!(
                                            "{rem} 秒后刷新 · {} 位 · {}",
                                            cfg.digits,
                                            cfg.algorithm.label()
                                        )
                                    } else {
                                        format!("{name} · {rem} 秒后刷新")
                                    };
                                    ui.label(
                                        RichText::new(line)
                                            .font(theme::regular(11.5))
                                            .color(theme::text2()),
                                    );
                                    // 验证码随秒数跳变：有 TOTP 显示时保持低频率重绘
                                    ui.ctx().request_repaint_after(Duration::from_millis(250));
                                }
                                Err(msg) => {
                                    ui.label(
                                        RichText::new(format!(
                                            "无法识别 TOTP 配置：{msg}。请检查密钥是否正确（Base32 字符或 otpauth:// 链接）"
                                        ))
                                            .font(theme::regular(11.5))
                                            .color(theme::error_text()),
                                    );
                                }
                            }
                            ui.add_space(10.0);
                        }
                        ui.label(
                            RichText::new("密钥或 otpauth:// 链接")
                                .font(theme::medium(11.5))
                                .color(theme::text2()),
                        );
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            let r = theme::input(
                                ui,
                                Id::new("ed_totp"),
                                &mut draft.totp,
                                "Base32 密钥，或 otpauth://totp/… 链接",
                                (fw - 36.0).max(80.0),
                                !self.show_totp,
                                true,
                            );
                            if r.changed() {
                                changed = true;
                            }
                            let eye = if self.show_totp { Icon::EyeOff } else { Icon::Eye };
                            if theme::icon_btn(
                                ui,
                                eye,
                                30.0,
                                if self.show_totp { "隐藏密钥" } else { "显示密钥" },
                                true,
                            )
                            .clicked()
                            {
                                self.show_totp = !self.show_totp;
                            }
                        });
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new("粘贴网站两步验证设置里的密钥或 otpauth:// 链接，保存后本卡片显示当前验证码；与 Google Authenticator 等验证器算法一致，Auto-Type 可用 {TOTP} 输入当前验证码。")
                                    .font(theme::regular(11.0))
                                    .color(theme::text3()),
                            )
                            .wrap(),
                        );
                    });
                });

                // ---------- 卡片：分组与标签 ----------
                ui.add_space(10.0);
                theme::card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        section_title(ui, "分组与标签");
                        let fw = ui.available_width();
                        ui.label(RichText::new("所在分组").font(theme::medium(11.5)).color(theme::text2()));
                        ui.add_space(3.0);
                        let cur_name = self
                            .groups
                            .iter()
                            .find(|g| g.id == target_group)
                            .map(|g| g.display())
                            .unwrap_or_else(|| "（根分组）".to_string());
                        egui::ComboBox::from_id_salt("ed_group_combo")
                            .width((fw - 4.0).max(100.0))
                            .selected_text(
                                RichText::new(cur_name).font(theme::regular(13.0)).color(theme::text()),
                            )
                            .show_ui(ui, |ui| {
                                for g in &self.groups {
                                    let label = if g.path.is_empty() {
                                        format!("{}（根分组）", g.name)
                                    } else {
                                        g.path.clone()
                                    };
                                    if ui.selectable_label(target_group == g.id, label).clicked()
                                        && target_group != g.id
                                    {
                                        target_group = g.id;
                                        new_group = Some(g.id);
                                    }
                                }
                            });
                        ui.add_space(10.0);
                        ui.label(RichText::new("标签").font(theme::medium(11.5)).color(theme::text2()));
                        ui.add_space(3.0);
                        let r = theme::input(
                            ui,
                            Id::new("ed_tags"),
                            &mut draft.tags,
                            "逗号分隔，例如：工作, 邮箱, 2FA",
                            (fw - 4.0).max(80.0),
                            false,
                            true,
                        );
                        if r.changed() {
                            changed = true;
                        }
                        let tags = kdbx::parse_tags(&draft.tags);
                        if !tags.is_empty() {
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                for t in &tags {
                                    tag_pill(ui, t);
                                }
                            });
                        }
                        ui.add_space(2.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new("标签也会参与 Auto-Type 窗口匹配：窗口标题包含任一标签时命中")
                                    .font(theme::regular(11.0))
                                    .color(theme::text3()),
                            )
                            .wrap(),
                        );
                    });
                });

                // ---------- 卡片：备注 ----------
                ui.add_space(10.0);
                theme::card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        section_title(ui, "备注");
                        let fw = ui.available_width();
                        let r = theme::text_area(
                            ui,
                            Id::new("ed_notes"),
                            &mut draft.notes,
                            "补充说明、安全问题提示、恢复码等…",
                            (fw - 4.0).max(80.0),
                            4,
                        );
                        if r.changed() {
                            changed = true;
                        }
                    });
                });

                // ---------- 卡片：自动输入（方案化） ----------
                ui.add_space(10.0);
                {
                    let eff = self
                        .open
                        .as_ref()
                        .and_then(|open| kdbx::effective_scheme(&open.db, id));
                    if let Some(eff) = eff {
                        let (act, toggled) = scheme_ui::entry_scheme_card(
                            ui,
                            id,
                            &eff,
                            &mut draft.autotype_enabled,
                        );
                        if toggled {
                            changed = true;
                        }
                        if act.edit_target.is_some() {
                            scheme_edit = act.edit_target;
                        }
                        if act.restore {
                            scheme_restore = true;
                        }
                        if act.help {
                            scheme_help = true;
                        }
                    }
                }

                ui.add_space(8.0);
                let dirty = self.open.as_ref().is_some_and(|o| o.dirty);
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                    ui.painter().circle_filled(
                        r.center(),
                        3.2,
                        if dirty { theme::warn() } else { theme::ok() },
                    );
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(if dirty {
                            format!("有未保存的更改 — 按 {} 写入数据库文件", save_key())
                        } else {
                            "所有更改已保存".to_string()
                        })
                        .font(theme::regular(11.0))
                        .color(theme::text2()),
                    );
                });
                ui.add_space(14.0);
            });

        // 帧末写回
        self.draft = draft;
        if changed {
            self.apply_draft();
        }
        if let Some(gid) = new_group {
            self.move_selected(gid);
        }
        if let Some((v, what)) = copy_val {
            self.copy_text(&v, what);
        }
        if let Some(u) = open_url_val {
            self.open_url(&u);
        }
        if want_autotype {
            self.autotype_selected(ui.ctx());
        }
        if want_delete {
            self.confirm_delete = Some(id);
        }
        if let Some(target) = scheme_edit {
            self.open_scheme_editor(ui.ctx(), target);
        }
        if scheme_restore {
            self.ask_restore_scheme(SchemeTarget::Entry(id));
        }
        if scheme_help {
            self.show_scheme_help = true;
        }
    }
}

impl OnePassApp {
    // ================= 自动输入方案：编辑器 / 恢复 / 帮助 =================

    /// 打开方案编辑器（条目、分组或根分组 = 全局方案）。先记下当前所处的确认弹窗，
    /// 编辑器关闭或保存后回到确认弹窗并重新编译预览。
    /// 返回是否真的打开了编辑器；打不开时会说明原因（调用方可据此决定是否回滚调用方的中间状态）。
    fn open_scheme_editor(&mut self, ctx: &egui::Context, target: SchemeTarget) -> bool {
        let Some(open) = self.open.as_ref() else {
            self.toast("请先解锁数据库");
            return false;
        };
        let Some(ed) = scheme_ui::editor_for(&open.db, &target) else {
            self.toast("找不到要编辑的条目或分组");
            return false;
        };
        self.scheme_editor = Some(ed);
        ctx.request_repaint();
        true
    }

    /// 请求「恢复跟随上层 / 恢复默认」：能恢复时弹确认框，否则说明原因。
    /// 返回是否弹出了确认框。
    fn ask_restore_scheme(&mut self, target: SchemeTarget) -> bool {
        let Some(open) = self.open.as_ref() else {
            return false;
        };
        match scheme_ui::restore_prompt(&open.db, &target) {
            Some(p) => {
                self.restore_confirm = Some(p);
                true
            }
            None => {
                self.toast("这一层当前没有单独设置，已经在跟随上层");
                false
            }
        }
    }

    fn ui_scheme_editor(&mut self, ctx: &egui::Context) {
        let Some(mut ed) = self.scheme_editor.take() else {
            return;
        };
        let action = scheme_ui::scheme_editor_modal(ctx, &mut ed);
        match action {
            EditorAction::None => {
                self.scheme_editor = Some(ed);
            }
            EditorAction::Close => {
                self.after_scheme_ui_closed(ctx);
            }
            EditorAction::Save(scheme) => {
                let target = ed.target.clone();
                match self.apply_scheme_save(&target, &scheme) {
                    SchemeSaveOutcome::Saved | SchemeSaveOutcome::Unchanged => {
                        self.after_scheme_ui_closed(ctx);
                    }
                    SchemeSaveOutcome::Failed(message) => {
                        // 写入失败（目标已被删除或已锁定等）：编辑器保持打开并说明原因，不丢草稿
                        ed.error = Some(SchemeError::whole(
                            message,
                            "可以点「取消」关闭编辑器，或重新选择要设置的目标。",
                        ));
                        self.scheme_editor = Some(ed);
                    }
                }
            }
            EditorAction::Restore => {
                // 先请求「恢复跟随」确认：确认框叠加在编辑器上；取消则回到编辑器（未保存的修改仍在）。
                let target = ed.target.clone();
                let popped = self.ask_restore_scheme(target);
                self.scheme_editor = Some(ed);
                if !popped {
                    // 没有弹出确认框（这一层当前没有自有设置）：保留编辑器即可
                }
            }
            EditorAction::Help => {
                self.show_scheme_help = true;
                self.scheme_editor = Some(ed);
            }
        }
    }

    /// 编辑器关闭后：若之前是从「确认自动输入」弹窗进来的，则重新编译方案并回到确认弹窗。
    fn after_scheme_ui_closed(&mut self, ctx: &egui::Context) {
        let Some(mut conf) = self.at_confirm_after_edit.take() else {
            return;
        };
        // 方案可能刚被编辑/恢复：先按最新数据重新取生效方案，再编译预览
        let Some(open) = self.open.as_ref() else {
            self.at_confirm = Some(conf);
            return;
        };
        if let Some(fresh) = kdbx::effective_scheme(&open.db, conf.entry_id) {
            conf.effective = fresh;
        }
        match kdbx::compile_effective_plan(&open.db, conf.entry_id, &open.path, &conf.effective, &conf.window_title) {
            Ok(p) => {
                conf.plan = Some(scheme_ui::preview_plan(&p));
                conf.plan_error = None;
            }
            Err(e) => {
                conf.plan = None;
                conf.plan_error = Some(e);
            }
        }
        self.at_confirm = Some(conf);
        ctx.request_repaint();
    }

    /// 保存某一层的方案：区分「已写入」「无变化」「写入失败」，失败时编辑器保持打开并显示原因。
    fn apply_scheme_save(&mut self, target: &SchemeTarget, scheme: &Scheme) -> SchemeSaveOutcome {
        let Some(open) = self.open.as_mut() else {
            return SchemeSaveOutcome::Failed("数据库已锁定，方案未保存".to_string());
        };
        // 目标可能已被删除 / 移走（例如在编辑器打开期间通过同步或其它窗口改动）
        let target_exists = match target {
            SchemeTarget::Entry(id) => open.db.iter_all_entries().any(|e| e.id() == *id),
            SchemeTarget::Group(gid) => open.db.iter_all_groups().any(|g| g.id() == *gid),
        };
        if !target_exists {
            return SchemeSaveOutcome::Failed(
                "找不到要保存的条目或分组，它可能已被删除或移动".to_string(),
            );
        }
        let changed = match target {
            SchemeTarget::Entry(id) => kdbx::save_entry_scheme(&mut open.db, *id, scheme),
            SchemeTarget::Group(gid) => kdbx::save_group_scheme(&mut open.db, *gid, scheme),
        };
        if changed {
            open.dirty = true;
            self.need_refresh = true;
            if let SchemeTarget::Entry(id) = target {
                if self.selected == Some(*id) {
                    // 新方案接管后，旧版序列字段不再保留在草稿里
                    self.draft.autotype_sequence.clear();
                }
            }
            self.last_activity = Instant::now();
            let is_root = matches!(
                target,
                SchemeTarget::Group(gid) if self.open.as_ref().is_some_and(|o| o.db.root().id() == *gid)
            );
            if let SchemeTarget::Group(gid) = target {
                if !is_root && self.draft_group == *gid {
                    // 当前条目所在分组方案发生变化：草稿无需改，只需刷新
                }
            }
            self.toast(if is_root {
                format!("已保存全局方案「{}」", scheme.name.trim())
            } else {
                format!("已保存自动输入方案「{}」", scheme.name.trim())
            });
            SchemeSaveOutcome::Saved
        } else {
            // 未写入：可能是内容完全没变，也可能是方案序列化失败（保存函数此时返回 false）
            if scheme::to_json(scheme).is_err() {
                return SchemeSaveOutcome::Failed("方案内容无法保存（序列化失败）".to_string());
            }
            self.toast("方案没有变化，未写入");
            SchemeSaveOutcome::Unchanged
        }
    }

    fn ui_restore_confirm(&mut self, ctx: &egui::Context) {
        let Some(prompt) = self.restore_confirm.take() else {
            return;
        };
        match scheme_ui::restore_modal(ctx, &prompt) {
            Some(true) => {
                self.apply_restore_scheme(&prompt.target);
                // 若是从方案编辑器里进来的恢复确认：确认后编辑器也一并关闭
                self.scheme_editor = None;
                self.after_scheme_ui_closed(ctx);
            }
            Some(false) => {
                // 取消恢复：如果之前编辑器还开着，回到编辑器（未保存修改保留）
                self.after_scheme_ui_closed(ctx);
            }
            None => {
                self.restore_confirm = Some(prompt);
            }
        }
    }

    /// 恢复某层跟随上层 / 恢复默认。
    fn apply_restore_scheme(&mut self, target: &SchemeTarget) -> bool {
        let Some(open) = self.open.as_mut() else {
            return false;
        };
        let (changed, is_root) = match target {
            SchemeTarget::Entry(id) => (kdbx::restore_entry_follow(&mut open.db, *id), false),
            SchemeTarget::Group(gid) => {
                if open.db.root().id() == *gid {
                    (kdbx::restore_global_default(&mut open.db), true)
                } else {
                    (kdbx::restore_group_follow(&mut open.db, *gid), false)
                }
            }
        };
        if changed {
            open.dirty = true;
            self.need_refresh = true;
            if let SchemeTarget::Entry(id) = target {
                if self.selected == Some(*id) {
                    self.draft.autotype_sequence.clear();
                }
            }
            self.last_activity = Instant::now();
            self.toast(if is_root {
                "已恢复默认方案（跟随内置默认）".to_string()
            } else {
                "已恢复跟随上层的方案".to_string()
            });
        }
        changed
    }

    fn ui_scheme_help(&mut self, ctx: &egui::Context) {
        if scheme_ui::scheme_help_modal(ctx) {
            self.show_scheme_help = false;
        }
    }

    // ================= 顶部提示条 =================

    fn ui_toast(&mut self, ctx: &egui::Context) {
        let Some((msg, at)) = self.toast.clone() else {
            return;
        };
        let age = at.elapsed().as_secs_f32();
        if age > 3.6 {
            self.toast = None;
            return;
        }
        let a = if age < 0.16 {
            age / 0.16
        } else if age > 3.0 {
            ((3.6 - age) / 0.6).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let text_color = Color32::from_rgba_unmultiplied(255, 255, 255, (255.0 * a) as u8);
        let tb = theme::toast_bg();
        egui::Area::new(Id::new("onepass_toast"))
            .order(Order::Foreground)
            .anchor(Align2::CENTER_BOTTOM, [0.0, -34.0])
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(tb.r(), tb.g(), tb.b(), (238.0 * a) as u8))
                    .corner_radius(CornerRadius::same(11))
                    .inner_margin(Margin::symmetric(18, 10))
                    .shadow(egui::Shadow {
                        offset: [0, 6],
                        blur: 20,
                        spread: 0,
                        color: Color32::from_black_alpha((50.0 * a) as u8),
                    })
                    .show(ui, |ui| {
                        ui.set_max_width(620.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(&msg).font(theme::medium(13.0)).color(text_color),
                            )
                            .wrap(),
                        );
                    });
            });
        ctx.request_repaint_after(Duration::from_millis(80));
    }

    // ================= 弹窗：删除条目 =================

    fn ui_confirm_delete(&mut self, ctx: &egui::Context) {
        let Some(id) = self.confirm_delete else { return };
        if !self.rows.iter().any(|r| r.id == id) {
            self.confirm_delete = None;
            return;
        }
        let title = self
            .rows
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.title.clone())
            .unwrap_or_default();
        let mut del = false;
        let mut cancel = false;
        theme::modal(ctx, "confirm_delete", 400.0, |ui| {
            theme::modal_header(ui, "删除条目？", "");
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "「{}」将被移到回收站，保存后才会写入数据库文件。",
                        truncate(&title, 40)
                    ))
                    .font(theme::regular(13.0))
                    .color(theme::text2()),
                )
                .wrap(),
            );
            ui.add_space(4.0);
            theme::modal_actions(ui, |ui| {
                if theme::btn_ex(ui, "移到回收站", BtnKind::Danger, None, Some(Icon::Trash), true)
                    .clicked()
                {
                    del = true;
                }
                if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                    cancel = true;
                }
            });
        });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        if del {
            self.confirm_delete = None;
            self.delete_selected(id);
        } else if cancel {
            self.confirm_delete = None;
        }
    }

    // ================= 弹窗：删除分组 =================

    fn ui_confirm_delete_group(&mut self, ctx: &egui::Context) {
        let Some(dg) = self.confirm_delete_group.take() else {
            return;
        };
        let mut del = false;
        let mut cancel = false;
        theme::modal(ctx, "confirm_delete_group", 410.0, |ui| {
            theme::modal_header(ui, "删除分组？", "");
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "将删除分组「{}」及其全部子分组和条目（其中直接包含 {} 个条目）。此操作不可撤销，保存后写入文件。",
                        truncate(&dg.name, 24),
                        dg.entry_count
                    ))
                    .font(theme::regular(13.0))
                    .color(theme::text2()),
                )
                .wrap(),
            );
            ui.add_space(4.0);
            theme::modal_actions(ui, |ui| {
                if theme::btn_ex(ui, "删除分组", BtnKind::Danger, None, Some(Icon::Trash), true)
                    .clicked()
                {
                    del = true;
                }
                if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                    cancel = true;
                }
            });
        });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        if del {
            self.delete_group_now(dg.id);
        } else if !cancel {
            self.confirm_delete_group = Some(dg);
        }
    }

    // ================= 弹窗：新建 / 重命名分组 =================

    fn ui_group_edit(&mut self, ctx: &egui::Context) {
        let Some(mut edit) = self.group_edit.take() else {
            return;
        };
        let (title, subtitle, cta) = match &edit.kind {
            GroupEditKind::NewTop => (
                "新建分组".to_string(),
                "在数据库根分组下创建一个新的分组".to_string(),
                "创建分组",
            ),
            GroupEditKind::NewChild(_, parent) => (
                "新建子分组".to_string(),
                format!("在「{}」内创建一个子分组", truncate(parent, 20)),
                "创建分组",
            ),
            GroupEditKind::Rename(_, old) => (
                "重命名分组".to_string(),
                format!("原名称：{}", truncate(old, 24)),
                "保存名称",
            ),
        };
        let mut ok = false;
        let mut cancel = false;
        theme::modal(ctx, "group_edit", 400.0, |ui| {
            theme::modal_header(ui, &title, &subtitle);
            ui.add_space(12.0);
            ui.label(RichText::new("分组名称").font(theme::medium(11.5)).color(theme::text2()));
            ui.add_space(3.0);
            let r = theme::input(
                ui,
                Id::new("group_name"),
                &mut edit.name,
                "例如：工作、个人、邮箱",
                352.0,
                false,
                true,
            );
            if edit.focus {
                r.request_focus();
                edit.focus = false;
            }
            if let Some(err) = &edit.error {
                ui.add_space(10.0);
                theme::error_banner(ui, err);
            }
            ui.add_space(6.0);
            theme::modal_actions(ui, |ui| {
                if theme::btn(ui, cta, BtnKind::Primary).clicked() {
                    ok = true;
                }
                if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                    cancel = true;
                }
            });
        });

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        if ok || (self.enter_pressed && !cancel) {
            self.group_edit = Some(edit);
            self.commit_group_edit();
        } else if !cancel {
            self.group_edit = Some(edit);
        }
    }

    // ================= 弹窗：更改主密钥 =================

    fn ui_change_key(&mut self, ctx: &egui::Context) {
        let current_kf = self.open.as_ref().and_then(|o| o.keyfile.clone());
        let db_display = self
            .open
            .as_ref()
            .map(|o| o.path.display().to_string())
            .unwrap_or_default();
        let mut submit = false;
        let mut cancel = false;
        let mut pick_kf = false;
        let mut gen_kf = false;
        let mut remove_kf = false;
        theme::modal(ctx, "change_key", 430.0, |ui| {
            theme::modal_header(
                ui,
                "更改主密钥",
                "设置新的主密码 / 密钥文件；保存时会立即用新密钥重新加密数据库文件（旧文件备份为 .bak）。",
            );
            ui.add_space(10.0);
            ui.label(
                RichText::new(truncate(&db_display, 52))
                    .font(theme::regular(11.5))
                    .color(theme::text3()),
            );
            ui.add_space(10.0);
            ui.label(RichText::new("新主密码").font(theme::medium(11.5)).color(theme::text2()));
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                let r = theme::input(
                    ui,
                    Id::new("ck_pw"),
                    &mut self.ck_password,
                    "至少 8 个字符；纯密钥模式可留空",
                    332.0,
                    !self.ck_show_pw,
                    true,
                );
                if self.ck_focus {
                    r.request_focus();
                    self.ck_focus = false;
                }
                let eye = if self.ck_show_pw { Icon::EyeOff } else { Icon::Eye };
                if theme::icon_btn(
                    ui,
                    eye,
                    30.0,
                    if self.ck_show_pw { "隐藏密码" } else { "显示密码" },
                    true,
                )
                .clicked()
                {
                    self.ck_show_pw = !self.ck_show_pw;
                }
            });
            ui.add_space(10.0);
            ui.label(RichText::new("确认新主密码").font(theme::medium(11.5)).color(theme::text2()));
            ui.add_space(3.0);
            theme::input(
                ui,
                Id::new("ck_pw2"),
                &mut self.ck_confirm,
                "再次输入新主密码",
                380.0,
                !self.ck_show_pw,
                true,
            );
            ui.add_space(10.0);
            ui.label(
                RichText::new("新密钥文件（可选）")
                    .font(theme::medium(11.5))
                    .color(theme::text2()),
            );
            ui.add_space(3.0);
            if let Some(kf) = self.ck_keyfile.clone() {
                let name = kf
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| kf.display().to_string());
                let tip = kf.to_string_lossy().to_string();
                soft_file_row(ui, Icon::Key, &truncate(&name, 30), Some(&tip), &mut remove_kf);
                if current_kf.as_ref() != Some(&kf) {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("将使用新选择的密钥文件（原密钥文件不再参与加密）")
                            .font(theme::regular(11.0))
                            .color(theme::text3()),
                    );
                }
            } else {
                ui.horizontal(|ui| {
                    if theme::btn_ex(
                        ui,
                        "生成新密钥文件",
                        BtnKind::Secondary,
                        None,
                        Some(Icon::Key),
                        true,
                    )
                    .clicked()
                    {
                        gen_kf = true;
                    }
                    if theme::btn(ui, "选择已有文件…", BtnKind::Secondary).clicked() {
                        pick_kf = true;
                    }
                });
                ui.label(
                    RichText::new("当前未使用密钥文件；纯密钥模式请把新主密码留空。")
                        .font(theme::regular(11.0))
                        .color(theme::text3()),
                );
            }
            if let Some(err) = &self.ck_error {
                ui.add_space(10.0);
                theme::error_banner(ui, err);
            }
            ui.add_space(10.0);
            theme::modal_actions(ui, |ui| {
                if theme::btn(ui, "保存新密钥", BtnKind::Primary).clicked() {
                    submit = true;
                }
                if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                    cancel = true;
                }
            });
        });

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        if cancel {
            self.ck_password.zeroize();
            self.ck_password.clear();
            self.ck_confirm.zeroize();
            self.ck_confirm.clear();
            self.ck_keyfile = None;
            self.ck_error = None;
            self.show_change_key = false;
        } else if submit || self.enter_pressed {
            self.apply_change_key();
        } else if pick_kf {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("选择新密钥文件")
                .add_filter("密钥文件", &["key", "keyx", "txt"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                self.ck_keyfile = Some(p);
                self.ck_error = None;
            }
        } else if gen_kf {
            self.generate_change_keyfile();
        } else if remove_kf {
            self.ck_keyfile = None;
            self.ck_error = None;
        }
    }

    fn generate_change_keyfile(&mut self) {
        let Some(open) = &self.open else { return };
        let dir = open.path.parent().filter(|p| p.exists()).map(|p| p.to_path_buf());
        let stem = open
            .path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "passwords".to_string());
        let db_path = open.path.clone();
        let fmt = KeyfileFormat::XmlV2;
        let ext = fmt.extension();
        let mut dlg = rfd::FileDialog::new()
            .set_title("保存新密钥文件")
            .add_filter("密钥文件", &[ext])
            .set_file_name(format!("{stem}.new.{ext}"));
        if let Some(d) = dir {
            dlg = dlg.set_directory(d);
        }
        let Some(mut kp) = dlg.save_file() else {
            return;
        };
        if kp.extension().is_none() {
            kp.set_extension(ext);
        }
        if kp == db_path || kp == db_path.with_extension("kdbx") {
            self.ck_error = Some("密钥文件不能与数据库文件使用同一个路径。".to_string());
            return;
        }
        match kdbx::generate_keyfile(&kp, fmt) {
            Ok(()) => {
                self.ck_keyfile = Some(kp);
                self.ck_error = None;
            }
            Err(e) => self.ck_error = Some(format!("生成密钥文件失败：{e}")),
        }
    }
}

impl OnePassApp {
    // ================= 弹窗：设置 =================

    fn ui_settings(&mut self, ctx: &egui::Context) {
        let mut close = false;
        let mut changed = false;
        let mut global_act = GlobalSchemeAct::default();
        theme::modal(ctx, "settings", 560.0, |ui| {
            theme::modal_header(ui, "设置", "偏好设置会立即保存到本机配置文件");
            ui.add_space(12.0);
            let mut c = false;
            egui::ScrollArea::vertical()
                .id_salt("settings_scroll")
                .max_height(430.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());

                    c |= section_card(ui, "外观", |ui| {
                        let mut key = self.config.theme.clone();
                        let changed = theme::appearance_picker(ui, &mut key);
                        if changed {
                            self.config.theme = key;
                        }
                        changed
                    });

                    ui.add_space(10.0);

                    c |= section_card(ui, "通用", |ui| {
                        let mut ch = false;
                        // 托盘相关选项只在有系统托盘时显示（macOS 不创建菜单栏图标）
                        if self.has_tray() {
                            if theme::toggle_row(
                                ui,
                                &mut self.config.minimize_to_tray,
                                "点击关闭按钮时隐藏到系统托盘",
                                "关闭后，红色按钮将直接退出程序（仍会先保存未写入的更改）",
                            ) {
                                ch = true;
                            }
                            if theme::toggle_row(
                                ui,
                                &mut self.config.minimize_on_minimize,
                                "最小化时隐藏到托盘",
                                "在工作区点击黄色按钮或任务栏最小化时隐藏到托盘",
                            ) {
                                ch = true;
                            }
                            if theme::toggle_row(
                                ui,
                                &mut self.config.lock_on_hide,
                                "隐藏到托盘时锁定数据库",
                                "从托盘恢复时需要重新输入主密码",
                            ) {
                                ch = true;
                            }
                            ui.add_space(10.0);
                        }

                        // 空闲自动锁定
                        let cur = self.config.auto_lock_minutes;
                        let mut opts: Vec<(u64, String)> = vec![
                            (0, "关".to_string()),
                            (1, "1 分".to_string()),
                            (5, "5 分".to_string()),
                            (15, "15 分".to_string()),
                            (30, "30 分".to_string()),
                            (60, "60 分".to_string()),
                        ];
                        if !opts.iter().any(|(v, _)| *v == cur) {
                            opts.push((cur, format!("{cur} 分")));
                        }
                        let labels: Vec<&str> = opts.iter().map(|(_, l)| l.as_str()).collect();
                        let mut sel = opts.iter().position(|(v, _)| *v == cur).unwrap_or(0);
                        if choice_row(ui, "空闲自动锁定", &labels, &mut sel) {
                            if let Some((v, _)) = opts.get(sel) {
                                self.config.auto_lock_minutes = *v;
                                ch = true;
                            }
                        }
                        ui.add_space(8.0);

                        // 剪贴板定时清空
                        let cur = self.config.clipboard_clear_seconds;
                        let mut opts: Vec<(u64, String)> = vec![
                            (0, "关".to_string()),
                            (10, "10 秒".to_string()),
                            (20, "20 秒".to_string()),
                            (30, "30 秒".to_string()),
                            (60, "60 秒".to_string()),
                        ];
                        if !opts.iter().any(|(v, _)| *v == cur) {
                            opts.push((cur, format!("{cur} 秒")));
                        }
                        let labels: Vec<&str> = opts.iter().map(|(_, l)| l.as_str()).collect();
                        let mut sel = opts.iter().position(|(v, _)| *v == cur).unwrap_or(0);
                        if choice_row(ui, "复制后清空剪贴板", &labels, &mut sel) {
                            if let Some((v, _)) = opts.get(sel) {
                                self.config.clipboard_clear_seconds = *v;
                                ch = true;
                            }
                        }
                        ch
                    });

                    ui.add_space(10.0);

                    c |= section_card(ui, "云同步", |ui| {
                        let ch = self.ui_sync_section(ui);
                        if ch {
                            self.apply_sync_config_change();
                        }
                        ch
                    });

                    c |= section_card(ui, "Auto-Type 自动输入", |ui| {
                        let mut ch = false;
                        let mut enabled = self.config.autotype_enabled;
                        if theme::toggle_row(
                            ui,
                            &mut enabled,
                            "启用全局热键",
                            &format!(
                                "在任意窗口按 {} 触发向当前前台窗口自动输入（需数据库已解锁）",
                                autotype::HOTKEY_LABEL
                            ),
                        ) {
                            self.config.autotype_enabled = enabled;
                            self.autotype.set_enabled(enabled);
                            ch = true;
                        }
                        if enabled {
                            if let Some(e) = &self.hotkey_error {
                                ui.add_space(6.0);
                                theme::error_banner(ui, e);
                            }
                        }
                        if let Some(hint) = autotype::permission_hint() {
                            let pane = autotype::privacy_pane_label();
                            let env = autotype::permission_env();
                            ui.add_space(6.0);
                            // App Translocation：直接从下载目录 / 压缩包打开时，系统会给应用随机临时路径，
                            // 授权永远记不到真实应用上
                            if env.translocated {
                                theme::error_banner(
                                    ui,
                                    "检测到 OnePass 正从下载目录 / 压缩包临时位置运行（App Translocation），macOS 无法把辅助功能授权记到应用上：请退出 OnePass，把 OnePass.app 拖到「应用程序」文件夹后再打开。",
                                );
                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    if theme::btn(ui, "在访达中显示 OnePass.app", BtnKind::Secondary)
                                        .clicked()
                                    {
                                        autotype::reveal_app_in_finder();
                                    }
                                });
                                ui.add_space(6.0);
                            }
                            theme::error_banner(ui, &hint);
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                if theme::btn(ui, "请求辅助功能权限", BtnKind::Primary).clicked() {
                                    autotype::request_permission_prompt();
                                }
                                if theme::btn(ui, &format!("打开系统设置（{pane}）"), BtnKind::Secondary)
                                    .clicked()
                                {
                                    autotype::open_permission_settings();
                                }
                                if theme::btn(ui, "清除旧授权并重新申请", BtnKind::Secondary)
                                    .clicked()
                                {
                                    let ok = autotype::reset_permission_and_prompt();
                                    self.toast(if ok {
                                        "已清除旧授权记录并弹出授权提示：请到系统设置里把 OnePass 开关打开"
                                    } else {
                                        "清除旧授权失败，请到系统设置里把 OnePass 开关关掉再打开一次"
                                    });
                                }
                                if theme::btn(ui, "重新检测", BtnKind::Ghost).clicked() {
                                    ui.ctx().request_repaint();
                                }
                            });
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "点击「请求辅助功能权限」后系统会弹出授权提示，按提示到「{pane}」中打开 OnePass 的开关即可。若开关已打开但仍提示未授权：点「清除旧授权并重新申请」，再到系统设置里打开开关（旧记录绑定的是旧二进制，与新进程对不上）；仍未生效请退出并重新打开 OnePass。"
                                    ))
                                    .font(theme::regular(11.5))
                                    .color(theme::text3()),
                                )
                                .wrap(),
                            );
                            if !env.exe.is_empty() {
                                ui.add_space(2.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "当前运行位置：{}",
                                            env.exe
                                        ))
                                        .font(theme::regular(11.0))
                                        .color(theme::text3()),
                                    )
                                    .wrap(),
                                );
                            }
                        }
                        // 代码签名类型：决定 macOS 更新版本后辅助功能授权能否保留
                        #[cfg(target_os = "macos")]
                        {
                            let kind = autotype::signing_kind();
                            let note = match kind {
                                autotype::SigningKind::Certificate(name) => format!(
                                    "代码签名：证书「{name}」——macOS 按「应用标识 + 证书」记录辅助功能授权，以后用同一证书签名的新版本会直接沿用授权，无需再进系统设置。"
                                ),
                                autotype::SigningKind::AdHoc => "代码签名：ad-hoc 临时签名——macOS 按二进制哈希记录授权，更新版本后开关看似还开着但实际不对应。运行 scripts/macos-local-signing.sh 生成一张免费的自签名证书，并把 p12 写入仓库 Secrets 后，重建的版本即可跨版本保留授权（见 docs/development.md）。".to_string(),
                                autotype::SigningKind::Unsigned => "代码签名：未签名——macOS 无法持久记录授权，请用 scripts/build-macos.sh 重新打包（会自动签名）。".to_string(),
                            };
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(note)
                                        .font(theme::regular(11.5))
                                        .color(theme::text3()),
                                )
                                .wrap(),
                            );
                        }
                        if theme::toggle_row(
                            ui,
                            &mut self.config.autotype_confirm,
                            "执行前显示确认弹窗",
                            "对齐 MacPass「始终显示确认」：输入前显示目标窗口与条目信息",
                        ) {
                            ch = true;
                        }
                        // 全局方案（根分组）：放在设置里方便不右键侧栏也能改
                        if let Some(open) = self.open.as_ref() {
                            global_act = scheme_ui::global_scheme_section(ui, &open.db);
                        }
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("窗口匹配规则")
                                .font(theme::semibold(12.5))
                                .color(theme::text()),
                        );
                        ui.add_space(2.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "按以下规则比较前台窗口标题与条目，命中多条时弹出选择列表；分值越高排序越靠前。",
                                )
                                .font(theme::regular(11.5))
                                .color(theme::text2()),
                            )
                            .wrap(),
                        );
                        ui.add_space(6.0);
                        if theme::toggle_row(
                            ui,
                            &mut self.config.autotype_match.associations,
                            "窗口序列关联（Window Associations）",
                            "条目或分组自定义窗口标题（精确、通配符 *、/正则/），可绑定专属序列，优先级最高",
                        ) {
                            ch = true;
                        }
                        if theme::toggle_row(
                            ui,
                            &mut self.config.autotype_match.title,
                            "窗口标题与条目标题互相包含",
                            "如条目标题「GitHub」可匹配窗口「Sign in · GitHub」",
                        ) {
                            ch = true;
                        }
                        if theme::toggle_row(
                            ui,
                            &mut self.config.autotype_match.url,
                            "窗口标题包含条目网址",
                            "对齐 MacPass「URL in Title」：窗口标题含完整网址时命中",
                        ) {
                            ch = true;
                        }
                        if theme::toggle_row(
                            ui,
                            &mut self.config.autotype_match.host,
                            "窗口标题包含网址主机名",
                            "如条目网址 github.com 可匹配窗口「GitHub - Google Chrome」",
                        ) {
                            ch = true;
                        }
                        if theme::toggle_row(
                            ui,
                            &mut self.config.autotype_match.tag,
                            "窗口标题包含条目标签",
                            "条目的任一标签出现在窗口标题中即命中",
                        ) {
                            ch = true;
                        }
                        let m = &self.config.autotype_match;
                        let any = m.associations || m.title || m.url || m.host || m.tag;
                        ui.add_space(6.0);
                        if !any {
                            theme::error_banner(
                                ui,
                                "所有匹配规则均已关闭：Auto-Type 热键将不会匹配任何条目。",
                            );
                        } else {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "提示：MacPass 建议为浏览器安装「URL in Title」类扩展，把当前站点域名写进窗口标题，可显著提高匹配准确度。",
                                    )
                                    .font(theme::regular(11.0))
                                    .color(theme::text3()),
                                )
                                .wrap(),
                            );
                        }
                        ch
                    });

                    ui.add_space(10.0);

                    c |= section_card(ui, "软件更新", |ui| {
                        let mut ch = false;
                        if theme::toggle_row(
                            ui,
                            &mut self.config.auto_check_update,
                            "启动时检查更新",
                            "启动后在后台向更新服务器查询新版本，发现后只在工具栏与这里提示，不会自动下载",
                        ) {
                            ch = true;
                        }
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!("当前版本 {}", env!("CARGO_PKG_VERSION")))
                                .font(theme::medium(12.5))
                                .color(theme::text()),
                        );
                        ui.add_space(4.0);
                        let phase = self.update_phase.clone();
                        match &phase {
                            UpdatePhase::Idle => {
                                if update::bases().is_empty() {
                                    status_line(ui, "未配置更新服务器（构建时未注入更新地址）", theme::text2());
                                } else {
                                    status_line(ui, "尚未检查更新", theme::text2());
                                }
                            }
                            UpdatePhase::Checking => {
                                status_line(ui, "正在检查更新…", theme::text2());
                            }
                            UpdatePhase::UpToDate => {
                                status_line(ui, "当前已是最新版本", theme::text2());
                            }
                            UpdatePhase::Available(rel) => {
                                let mut title = format!("发现新版本 v{}", rel.version_name);
                                let badge = rel.update_type_label();
                                if !badge.is_empty() {
                                    title.push_str(&format!("（{badge}）"));
                                }
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(title)
                                            .font(theme::semibold(12.5))
                                            .color(theme::accent()),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(2.0);
                                status_line(
                                    ui,
                                    &format!(
                                        "安装包 {} · {}",
                                        format_bytes(rel.file_size),
                                        update::install_kind_label()
                                    ),
                                    theme::text3(),
                                );
                            }
                            UpdatePhase::Downloading {
                                release,
                                downloaded,
                                total,
                            } => {
                                status_line(ui, &format!("正在下载 v{}…", release.version_name), theme::text2());
                                ui.add_space(4.0);
                                let frac = if *total > 0 {
                                    (*downloaded as f32 / *total as f32).clamp(0.0, 1.0)
                                } else {
                                    0.0
                                };
                                ui.add(
                                    egui::ProgressBar::new(frac)
                                        .desired_width(ui.available_width())
                                        .show_percentage(),
                                );
                                ui.add_space(2.0);
                                status_line(
                                    ui,
                                    &format!("{} / {}", format_bytes(*downloaded), format_bytes(*total)),
                                    theme::text3(),
                                );
                            }
                            UpdatePhase::Installing => {
                                status_line(ui, "正在安装更新并重启…", theme::text2());
                            }
                            UpdatePhase::Failed(e) => {
                                status_line(ui, e, theme::error_text());
                            }
                        }
                        ui.add_space(8.0);
                        let busy = matches!(
                            phase,
                            UpdatePhase::Checking
                                | UpdatePhase::Downloading { .. }
                                | UpdatePhase::Installing
                        );
                        ui.horizontal(|ui| {
                            if matches!(phase, UpdatePhase::Available(_)) {
                                if theme::btn(ui, "立即更新…", BtnKind::Primary).clicked() {
                                    self.show_update = true;
                                }
                                if theme::btn(ui, "重新检查", BtnKind::Secondary).clicked() {
                                    self.start_update_check(ui.ctx());
                                }
                            } else if theme::btn_enabled(ui, "检查更新", BtnKind::Secondary, !busy)
                                .clicked()
                            {
                                self.start_update_check(ui.ctx());
                            }
                        });
                        ch
                    });
                });
            changed = c;
            ui.add_space(8.0);
            ui.label(
                RichText::new(format!(
                    "OnePass {} · 全部数据仅保存在本机 · 数据库格式 KDBX 4.1（AES-256 + Argon2id）",
                    env!("CARGO_PKG_VERSION")
                ))
                    .font(theme::regular(11.0))
                    .color(theme::text3()),
            );
            theme::modal_actions(ui, |ui| {
                if theme::btn(ui, "完成", BtnKind::Primary).clicked() {
                    close = true;
                }
            });
        });
        // 有上层弹窗（方案编辑器 / 恢复确认 / 帮助）时，Esc 先交给它们处理，不关闭设置
        if self.scheme_editor.is_none()
            && self.restore_confirm.is_none()
            && !self.show_scheme_help
            && ctx.input(|i| i.key_pressed(egui::Key::Escape))
        {
            close = true;
        }
        if changed {
            let _ = self.config.save();
        }
        if close {
            self.show_settings = false;
        }
        // 设置面板内的全局方案区块动作（面板保持打开，编辑器/确认/帮助叠在其上）
        if let Some(root) = self.open.as_ref().map(|o| o.db.root().id()) {
            if global_act.edit {
                self.open_scheme_editor(ctx, SchemeTarget::Group(root));
            } else if global_act.restore {
                self.ask_restore_scheme(SchemeTarget::Group(root));
            } else if global_act.help {
                self.show_scheme_help = true;
            }
        }
    }

    // ================= 弹窗：软件更新 =================

    fn ui_update_dialog(&mut self, ctx: &egui::Context) {
        let mut close = false;
        let mut download: Option<update::Release> = None;
        let mut recheck = false;
        let phase = self.update_phase.clone();
        theme::modal(ctx, "update", 500.0, |ui| {
            theme::modal_header(
                ui,
                "软件更新",
                &format!(
                    "当前版本 {} · {}",
                    env!("CARGO_PKG_VERSION"),
                    match update::server_host() {
                        Some(h) => format!("更新服务器 {h}"),
                        None => "未配置更新服务器".to_string(),
                    }
                ),
            );
            ui.add_space(12.0);
            match &phase {
                UpdatePhase::Idle => {
                    status_line(ui, "尚未检查更新", theme::text2());
                }
                UpdatePhase::Checking => {
                    status_line(ui, "正在检查更新服务器…", theme::text2());
                }
                UpdatePhase::UpToDate => {
                    status_line(ui, "当前已是最新版本。", theme::text2());
                }
                UpdatePhase::Available(rel) => {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("v{}", rel.version_name))
                                .font(theme::semibold(16.0))
                                .color(theme::text()),
                        );
                        let badge = rel.update_type_label();
                        if !badge.is_empty() {
                            let color = if rel.update_type == "mandatory" {
                                theme::danger()
                            } else {
                                theme::warn()
                            };
                            ui.label(
                                RichText::new(badge)
                                    .font(theme::semibold(12.0))
                                    .color(color),
                            );
                        }
                    });
                    ui.add_space(4.0);
                    status_line(
                        ui,
                        &format!(
                            "安装包大小 {} · {}",
                            format_bytes(rel.file_size),
                            update::install_kind_label()
                        ),
                        theme::text3(),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("更新内容")
                            .font(theme::semibold(12.5))
                            .color(theme::text()),
                    );
                    ui.add_space(4.0);
                    egui::Frame::new()
                        .fill(theme::field_soft())
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let text = if rel.changelog.trim().is_empty() {
                                "（无更新说明）".to_string()
                            } else {
                                rel.changelog.trim().to_string()
                            };
                            egui::ScrollArea::vertical()
                                .id_salt("update_changelog_scroll")
                                .max_height(200.0)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(text)
                                                .font(theme::regular(12.5))
                                                .color(theme::text()),
                                        )
                                        .wrap(),
                                    );
                                });
                        });
                    ui.add_space(6.0);
                    status_line(
                        ui,
                        "下载完成后会自动校验 SHA-256，然后安装并重启 OnePass。",
                        theme::text3(),
                    );
                }
                UpdatePhase::Downloading {
                    release,
                    downloaded,
                    total,
                } => {
                    status_line(ui, &format!("正在下载 v{}…", release.version_name), theme::text());
                    ui.add_space(8.0);
                    let frac = if *total > 0 {
                        (*downloaded as f32 / *total as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .desired_width(ui.available_width())
                            .show_percentage(),
                    );
                    ui.add_space(4.0);
                    status_line(
                        ui,
                        &format!(
                            "{} / {} · {}",
                            format_bytes(*downloaded),
                            format_bytes(*total),
                            update::install_kind_label()
                        ),
                        theme::text3(),
                    );
                    ui.add_space(4.0);
                    status_line(
                        ui,
                        "下载完成后会自动校验并安装，OnePass 将自动重启，请不要关闭窗口。",
                        theme::text3(),
                    );
                }
                UpdatePhase::Installing => {
                    status_line(ui, "正在安装更新并重启，请稍候…", theme::text());
                }
                UpdatePhase::Failed(e) => {
                    theme::error_banner(ui, e);
                }
            }
            ui.add_space(10.0);
            let mandatory = matches!(&phase, UpdatePhase::Available(r) if r.update_type == "mandatory");
            theme::modal_actions(ui, |ui| match &phase {
                UpdatePhase::Downloading { .. } | UpdatePhase::Installing => {
                    theme::btn_enabled(ui, "正在更新…", BtnKind::Secondary, false);
                }
                UpdatePhase::Available(rel) => {
                    if theme::btn(ui, "立即更新", BtnKind::Primary).clicked() {
                        download = Some(rel.clone());
                    }
                    if !mandatory && theme::btn(ui, "稍后", BtnKind::Secondary).clicked() {
                        close = true;
                    }
                }
                _ => {
                    if theme::btn(ui, "重新检查", BtnKind::Primary).clicked() {
                        recheck = true;
                    }
                    if theme::btn(ui, "关闭", BtnKind::Secondary).clicked() {
                        close = true;
                    }
                }
            });
        });
        // 下载 / 安装中不可关闭；其余状态 Esc 关闭
        if !matches!(
            self.update_phase,
            UpdatePhase::Downloading { .. } | UpdatePhase::Installing
        ) && ctx.input(|i| i.key_pressed(egui::Key::Escape))
        {
            close = true;
        }
        if let Some(rel) = download {
            self.start_update_download(ctx, rel);
        }
        if recheck {
            self.start_update_check(ctx);
        }
        if close {
            self.show_update = false;
        }
    }
}

impl OnePassApp {
    // ================= 弹窗：密码生成器 =================

    fn ui_generator(&mut self, ctx: &egui::Context) {
        let mut close = false;
        let mut regen = false;
        let mut copy = false;
        let mut changed = false;
        theme::modal(ctx, "generator", 440.0, |ui| {
            theme::modal_header(ui, "密码生成器", "使用系统密码学安全随机数生成");
            ui.add_space(12.0);
            // 生成结果显示区
            egui::Frame::new()
                .fill(theme::field_soft())
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::symmetric(14, 12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let empty = self.gen_result.is_empty();
                    let txt = if empty {
                        "请至少勾选一种字符类型".to_string()
                    } else {
                        self.gen_result.clone()
                    };
                    ui.add(
                        egui::Label::new(
                            RichText::new(txt)
                                .font(theme::mono(16.5))
                                .color(if empty { theme::text3() } else { theme::text() }),
                        )
                        .wrap(),
                    );
                });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("长度").font(theme::medium(13.0)).color(theme::text()));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("{} 个字符", self.gen_opts.length))
                            .font(theme::regular(12.5))
                            .color(theme::text2()),
                    );
                });
            });
            if ui
                .add(egui::Slider::new(&mut self.gen_opts.length, 8..=64).show_value(false))
                .changed()
            {
                changed = true;
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new("包含的字符类型")
                    .font(theme::medium(12.0))
                    .color(theme::text2()),
            );
            ui.add_space(2.0);
            if theme::checkbox(ui, &mut self.gen_opts.lower, "小写字母 a–z").changed() {
                changed = true;
            }
            if theme::checkbox(ui, &mut self.gen_opts.upper, "大写字母 A–Z").changed() {
                changed = true;
            }
            if theme::checkbox(ui, &mut self.gen_opts.digits, "数字 0–9").changed() {
                changed = true;
            }
            if theme::checkbox(ui, &mut self.gen_opts.symbols, "符号 !@#$%^&*…").changed() {
                changed = true;
            }
            if theme::checkbox(ui, &mut self.gen_opts.no_ambiguous, "排除易混淆字符（I l 1 O 0 o | ` ' \"）")
                .changed()
            {
                changed = true;
            }
            ui.add_space(10.0);
            theme::modal_actions(ui, |ui| {
                if theme::btn(ui, "关闭", BtnKind::Secondary).clicked() {
                    close = true;
                }
                if theme::btn_ex(
                    ui,
                    "复制密码",
                    BtnKind::Primary,
                    None,
                    Some(Icon::Copy),
                    !self.gen_result.is_empty(),
                )
                .clicked()
                {
                    copy = true;
                }
                if theme::btn_ex(ui, "重新生成", BtnKind::Secondary, None, Some(Icon::Refresh), true)
                    .clicked()
                {
                    regen = true;
                }
            });
            if changed || regen {
                let g = passgen::generate(&self.gen_opts);
                self.gen_result.zeroize();
                self.gen_result = g;
            }
        });
        if copy && !self.gen_result.is_empty() {
            let v = self.gen_result.clone();
            self.copy_text(&v, "生成的密码");
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            close = true;
        }
        if close {
            self.show_generator = false;
            self.config.gen_opts = self.gen_opts.clone();
            let _ = self.config.save();
            self.gen_result.zeroize();
            self.gen_result.clear();
        }
    }

    // ================= 弹窗：Auto-Type 多候选选择 =================

    fn ui_autotype_pick(&mut self, ctx: &egui::Context) {
        let Some(mut pick) = self.at_pick.take() else {
            return;
        };
        let mut chosen: Option<usize> = None;
        let mut cancel = false;
        let enter = self.enter_pressed;
        theme::modal(ctx, "at_pick", 500.0, |ui| {
            theme::modal_header(
                ui,
                "选择要自动输入的条目",
                &format!("目标窗口：{}", truncate(&pick.window_title, 46)),
            );
            ui.add_space(10.0);
            if pick.candidates.len() > 3 {
                let r = theme::input(
                    ui,
                    Id::new("at_pick_filter"),
                    &mut pick.filter,
                    "筛选条目（标题 / 用户名 / 网址 / 标签）",
                    452.0,
                    false,
                    true,
                );
                if pick.focus_filter {
                    r.request_focus();
                    pick.focus_filter = false;
                }
                ui.add_space(8.0);
            }
            let q = pick.filter.trim().to_lowercase();
            let filtered: Vec<usize> = pick
                .candidates
                .iter()
                .enumerate()
                .filter(|(_, c)| {
                    q.is_empty()
                        || c.title.to_lowercase().contains(&q)
                        || c.username.to_lowercase().contains(&q)
                        || c.url.to_lowercase().contains(&q)
                        || c.group_path.to_lowercase().contains(&q)
                        || c.tags.iter().any(|t| t.to_lowercase().contains(&q))
                })
                .map(|(i, _)| i)
                .collect();
            egui::ScrollArea::vertical()
                .id_salt("at_pick_scroll")
                .max_height(300.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if filtered.is_empty() {
                        ui.add_space(16.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new("没有匹配筛选条件的条目")
                                    .font(theme::regular(12.5))
                                    .color(theme::text2()),
                            );
                        });
                        ui.add_space(16.0);
                    } else {
                        for &idx in &filtered {
                            if candidate_row(ui, &pick.candidates[idx]).clicked() {
                                chosen = Some(idx);
                            }
                            ui.add_space(4.0);
                        }
                    }
                });
            ui.add_space(8.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "共 {} 条候选，按匹配分值排序；点击条目或按 Enter 选择第一条，Esc 取消。",
                        pick.candidates.len()
                    ))
                    .font(theme::regular(11.0))
                    .color(theme::text3()),
                )
                .wrap(),
            );
            theme::modal_actions(ui, |ui| {
                if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                    cancel = true;
                }
            });
            if enter && !cancel && chosen.is_none() && !filtered.is_empty() {
                chosen = Some(filtered[0]);
            }
        });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        if let Some(idx) = chosen {
            let c = pick.candidates.swap_remove(idx);
            let hwnd = pick.hwnd;
            let wt = pick.window_title.clone();
            let was_hidden = pick.was_hidden;
            drop(pick.candidates);
            self.at_pick = None;
            self.begin_autotype_entry(ctx, c, hwnd, &wt, was_hidden);
        } else if cancel {
            self.at_pick = None;
            if pick.was_hidden {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.hidden = true;
            }
        } else {
            self.at_pick = Some(pick);
        }
    }
}

impl OnePassApp {
    // ================= 弹窗：Auto-Type 执行前确认 =================

    fn ui_autotype_confirm(&mut self, ctx: &egui::Context) {
        let Some(conf) = self.at_confirm.take() else {
            return;
        };
        let mut ok = false;
        let mut cancel = false;
        let mut edit = false;
        let enter = self.enter_pressed;
        let can_run = match (&conf.plan, &conf.plan_error) {
            (Some(p), _) => p.has_work,
            _ => false,
        };
        theme::modal(ctx, "at_confirm", 480.0, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(46.0, 46.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 23.0, theme::accent_soft());
                theme::draw_icon(ui.painter(), Icon::Keyboard, r.center(), 22.0, theme::accent());
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    theme::modal_header(ui, "确认自动输入", "凭据将被输入到下面的目标窗口，请先确认窗口正确。");
                });
            });
            ui.add_space(12.0);
            egui::Frame::new()
                .fill(theme::field_soft())
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    kv_row(ui, "目标窗口", &truncate(&conf.window_title, 40));
                    kv_row(ui, "条目", &truncate(&conf.entry_title, 34));
                    let user = if conf.username.trim().is_empty() {
                        "（空）".to_string()
                    } else {
                        truncate(&conf.username, 34)
                    };
                    kv_row(ui, "用户名", &user);
                    if !conf.reasons.is_empty() {
                        kv_row(ui, "命中依据", &conf.reasons);
                    }
                });
            ui.add_space(10.0);

            // ---------- 将执行的方案 ----------
            let eff = &conf.effective;
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("将执行的方案")
                        .font(theme::semibold(12.5))
                        .color(theme::text()),
                );
                ui.add_space(2.0);
                ui.label(
                    RichText::new(format!("「{}」", eff.scheme.name.trim()))
                        .font(theme::medium(12.0))
                        .color(theme::text()),
                );
                ui.label(
                    RichText::new(eff.state_label())
                        .font(theme::regular(11.0))
                        .color(if eff.error.is_some() {
                            theme::danger()
                        } else {
                            theme::text2()
                        }),
                );
            });
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new(eff.source_sentence())
                        .font(theme::regular(11.0))
                        .color(theme::text2()),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            egui::Frame::new()
                .fill(theme::field_bg())
                .corner_radius(CornerRadius::same(9))
                .stroke(Stroke::new(1.0, theme::sep()))
                .inner_margin(Margin::symmetric(12, 9))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.set_max_height(190.0);
                    egui::ScrollArea::vertical()
                        .id_salt("at_confirm_plan_scroll")
                        .max_height(190.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            if let Some(err) = &conf.plan_error {
                                theme::error_banner(ui, &format!("当前方案有误，无法执行：{err}"));
                            } else if let Some(plan) = &conf.plan {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&plan.summary)
                                            .font(theme::regular(11.0))
                                            .color(theme::text2()),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(4.0);
                                for line in &plan.lines {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&line.text)
                                                .font(theme::regular(11.5))
                                                .color(if line.will_run {
                                                    theme::text()
                                                } else {
                                                    theme::text3()
                                                }),
                                        )
                                        .wrap(),
                                    );
                                }
                                if let Some(note) = &plan.skipped_note {
                                    ui.add_space(3.0);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(note)
                                                .font(theme::regular(11.0))
                                                .color(theme::warn()),
                                        )
                                        .wrap(),
                                    );
                                }
                                if !plan.has_work {
                                    ui.add_space(4.0);
                                    theme::error_banner(
                                        ui,
                                        "这个方案当前没有可执行的输入步骤（条件都不满足，或只有等待 / 空文本）。",
                                    );
                                }
                            } else {
                                theme::error_banner(ui, "无法编译当前方案。");
                            }
                        });
                });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if theme::btn(ui, "编辑方案…", BtnKind::Ghost).clicked() {
                    edit = true;
                }
                ui.label(
                    RichText::new("改完保存后回到这里，会按最新方案重新预览。")
                        .font(theme::regular(11.0))
                        .color(theme::text3()),
                );
            });
            ui.add_space(8.0);
            ui.add(
                egui::Label::new(
                    RichText::new("输入开始后会显示进度，可随时点「停止输入」；若目标窗口失去焦点，会自动停止且不再继续输入（每一步开始前都会重新校验前台窗口）。")
                        .font(theme::regular(11.0))
                        .color(theme::text3()),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            theme::modal_actions(ui, |ui| {
                if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                    cancel = true;
                }
                if theme::btn_ex(ui, "自动输入", BtnKind::Primary, None, Some(Icon::Keyboard), can_run)
                    .on_disabled_hover_text("当前方案有误或没有可执行的步骤，请先点「编辑方案…」")
                    .clicked()
                {
                    ok = true;
                }
            });
        });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        if edit {
            // 保留确认弹窗内容；打开编辑器，关闭/保存后重新编译并回到这里
            let entry_id = conf.entry_id;
            self.at_confirm_after_edit = Some(conf);
            if !self.open_scheme_editor(ctx, SchemeTarget::Entry(entry_id)) {
                // 编辑器没能打开（例如数据库刚被锁定 / 条目已删除）：把确认弹窗放回去，
                // 不能让 at_confirm_after_edit 悬着导致确认弹窗消失且不再回来。
                if let Some(mut back) = self.at_confirm_after_edit.take() {
                    back.plan_error.get_or_insert_with(|| {
                        SchemeError::whole(
                            "无法打开方案编辑器",
                            "请确认数据库仍处于解锁状态、条目仍然存在后重试",
                        )
                    });
                    self.at_confirm = Some(back);
                }
            }
            return;
        }
        if ok || (enter && !cancel && can_run) {
            let hwnd = conf.hwnd;
            let wt = conf.window_title.clone();
            let et = conf.entry_title.clone();
            self.run_autotype_for(
                ctx,
                conf.entry_id,
                hwnd,
                &conf.effective,
                &wt,
                &et,
                conf.was_hidden,
            );
        } else if cancel {
            if conf.was_hidden {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.hidden = true;
            }
        } else {
            self.at_confirm = Some(conf);
        }
    }
}

// ============================ 通用辅助 ============================

fn section_title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).font(theme::semibold(13.0)).color(theme::text()));
    ui.add_space(8.0);
}

fn section_card<R>(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    theme::card_frame()
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                ui.label(RichText::new(title).font(theme::semibold(13.0)).color(theme::text()));
                ui.add_space(8.0);
                add(ui)
            })
            .inner
        })
        .inner
}

/// 键值行（目标窗口 / 条目 / 用户名…）
fn kv_row(ui: &mut Ui, key: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [64.0, 20.0],
            egui::Label::new(
                RichText::new(key)
                    .font(theme::regular(11.5))
                    .color(theme::text2()),
            ),
        );
        ui.add(
            egui::Label::new(
                RichText::new(value)
                    .font(theme::medium(12.5))
                    .color(theme::text()),
            )
            .wrap(),
        );
    });
    ui.add_space(2.0);
}

/// 左标题 + 右分段控件的选择行
/// 状态说明行（可换行的小号文本）
fn status_line(ui: &mut Ui, text: &str, color: Color32) {
    ui.add(
        egui::Label::new(
            RichText::new(text)
                .font(theme::regular(12.0))
                .color(color),
        )
        .wrap(),
    );
}

fn choice_row(ui: &mut Ui, title: &str, options: &[&str], selected: &mut usize) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).font(theme::medium(13.0)).color(theme::text()));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if theme::segmented(ui, options, selected) {
                changed = true;
            }
        });
    });
    changed
}

fn tag_pill(ui: &mut Ui, text: &str) {
    egui::Frame::new()
        .fill(theme::accent_soft())
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(theme::medium(11.0))
                    .color(theme::tag_text()),
            );
        });
}

fn truncate(s: &str, max: usize) -> String {
    let t = s.trim();
    if t.chars().count() <= max {
        t.to_string()
    } else {
        let mut o: String = t.chars().take(max.saturating_sub(1)).collect();
        o.push('…');
        o
    }
}

fn describe_rules(m: &kdbx::MatchOptions) -> String {
    let mut v: Vec<&str> = Vec::new();
    if m.associations {
        v.push("窗口关联");
    }
    if m.title {
        v.push("标题");
    }
    if m.url {
        v.push("网址");
    }
    if m.host {
        v.push("主机名");
    }
    if m.tag {
        v.push("标签");
    }
    if v.is_empty() {
        return "无（全部关闭）".to_string();
    }
    v.join("、")
}

fn default_new_db_path() -> String {
    if let Some(d) = directories::UserDirs::new() {
        let base = d
            .document_dir()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| d.home_dir().to_path_buf());
        return base.join("passwords.kdbx").to_string_lossy().to_string();
    }
    "passwords.kdbx".to_string()
}

/// 取云端库文件名用于本地保存：去掉路径部分，空值回退为 `vault.kdbx`
fn sanitize_vault_file_name(name: &str) -> String {
    let last = name
        .trim()
        .rsplit(['/', '\\'])
        .find(|s| !s.trim().is_empty())
        .unwrap_or("")
        .trim();
    let cleaned: String = last
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "vault.kdbx".to_string()
    } else {
        cleaned
    }
}

/// 锁定页首次拉取的默认目录：最近使用文件所在目录 → 文档目录 → 主目录 → 当前目录
fn default_sync_download_dir(recent_files: &[String]) -> PathBuf {
    if let Some(p) = recent_files.first() {
        if let Some(dir) = Path::new(p).parent() {
            if !dir.as_os_str().is_empty() && dir.is_dir() {
                return dir.to_path_buf();
            }
        }
    }
    if let Some(d) = directories::UserDirs::new() {
        if let Some(docs) = d.document_dir() {
            if docs.is_dir() {
                return docs.to_path_buf();
            }
        }
        return d.home_dir().to_path_buf();
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// 锁定页选中某个云端库时的默认保存路径
fn default_sync_target(recent_files: &[String], vault: &sync::api::Vault) -> PathBuf {
    let fname = sanitize_vault_file_name(&vault.file_name);
    default_sync_download_dir(recent_files).join(fname)
}

/// 柔和底色的文件条目（图标 + 名称 + 右侧移除按钮）
fn soft_file_row(ui: &mut Ui, icon: Icon, name: &str, tip: Option<&str>, clear: &mut bool) {
    egui::Frame::new()
        .fill(theme::field_soft())
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(15.0, 15.0), Sense::hover());
                theme::draw_icon(ui.painter(), icon, r.center(), 14.0, theme::text2());
                let lab = ui.label(
                    RichText::new(name)
                        .font(theme::regular(12.5))
                        .color(theme::text()),
                );
                if let Some(t) = tip {
                    let _ = lab.on_hover_text(t);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if theme::icon_btn(ui, Icon::X, 22.0, "移除", true).clicked() {
                        *clear = true;
                    }
                });
            });
        });
}

/// 最近使用的数据库行（名称 + 所在目录）
fn recent_row(ui: &mut Ui, name: &str, dir: &str, width: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 28.0), Sense::click());
    let painter = ui.painter().clone();
    let hovered = resp.hovered();
    if hovered {
        painter.rect_filled(rect, CornerRadius::same(6), theme::overlay(8));
    }
    theme::draw_icon(
        &painter,
        Icon::Folder,
        pos2(rect.left() + 14.0, rect.center().y),
        14.0,
        theme::text2(),
    );
    painter.text(
        pos2(rect.left() + 28.0, rect.center().y),
        Align2::LEFT_CENTER,
        truncate(name, 20),
        theme::medium(12.5),
        theme::text(),
    );
    painter.text(
        pos2(rect.right() - 8.0, rect.center().y),
        Align2::RIGHT_CENTER,
        truncate(dir, 28),
        theme::regular(11.0),
        theme::text3(),
    );
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

/// 弹出菜单项（图标 + 文字 + 快捷键提示，悬停为强调色底白字）
fn menu_item(ui: &mut Ui, icon: Icon, label: &str, shortcut: &str) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(204.0, 30.0), Sense::click());
    let hovered = resp.hovered();
    let painter = ui.painter().clone();
    if hovered {
        painter.rect_filled(rect.shrink2(vec2(2.0, 0.0)), CornerRadius::same(6), theme::accent());
    }
    let fg = if hovered { theme::on_accent() } else { theme::text() };
    theme::draw_icon(
        &painter,
        icon,
        pos2(rect.left() + 18.0, rect.center().y),
        15.0,
        fg,
    );
    painter.text(
        pos2(rect.left() + 36.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        theme::regular(13.0),
        fg,
    );
    if !shortcut.is_empty() {
        painter.text(
            pos2(rect.right() - 10.0, rect.center().y),
            Align2::RIGHT_CENTER,
            shortcut,
            theme::regular(11.5),
            if hovered {
                theme::on_accent_alpha(210)
            } else {
                theme::text3()
            },
        );
    }
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

/// Auto-Type 候选条目卡片：标题、用户名 / 分组、右侧命中原因与主机名
fn candidate_row(ui: &mut Ui, c: &AutoTypeCandidate) -> Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 58.0), Sense::click());
    let painter = ui.painter().clone();
    let hovered = resp.hovered();
    let fill = if hovered {
        theme::accent_soft()
    } else {
        theme::subtle_surface()
    };
    painter.rect_filled(rect, CornerRadius::same(9), fill);
    if hovered {
        painter.rect_stroke(
            rect,
            CornerRadius::same(9),
            Stroke::new(1.0, theme::accent_tint(120)),
            StrokeKind::Inside,
        );
    }
    let ic = pos2(rect.left() + 24.0, rect.center().y);
    painter.circle_filled(
        ic,
        15.0,
        if hovered {
            theme::accent_soft_hi()
        } else {
            theme::accent_soft()
        },
    );
    theme::draw_icon(&painter, Icon::Key, ic, 15.0, theme::accent());
    let title = if c.title.trim().is_empty() {
        "（无标题）"
    } else {
        c.title.trim()
    };
    painter.text(
        pos2(rect.left() + 48.0, rect.top() + 19.0),
        Align2::LEFT_CENTER,
        truncate(title, 24),
        theme::semibold(13.5),
        theme::text(),
    );
    let mut sub = String::new();
    if !c.username.is_empty() {
        sub.push_str(&truncate(&c.username, 22));
        sub.push_str("  ·  ");
    }
    sub.push_str(if c.group_path.is_empty() {
        "根分组"
    } else {
        &c.group_path
    });
    painter.text(
        pos2(rect.left() + 48.0, rect.top() + 38.0),
        Align2::LEFT_CENTER,
        truncate(&sub, 40),
        theme::regular(11.5),
        theme::text2(),
    );
    let reasons = c.reasons.join(" · ");
    painter.text(
        pos2(rect.right() - 12.0, rect.top() + 19.0),
        Align2::RIGHT_CENTER,
        reasons,
        theme::medium(11.0),
        theme::accent(),
    );
    if !c.url.trim().is_empty() {
        let host = urlmatch::parse(&c.url)
            .map(|i| i.host)
            .unwrap_or_else(|| c.url.clone());
        painter.text(
            pos2(rect.right() - 12.0, rect.top() + 38.0),
            Align2::RIGHT_CENTER,
            truncate(&host, 22),
            theme::regular(11.0),
            theme::text3(),
        );
    }
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

/// 侧栏行（"全部条目" 或分组）：返回 (行响应, 是否点击了展开箭头)
fn sidebar_row(
    ui: &mut Ui,
    depth: usize,
    key: usize,
    icon: Option<Icon>,
    label: &str,
    count: &str,
    selected: bool,
    collapsed: Option<bool>,
) -> (Response, bool) {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 28.0), Sense::click());
    let painter = ui.painter().clone();
    let hovered = resp.hovered();
    let fg = if selected { theme::on_accent() } else { theme::text() };
    let fg2 = if selected {
        theme::on_accent_alpha(205)
    } else {
        theme::text2()
    };
    let cy = rect.center().y;
    let mut x = rect.left() + 6.0 + depth as f32 * 14.0;
    let mut toggled = false;

    // 展开 / 折叠箭头（独立交互区域，点击不触发选择）
    if let Some(is_collapsed) = collapsed {
        let chev_center = pos2(x + 8.0, cy);
        let chev_rect = Rect::from_center_size(chev_center, vec2(18.0, 20.0));
        let cr = ui.interact(chev_rect, ui.id().with(("sb_toggle", key)), Sense::click());
        if cr.clicked() {
            toggled = true;
        }
        let chev = if is_collapsed {
            Icon::ChevronRight
        } else {
            Icon::ChevronDown
        };
        let cc = if cr.hovered() && !selected { theme::text() } else { fg2 };
        theme::draw_icon(&painter, chev, chev_center, 12.0, cc);
        x += 18.0;
    }

    if selected {
        painter.rect_filled(rect, CornerRadius::same(6), theme::accent());
    } else if hovered {
        painter.rect_filled(rect, CornerRadius::same(6), theme::overlay(9));
    }

    if let Some(ic) = icon {
        theme::draw_icon(&painter, ic, pos2(x + 8.0, cy), 15.0, fg2);
        x += 19.0;
    }

    // 名称（按可用宽度粗略裁剪，避免压到右侧计数）
    let avail = (rect.right() - 34.0 - x - 4.0).max(24.0);
    let approx = (avail / 13.0) as usize;
    let name = if label.chars().count() > approx && approx > 1 {
        format!("{}…", label.chars().take(approx - 1).collect::<String>())
    } else {
        label.to_string()
    };
    painter.text(
        pos2(x, cy),
        Align2::LEFT_CENTER,
        name,
        if selected {
            theme::medium(13.0)
        } else {
            theme::regular(13.0)
        },
        fg,
    );
    painter.text(
        pos2(rect.right() - 8.0, cy),
        Align2::RIGHT_CENTER,
        count,
        theme::regular(11.0),
        fg2,
    );
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    (resp, toggled)
}

/// 条目列表行：圆形图标气泡 + 标题 + 副标题（用户名或主机名）
fn entry_row(ui: &mut Ui, title: &str, sub: &str, selected: bool) -> Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 52.0), Sense::click());
    let painter = ui.painter().clone();
    let hovered = resp.hovered();
    if selected {
        painter.rect_filled(rect, CornerRadius::same(8), theme::accent());
    } else if hovered {
        painter.rect_filled(rect, CornerRadius::same(8), theme::overlay(8));
    }
    let ic = pos2(rect.left() + 22.0, rect.center().y);
    painter.circle_filled(
        ic,
        14.0,
        if selected {
            theme::on_accent_alpha(46)
        } else {
            theme::accent_soft()
        },
    );
    theme::draw_icon(
        &painter,
        Icon::Key,
        ic,
        14.0,
        if selected { theme::on_accent() } else { theme::accent() },
    );
    let t = if title.trim().is_empty() {
        "（无标题）"
    } else {
        title.trim()
    };
    painter.text(
        pos2(rect.left() + 44.0, rect.top() + 18.0),
        Align2::LEFT_CENTER,
        truncate(t, 16),
        theme::semibold(13.5),
        if selected { theme::on_accent() } else { theme::text() },
    );
    painter.text(
        pos2(rect.left() + 44.0, rect.top() + 36.0),
        Align2::LEFT_CENTER,
        truncate(sub, 21),
        theme::regular(11.5),
        if selected {
            theme::on_accent_alpha(210)
        } else {
            theme::text2()
        },
    );
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

/// 侧栏 / 列表顶部的搜索框（放大镜 + 无边框输入框 + 圆角浅灰底）
fn search_box(ui: &mut Ui, id: Id, value: &mut String, hint: &str, focus: bool) -> Response {
    let out = egui::Frame::new()
        .fill(theme::field_soft())
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let (r, _) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
                theme::draw_icon(ui.painter(), Icon::Search, r.center(), 14.0, theme::text3());
                ui.add(
                    egui::TextEdit::singleline(value)
                        .id(id)
                        .frame(egui::Frame::NONE)
                        .hint_text(
                            RichText::new(hint)
                                .font(theme::regular(13.0))
                                .color(theme::text3()),
                        )
                        .font(theme::regular(13.0))
                        .text_color(theme::text())
                        .desired_width(ui.available_width())
                        .vertical_align(Align::Center)
                        .margin(Margin::symmetric(2, 4)),
                )
            })
            .inner
        });
    if focus {
        out.inner.request_focus();
    }
    out.inner
}

// ============================ 托盘与 eframe 入口 ============================

/// macOS 不创建菜单栏图标：tray-icon 在 macOS 上会在右上角状态栏放一个 NSStatusItem，
/// 这里用不到——关闭窗口即退出、最小化交给系统 Dock。
#[cfg(target_os = "macos")]
fn build_tray() -> Option<TrayState> {
    None
}

#[cfg(not(target_os = "macos"))]
fn build_tray() -> Option<TrayState> {
    use tray_icon::TrayIconBuilder;
    use tray_icon::menu::Menu;

    let (rgba, w, h) = theme::icon_rgba(32)?;
    let icon = tray_icon::Icon::from_rgba(rgba, w, h).ok()?;
    let menu = Menu::new();
    let show = MenuItem::with_id(TRAY_SHOW, "显示 OnePass", true, None);
    let lock = MenuItem::with_id(TRAY_LOCK, "锁定数据库", true, None);
    let sep = PredefinedMenuItem::separator();
    let quit = MenuItem::with_id(TRAY_QUIT, "退出", true, None);
    menu.append(&show).ok()?;
    menu.append(&lock).ok()?;
    menu.append(&sep).ok()?;
    menu.append(&quit).ok()?;
    let tray = TrayIconBuilder::new()
        .with_tooltip("OnePass 密码管理器")
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .build()
        .ok()?;
    Some(TrayState {
        _icon: tray,
        _show: show,
        _lock: lock,
        _sep: sep,
        _quit: quit,
    })
}

impl eframe::App for OnePassApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // 跟随系统浅色 / 深色外观（winit 在系统切换时更新 raw.system_theme，并触发重绘）
        theme::sync_system_theme(ctx);
        self.tick(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        let bg = theme::window_bg();
        [
            bg.r() as f32 / 255.0,
            bg.g() as f32 / 255.0,
            bg.b() as f32 / 255.0,
            1.0,
        ]
    }
}







// =====================================================================
// 云同步
// =====================================================================

impl OnePassApp {
    /// 同步引擎是否可用
    fn sync_ready(&self) -> bool {
        self.sync.is_some() && self.config.sync.enabled
    }

    /// 启动（或重启）同步后台线程（使用配置中的地址与令牌）
    fn start_sync_engine(&mut self) {
        let url = self.config.sync.base_url.clone();
        let token = self.config.sync.token.clone();
        self.start_sync_engine_with(&url, &token);
    }

    /// 用指定地址与令牌启动同步后台线程（不修改配置；锁定页连接时使用）
    fn start_sync_engine_with(&mut self, base_url: &str, token: &str) {
        let settings = sync::engine::SyncSettings {
            base_url: base_url.to_string(),
            token: token.to_string(),
            enabled: self.config.sync.enabled,
            device_name: self.config.sync.device_name.clone(),
            baselines: Default::default(),
        };
        let handle = sync::SyncHandle::start(settings);
        self.sync = Some(handle);
        self.sync_engine_creds = (base_url.to_string(), token.to_string());
        self.sync_state = sync::engine::SyncState::Idle;
        self.sync_error = None;
        self.sync_vaults_loaded = false;
    }

    /// 停止同步后台线程
    fn stop_sync_engine(&mut self) {
        self.sync = None;
        self.sync_engine_creds = (String::new(), String::new());
        self.sync_state = sync::engine::SyncState::Disabled;
        self.sync_vaults_loaded = false;
    }

    /// 应用同步配置变化（启停、地址、令牌变更后重新拉起线程）
    fn apply_sync_config_change(&mut self) {
        let enabled = self.config.sync.enabled;
        let has_creds = !self.config.sync.base_url.trim().is_empty()
            && !self.config.sync.token.trim().is_empty();
        if enabled && has_creds {
            if self.sync.is_none() {
                self.start_sync_engine();
            }
            // 拉取账号信息验证凭据，并刷新云端库列表
            self.sync_fetch_account();
            self.sync_fetch_vaults();
        } else if !enabled {
            self.stop_sync_engine();
            self.sync_vaults.clear();
            self.sync_vaults_loaded = false;
            self.sync_account = None;
            self.sync_message = None;
            self.sync_error = None;
            // 设置页关闭同步时保留锁定页的连接弹窗；其它同步弹窗一并关闭
            if !matches!(self.sync_dialog, Some(SyncDialog::LoginFetch { .. })) {
                self.sync_dialog = None;
            }
            self.sync_conflict = None;
        } else {
            // 启用了但缺凭据
            self.stop_sync_engine();
            self.sync_error = Some("请先填写服务器地址与访问令牌".into());
        }
    }

    /// 请求拉取账号信息
    fn sync_fetch_account(&mut self) {
        if let Some(h) = &self.sync {
            h.send(sync::SyncCommand::FetchAccount);
        }
    }

    /// 请求拉取库列表（是否包含回收站由界面开关决定）
    fn sync_fetch_vaults(&mut self) {
        if let Some(h) = &self.sync {
            h.send(sync::SyncCommand::FetchVaults {
                include_deleted: self.sync_show_deleted,
            });
        }
    }

    /// 读取后台消息并更新界面状态
    fn pump_sync(&mut self, ctx: &egui::Context) {
        let Some(handle) = &self.sync else {
            return;
        };
        let messages = handle.poll();
        if messages.is_empty() {
            return;
        }
        for msg in messages {
            match msg {
                sync::SyncMessage::Event(ev) => self.handle_sync_event(ev),
                sync::SyncMessage::Account(me) => {
                    self.sync_account = Some(me);
                    self.sync_error = None;
                    self.login_sync_mark(false);
                }
                sync::SyncMessage::Vaults(vs) => {
                    self.sync_vaults = vs;
                    self.sync_vaults_loaded = true;
                    self.login_sync_mark(true);
                    self.maybe_auto_pull();
                }
                sync::SyncMessage::State(s) => {
                    // 状态由事件单独更新，这里只同步"非忙碌"态
                    if !s.is_busy() {
                        self.sync_state = s;
                    }
                }
                sync::SyncMessage::VaultUpdated(v) => {
                    if let Some(slot) = self.sync_vaults.iter_mut().find(|x| x.id == v.id) {
                        *slot = v;
                    } else {
                        self.sync_vaults.push(v);
                    }
                }
                sync::SyncMessage::VaultDeleted(id) => {
                    self.sync_vaults.retain(|v| v.id != id);
                    // 锁定页弹窗若正选中被删除的库，回到未选择状态
                    if let Some(SyncDialog::LoginFetch {
                        selected,
                        target,
                        target_auto,
                        ..
                    }) = &mut self.sync_dialog
                    {
                        if selected.as_deref() == Some(id.as_str()) {
                            *selected = None;
                            if *target_auto {
                                *target = None;
                            }
                        }
                    }
                    // 解除本地绑定与基线
                    let keys: Vec<String> = self
                        .config
                        .sync
                        .vault_bindings
                        .iter()
                        .filter(|(_, vid)| **vid == id)
                        .map(|(k, _)| k.clone())
                        .collect();
                    for k in keys {
                        self.config.sync.vault_bindings.remove(&k);
                        self.config.sync.synced_versions.remove(&k);
                        self.config.sync.synced_hashes.remove(&k);
                        self.config.sync.synced_keyfile_sha256.remove(&k);
                    }
                    let _ = self.config.save();
                }
                sync::SyncMessage::Versions { vault_id, versions } => {
                    if let Some(SyncDialog::History {
                        vault_id: vid,
                        versions: slot,
                        error,
                        ..
                    }) = &mut self.sync_dialog
                    {
                        if *vid == vault_id {
                            *slot = Some(versions);
                            *error = None;
                        }
                    }
                }
                sync::SyncMessage::Notice(msg) => {
                    self.sync_message = Some(msg.clone());
                    self.toast(msg);
                }
            }
        }
        ctx.request_repaint();
    }

    /// 处理一个同步事件
    fn handle_sync_event(&mut self, ev: sync::engine::SyncEvent) {
        match ev {
            sync::engine::SyncEvent::Busy { stage } => {
                self.sync_state = sync::engine::SyncState::Busy(stage);
            }
            sync::engine::SyncEvent::Idle => {
                if !self.sync_state.is_busy() {
                    self.sync_state = sync::engine::SyncState::Idle;
                }
            }
            sync::engine::SyncEvent::Account(me) => {
                self.sync_account = Some(me);
                self.sync_error = None;
                self.sync_state = sync::engine::SyncState::Idle;
                self.login_sync_mark(false);
            }
            sync::engine::SyncEvent::Vaults(vs) => {
                self.sync_vaults = vs;
                self.sync_vaults_loaded = true;
                self.sync_state = sync::engine::SyncState::Idle;
                self.login_sync_mark(true);
                self.maybe_auto_pull();
            }
            sync::engine::SyncEvent::Synced {
                vault,
                changed,
                db_path,
                message,
            } => {
                self.sync_state = sync::engine::SyncState::Synced {
                    version: vault.version,
                    at: now_secs(),
                };
                self.sync_message = Some(message.clone());
                self.sync_error = None;
                self.sync_conflict = None;
                // 锁定页从云端拉取到本地：关闭弹窗并把文件填回解锁表单
                if self.mode == Mode::Locked {
                    if let Some(path) = db_path.as_deref() {
                        self.finish_login_download(path, &message);
                    }
                }
                // 更新云端库列表缓存
                if let Some(slot) = self.sync_vaults.iter_mut().find(|x| x.id == vault.id) {
                    *slot = vault.clone();
                } else {
                    self.sync_vaults.push(vault.clone());
                }
                // 记录本地绑定与基线：优先用事件携带的本地路径，缺省为当前打开的库
                let path = db_path.or_else(|| self.open.as_ref().map(|o| o.path.clone()));
                if let Some(path) = path {
                    let key = path_key(&path);
                    // 首次上传（CreateVault）后直接按服务端返回的 vault.id 建立绑定
                    self.config
                        .sync
                        .vault_bindings
                        .entry(key.clone())
                        .or_insert_with(|| vault.id.clone());
                    if self.config.sync.vault_bindings.get(&key) == Some(&vault.id) {
                        self.config.sync.synced_versions.insert(key.clone(), vault.version);
                        self.config
                            .sync
                            .synced_hashes
                            .insert(key.clone(), vault.db.sha256.clone());
                        // 更新密钥文件基线（只有当前打开的库才拿得到原始密钥文件字节）
                        let local_kf = self
                            .open
                            .as_ref()
                            .filter(|o| path_key(&o.path) == key)
                            .and_then(|o| o.keyfile.as_ref())
                            .and_then(|p| std::fs::read(p).ok());
                        match (vault.keyfile.is_some(), local_kf) {
                            (true, Some(raw)) => {
                                self.config
                                    .sync
                                    .synced_keyfile_sha256
                                    .insert(key.clone(), sync::api::sha256_hex(&raw));
                            }
                            (false, _) => {
                                self.config.sync.synced_keyfile_sha256.remove(&key);
                            }
                            _ => {}
                        }
                    }
                }
                let _ = self.config.save();
                self.toast(message);
                if changed {
                    self.need_refresh = true;
                }
            }
            sync::engine::SyncEvent::Reloaded {
                vault_id,
                db_path,
                keyfile_path,
                message,
            } => {
                self.sync_message = Some(message.clone());
                self.toast(message);
                let is_current = self
                    .open
                    .as_ref()
                    .map(|o| path_key(&o.path) == path_key(&db_path))
                    .unwrap_or(false);
                if is_current {
                    // 重新从磁盘载入数据库（合并 / 覆盖后的新内容），并更新密钥文件路径
                    let (old_kf, new_kf, pw, res) = {
                        let open = self.open.as_mut().unwrap();
                        let old_kf = open.keyfile.clone();
                        if let Some(kf) = &keyfile_path {
                            open.keyfile = Some(kf.clone());
                        }
                        let pw = open.password.clone();
                        let kf = open.keyfile.clone();
                        let res = kdbx::open_database(&db_path, &pw, kf.as_deref());
                        (old_kf, open.keyfile.clone(), pw, res)
                    };
                    let _ = pw;
                    match res {
                        Ok(db) => {
                            if let Some(open) = &mut self.open {
                                open.db = db;
                                open.dirty = false;
                            }
                            self.selected = None;
                            self.draft.clear_secrets();
                            self.draft = EntryFields::default();
                            self.need_refresh = true;
                            // 合并时可能已还原了新的密钥文件：刷新密钥文件基线
                            let cur_key = self.open.as_ref().map(|o| path_key(&o.path));
                            let raw_kf = self
                                .open
                                .as_ref()
                                .and_then(|o| o.keyfile.as_ref())
                                .and_then(|p| std::fs::read(p).ok());
                            if let (Some(key), Some(raw)) = (cur_key, raw_kf) {
                                if self.config.sync.vault_bindings.get(&key).map(|id| id == &vault_id).unwrap_or(false) {
                                    self.config
                                        .sync
                                        .synced_keyfile_sha256
                                        .insert(key, sync::api::sha256_hex(&raw));
                                    let _ = self.config.save();
                                }
                            }
                        }
                        Err(e) => {
                            // 打不开新文件时恢复原密钥文件路径，避免界面状态错乱
                            if let Some(open) = &mut self.open {
                                open.keyfile = old_kf;
                            }
                            self.sync_error = Some(format!(
                                "同步后重新载入数据库失败（库 {vault_id}，{}）：{e}",
                                new_kf
                                    .as_ref()
                                    .map(|p| p.display().to_string())
                                    .unwrap_or_default()
                            ));
                        }
                    }
                } else if self.mode == Mode::Locked
                    && path_key(Path::new(self.login_path.trim())) == path_key(&db_path)
                {
                    // 首次从云端拉取到本地：填回密钥文件路径并记录密钥文件基线
                    self.login_keyfile = keyfile_path.clone();
                    let key = path_key(&db_path);
                    if self
                        .config
                        .sync
                        .vault_bindings
                        .get(&key)
                        .map(|id| id == &vault_id)
                        .unwrap_or(false)
                    {
                        match &keyfile_path {
                            Some(p) => {
                                if let Ok(raw) = std::fs::read(p) {
                                    self.config
                                        .sync
                                        .synced_keyfile_sha256
                                        .insert(key, sync::api::sha256_hex(&raw));
                                }
                            }
                            None => {
                                self.config.sync.synced_keyfile_sha256.remove(&key);
                            }
                        }
                        let _ = self.config.save();
                    }
                }
            }
            sync::engine::SyncEvent::NeedsUpload { message, .. } => {
                self.sync_message = Some(message.clone());
                self.toast(message);
            }
            sync::engine::SyncEvent::Conflict {
                vault_id,
                remote_version,
                merged: _,
                message,
                conflict_copy,
            } => {
                if let Some(SyncDialog::LoginFetch {
                    downloading, error, ..
                }) = &mut self.sync_dialog
                {
                    if *downloading {
                        *downloading = false;
                        *error = Some(message.clone());
                    }
                }
                self.sync_conflict = Some(SyncConflict {
                    vault_id,
                    remote_version,
                    message: message.clone(),
                    conflict_copy,
                });
                self.toast(message);
                self.sync_state = sync::engine::SyncState::Idle;
            }
            sync::engine::SyncEvent::Failed { message, retryable: _ } => {
                self.sync_error = Some(message.clone());
                self.sync_state = sync::engine::SyncState::Failed(message.clone());
                self.login_sync_fail(&message);
            }
        }
    }

    /// 打开「上传为新库」弹窗
    fn sync_upload_current(&mut self) {
        let Some(open) = &self.open else {
            self.sync_error = Some("请先解锁一个数据库".into());
            return;
        };
        let name = open
            .db
            .meta
            .database_name
            .clone()
            .unwrap_or_else(|| "我的密码库".into());
        self.sync_dialog = Some(SyncDialog::Upload {
            name,
            error: None,
        });
    }

    /// 确认上传当前数据库为新库
    fn start_sync_upload(&mut self, name: &str) -> Result<(), String> {
        if self.open.is_none() {
            return Err("请先解锁一个数据库".into());
        }
        if name.trim().is_empty() {
            return Err("请输入云端库名".into());
        }
        if self.open.as_ref().is_some_and(|o| o.dirty) {
            if let Err(e) = self.persist_open() {
                return Err(format!("保存当前数据库失败：{e}"));
            }
        }
        let Some(open) = &self.open else {
            return Err("请先解锁一个数据库".into());
        };
        let password = open.password.to_string();
        let keyfile_bytes = open
            .keyfile
            .as_ref()
            .and_then(|p| std::fs::read(p).ok());
        let scheme = match sync::engine::keyfile_scheme_for(keyfile_bytes.is_some(), !password.is_empty())
        {
            Some(s) => s,
            None => crate::envelope::Scheme::Master,
        };
        if keyfile_bytes.is_some()
            && scheme == crate::envelope::Scheme::Passphrase
            && self.sync_passphrase.is_empty()
        {
            return Err("纯密钥库需要同步口令来保护密钥文件信封，请先在云同步设置中填写「同步口令」".into());
        }
        let db_path = open.path.clone();
        self.sync_dialog = None;
        if let Some(h) = &self.sync {
            h.send(sync::SyncCommand::CreateVault {
                name: name.trim().to_string(),
                db_path,
                keyfile: keyfile_bytes,
                scheme,
                password,
                passphrase: self.sync_passphrase.clone(),
            });
        }
        Ok(())
    }

    /// 上传当前数据库的新版本
    fn sync_upload_revision(&mut self) {
        if self.open.is_none() {
            self.sync_error = Some("请先解锁一个数据库".into());
            return;
        }
        if !self.flush_dirty_before_sync("上传") {
            return;
        }
        let Some(open) = &self.open else {
            self.sync_error = Some("请先解锁一个数据库".into());
            return;
        };
        let path = open.path.clone();
        let key = path_key(&path);
        let Some(vault_id) = self.config.sync.vault_bindings.get(&key).cloned() else {
            self.sync_error = Some("当前数据库尚未绑定到云端库，请先「上传为新库」".into());
            return;
        };
        let base_version = self
            .config
            .sync
            .synced_versions
            .get(&key)
            .copied()
            .unwrap_or(0);
        let base_sha256 = self
            .config
            .sync
            .synced_hashes
            .get(&key)
            .cloned()
            .unwrap_or_default();
        // 兜底：本地文件与上次同步的云端版本字节完全一致时没有新更改，不再上传新版本
        // （重复按保存已被 save_current 拦住；这里同时防止手动「上传新版本」制造重复版本）
        let local_sha = std::fs::read(&path)
            .ok()
            .map(|b| sync::api::sha256_hex(&b));
        if !local_changed_since_sync(local_sha.as_deref(), Some(base_sha256.as_str())) {
            self.sync_message = Some(format!("本地文件与云端 v{base_version} 完全一致，无需上传"));
            self.toast("本地文件与上次同步的云端版本一致，没有需要上传的更改");
            return;
        }
        let password = open.password.to_string();
        let keyfile_path = open.keyfile.clone();
        let keyfile_bytes = keyfile_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok());
        let remote_has_kf = self
            .sync_vaults
            .iter()
            .find(|v| v.id == vault_id)
            .map(|v| v.keyfile.is_some())
            .unwrap_or(keyfile_bytes.is_some());
        let baseline_kf_sha = self.config.sync.synced_keyfile_sha256.get(&key).cloned();
        let action = sync::engine::keyfile_action_for(
            keyfile_bytes.as_deref(),
            remote_has_kf,
            baseline_kf_sha.as_deref(),
        );
        let scheme = match action {
            sync::api::KeyfileAction::Replace => {
                let sch = sync::engine::keyfile_scheme_for(true, !password.is_empty());
                if sch == Some(crate::envelope::Scheme::Passphrase)
                    && self.sync_passphrase.is_empty()
                {
                    self.sync_error =
                        Some("纯密钥库需要同步口令才能上传密钥文件信封，请先填写「同步口令」".into());
                    return;
                }
                sch
            }
            _ => None,
        };
        if let Some(h) = &self.sync {
            h.send(sync::SyncCommand::UploadRevision {
                vault_id,
                base_version,
                base_sha256,
                db_path: path,
                action,
                keyfile: keyfile_bytes,
                keyfile_path,
                scheme,
                password,
                passphrase: self.sync_passphrase.clone(),
            });
        }
    }

    /// 拉取远端最新版本到当前打开的数据库（条目级合并；`overwrite = true` 时直接覆盖）
    fn sync_download_remote(&mut self, vault_id: &str, passphrase: &str, overwrite: bool) {
        if self.open.is_none() {
            self.sync_error = Some("请先解锁一个数据库".into());
            return;
        }
        // 拉取合并会从磁盘重新打开数据库：先把未保存的草稿落盘，避免刚改的内容被合并前的旧文件覆盖
        if !self.flush_dirty_before_sync("拉取合并") {
            return;
        }
        let Some(open) = &self.open else {
            self.sync_error = Some("请先解锁一个数据库".into());
            return;
        };
        let path = open.path.clone();
        let password = open.password.to_string();
        let keyfile_path = open.keyfile.clone();
        let pass = if passphrase.is_empty() {
            self.sync_passphrase.clone()
        } else {
            passphrase.to_string()
        };
        if let Some(h) = &self.sync {
            h.send(sync::SyncCommand::DownloadRemote {
                vault_id: vault_id.to_string(),
                target: Some(path),
                password,
                keyfile_path,
                with_keyfile: true,
                passphrase: pass,
                overwrite,
            });
        }
    }

    /// 解锁后自动检查云端：当前库已绑定云端且远端版本号高于本地基线时，自动拉取并合并一次
    fn maybe_auto_pull(&mut self) {
        if self.auto_pull_checked || self.mode != Mode::Unlocked {
            return;
        }
        let Some(open) = self.open.as_ref() else {
            return;
        };
        let key = path_key(&open.path);
        let Some(vault_id) = self.config.sync.vault_bindings.get(&key).cloned() else {
            return;
        };
        let Some(vault) = self.sync_vaults.iter().find(|v| v.id == vault_id).cloned() else {
            return;
        };
        self.auto_pull_checked = true;
        if vault.deleted_at.is_some() {
            return;
        }
        let baseline = self
            .config
            .sync
            .synced_versions
            .get(&key)
            .copied()
            .unwrap_or(0);
        if vault.version > baseline {
            self.sync_message = Some(format!(
                "云端有新版本 v{}（本地基线 v{}），正在自动拉取并合并…",
                vault.version, baseline
            ));
            self.sync_download_remote(&vault_id, "", false);
        }
    }

    /// 当前打开库绑定的云端库 ID（未解锁 / 未绑定时为 None）
    fn bound_vault_id(&self) -> Option<String> {
        let open = self.open.as_ref()?;
        self.config
            .sync
            .vault_bindings
            .get(&path_key(&open.path))
            .cloned()
    }

    /// 工具栏「同步」按钮的文案（随状态变化）
    fn sync_quick_label(&self) -> String {
        if self.sync_state.is_busy() {
            "同步中…".into()
        } else if self.sync_error.is_some() {
            "重试同步".into()
        } else {
            "同步".into()
        }
    }

    /// 侧栏底部云同步状态行的文案与状态色
    fn sync_quick_status(&self) -> (String, Color32) {
        if self.sync_state.is_busy() {
            return ("同步中…".into(), theme::accent());
        }
        if self.sync_error.is_some() {
            return ("同步失败，点击重试".into(), theme::danger());
        }
        if self.bound_vault_id().is_none() {
            return ("未绑定云端库".into(), theme::text3());
        }
        let base = self
            .open
            .as_ref()
            .and_then(|o| self.config.sync.synced_versions.get(&path_key(&o.path)))
            .copied()
            .unwrap_or(0);
        match &self.sync_state {
            sync::engine::SyncState::Synced { version, .. } => {
                (format!("已同步 v{version}"), theme::ok())
            }
            _ => (format!("v{base} · 点击同步"), theme::accent()),
        }
    }

    /// 云同步快捷入口的悬停提示
    fn sync_quick_tooltip(&self) -> String {
        let mut s = format!("云同步：{}", self.sync_state.label());
        if let Some(m) = &self.sync_message {
            s.push('\n');
            s.push_str(m);
        }
        if let Some(e) = &self.sync_error {
            s.push('\n');
            s.push_str(e);
        }
        s.push_str("\n点击立即同步：上传本地更改并拉取合并云端新版本");
        s
    }

    /// 主界面快捷同步：本地有未同步更改时上传（云端有新版本会先合并再上传），
    /// 否则拉取远端并合并。离线时可继续本地使用，网络恢复后点一下即可。
    fn quick_sync(&mut self) {
        if self.open.is_none() {
            return;
        }
        if !self.config.sync.enabled {
            self.toast("云同步未启用，请在「设置 → 云同步」中开启");
            self.show_settings = true;
            return;
        }
        if self.sync.is_none() {
            self.toast("同步引擎未启动：请在「设置 → 云同步」填写服务器地址与访问令牌");
            self.show_settings = true;
            return;
        }
        if self.sync_state.is_busy() {
            return;
        }
        let Some(vault_id) = self.bound_vault_id() else {
            self.toast("当前数据库尚未绑定云端库：请在「设置 → 云同步」中「上传为新库」");
            self.show_settings = true;
            return;
        };
        if !self.flush_dirty_before_sync("同步") {
            return;
        }
        let Some(open) = self.open.as_ref() else {
            return;
        };
        let key = path_key(&open.path);
        let local_sha = std::fs::read(&open.path)
            .ok()
            .map(|b| sync::api::sha256_hex(&b));
        let baseline_sha = self.config.sync.synced_hashes.get(&key).map(|s| s.as_str());
        self.sync_error = None;
        if local_changed_since_sync(local_sha.as_deref(), baseline_sha) {
            self.sync_message = Some("正在上传本地更改（若云端有新版本会自动合并）…".into());
            self.sync_upload_revision();
        } else {
            self.sync_message = Some("正在检查云端新版本并合并…".into());
            self.sync_download_remote(&vault_id, "", false);
        }
    }

    /// 把远端库下载到指定文件（新设备拉取 / 另存一份）
    fn sync_download_to_file(&mut self, vault_id: &str, target: PathBuf, passphrase: String) {
        let password = self
            .open
            .as_ref()
            .map(|o| o.password.to_string())
            .unwrap_or_default();
        if let Some(h) = &self.sync {
            h.send(sync::SyncCommand::DownloadRemote {
                vault_id: vault_id.to_string(),
                target: Some(target),
                password,
                keyfile_path: None,
                with_keyfile: true,
                passphrase,
                overwrite: false,
            });
        }
    }

    /// 打开版本历史弹窗
    fn show_sync_history(&mut self, vault_id: &str, name: &str) {
        self.sync_dialog = Some(SyncDialog::History {
            vault_id: vault_id.to_string(),
            name: name.to_string(),
            versions: None,
            requested: false,
            error: None,
        });
    }

    /// 恢复到历史版本（仅允许当前已绑定的库，避免误覆盖当前数据库）
    fn start_sync_restore(
        &mut self,
        vault_id: &str,
        version: i64,
        base_version: i64,
    ) -> Result<(), String> {
        let Some(open) = &self.open else {
            return Err("请先解锁本地数据库后再恢复历史版本".into());
        };
        let key = path_key(&open.path);
        if self.config.sync.vault_bindings.get(&key).map(|s| s.as_str()) != Some(vault_id) {
            return Err("只能把历史版本恢复到当前已绑定的本地数据库".into());
        }
        let db_path = open.path.clone();
        let password = open.password.to_string();
        let keyfile_path = open.keyfile.clone();
        let passphrase = self.sync_passphrase.clone();
        self.sync_dialog = None;
        if let Some(h) = &self.sync {
            h.send(sync::SyncCommand::RestoreVersion {
                vault_id: vault_id.to_string(),
                version,
                base_version,
                db_path,
                password,
                keyfile_path,
                with_keyfile: true,
                passphrase,
            });
        }
        Ok(())
    }

    // ---------------- 锁定页：从同步服务器初始化 ----------------

    /// 打开锁定页的「从同步服务器获取」弹窗；配置里已有地址与令牌时自动尝试连接
    fn open_login_sync_dialog(&mut self) {
        let base_url = self.config.sync.base_url.trim().to_string();
        let token = self.config.sync.token.trim().to_string();
        let passphrase = self.sync_passphrase.clone();
        let master_password = self.login_password.clone();
        let auto = !base_url.is_empty() && !token.is_empty();
        self.sync_dialog = Some(SyncDialog::LoginFetch {
            base_url: base_url.clone(),
            token: token.clone(),
            show_token: false,
            passphrase,
            master_password,
            show_secret: false,
            manual: false,
            connecting: auto,
            connected: false,
            loaded: false,
            selected: None,
            target: None,
            target_auto: true,
            downloading: false,
            error: None,
        });
        if auto {
            self.login_sync_begin_connect(&base_url, &token);
        }
    }

    /// 用指定地址与令牌（重新）连接同步服务器并拉取账号与库列表（不修改配置）
    fn login_sync_begin_connect(&mut self, url: &str, token: &str) {
        let creds = (url.trim().to_string(), token.trim().to_string());
        self.sync_vaults.clear();
        self.sync_vaults_loaded = false;
        self.sync_account = None;
        self.sync_error = None;
        self.sync_message = None;
        self.sync_conflict = None;
        self.sync_state = sync::engine::SyncState::Idle;
        let need_restart = self.sync.is_none() || self.sync_engine_creds != creds;
        if need_restart {
            self.stop_sync_engine();
            self.start_sync_engine_with(&creds.0, &creds.1);
        }
        if let Some(handle) = &self.sync {
            handle.send(sync::SyncCommand::FetchAccount);
            handle.send(sync::SyncCommand::FetchVaults {
                include_deleted: false,
            });
        }
    }

    /// 锁定页连接校验通过：更新弹窗状态；手动连接成功时把凭据写入并启用同步配置
    fn login_sync_mark(&mut self, loaded: bool) {
        let mut persist: Option<(String, String)> = None;
        if let Some(SyncDialog::LoginFetch {
            base_url,
            token,
            manual,
            connecting,
            connected,
            loaded: loaded_flag,
            error,
            ..
        }) = &mut self.sync_dialog
        {
            *connected = true;
            *connecting = false;
            *error = None;
            if loaded {
                *loaded_flag = true;
            }
            if *manual {
                *manual = false;
                persist = Some((base_url.trim().to_string(), token.trim().to_string()));
            }
        }
        if let Some((url, tok)) = persist {
            self.config.sync.base_url = url;
            self.sync_token_input = tok.clone();
            self.config.sync.token = tok;
            self.config.sync.enabled = true;
            let _ = self.config.save();
        }
    }

    /// 锁定页连接 / 下载失败时把错误写回弹窗
    fn login_sync_fail(&mut self, message: &str) {
        if let Some(SyncDialog::LoginFetch {
            connecting,
            connected,
            loaded,
            downloading,
            error,
            ..
        }) = &mut self.sync_dialog
        {
            if *downloading {
                *downloading = false;
                *error = Some(message.to_string());
            } else if *connecting {
                *connecting = false;
                *connected = false;
                *loaded = false;
                *error = Some(message.to_string());
            }
        }
    }

    /// 关闭锁定页连接弹窗后，把后台同步线程恢复为应用配置（丢弃未保存的临时凭据）
    fn login_sync_restore_engine(&mut self) {
        let cfg_creds = (
            self.config.sync.base_url.trim().to_string(),
            self.config.sync.token.trim().to_string(),
        );
        let want = self.config.sync.enabled
            && !cfg_creds.0.is_empty()
            && !cfg_creds.1.is_empty();
        let engine_ok = self.sync.is_some() && self.sync_engine_creds == cfg_creds;
        if engine_ok == want {
            if !want {
                self.stop_sync_engine();
                self.sync_vaults.clear();
                self.sync_account = None;
                self.sync_message = None;
                self.sync_error = None;
            } else if !self.sync_vaults_loaded {
                // 临时清空过列表（打开弹窗时重新拉取失败）：恢复后重新拉一次
                self.sync_fetch_account();
                self.sync_fetch_vaults();
            }
            return;
        }
        self.stop_sync_engine();
        self.sync_vaults.clear();
        self.sync_account = None;
        self.sync_message = None;
        self.sync_error = None;
        if want {
            self.start_sync_engine();
            self.sync_fetch_account();
            self.sync_fetch_vaults();
        } else {
            self.sync_state = sync::engine::SyncState::Disabled;
        }
    }

    /// 发送锁定页的首次拉取命令（新文件落盘并还原密钥文件）
    fn login_sync_start_download(
        &mut self,
        vault_id: String,
        target: PathBuf,
        password: String,
        passphrase: String,
    ) -> Result<(), String> {
        let Some(handle) = &self.sync else {
            return Err("同步连接已断开，请重新连接服务器".into());
        };
        self.sync_passphrase = passphrase.clone();
        self.sync_error = None;
        handle.send(sync::SyncCommand::DownloadRemote {
            vault_id,
            target: Some(target),
            password,
            keyfile_path: None,
            with_keyfile: true,
            passphrase,
            overwrite: false,
        });
        Ok(())
    }

    /// 锁定页下载成功：关闭弹窗并把下载到的文件填回解锁表单、写入同步配置
    fn finish_login_download(&mut self, path: &Path, message: &str) {
        let is_login_download = matches!(
            &self.sync_dialog,
            Some(SyncDialog::LoginFetch {
                downloading: true,
                ..
            })
        );
        if !is_login_download {
            return;
        }
        let Some(SyncDialog::LoginFetch {
            base_url,
            token,
            mut passphrase,
            mut master_password,
            ..
        }) = self.sync_dialog.take()
        else {
            return;
        };
        passphrase.zeroize();
        let url = base_url.trim().to_string();
        let tok = token.trim().to_string();
        if !url.is_empty() && !tok.is_empty() {
            self.config.sync.base_url = url;
            self.sync_token_input = tok.clone();
            self.config.sync.token = tok;
            self.config.sync.enabled = true;
        }
        self.login_path = path.to_string_lossy().to_string();
        self.login_error = None;
        self.login_keyfile = None;
        self.login_notice = Some(format!(
            "{message}；请在下方输入主密码（纯密钥库可直接点击「解锁」）"
        ));
        if !master_password.trim().is_empty() {
            self.login_password.zeroize();
            self.login_password = master_password.clone();
        }
        master_password.zeroize();
        self.login_show_pw = false;
        self.login_focus = true;
        let _ = self.config.save();
    }

    // ---------------- 设置面板中的同步区 ----------------

    /// 绘制设置面板中的「云同步」分区
    fn ui_sync_section(&mut self, ui: &mut Ui) -> bool {
        let mut changed = false;

        // 启用开关
        let mut enabled = self.config.sync.enabled;
        if theme::toggle_row(
            ui,
            &mut enabled,
            "启用云同步",
            "把加密后的密码库同步到你的服务器；主密码与密钥文件明文永远不离开本机",
        ) {
            self.config.sync.enabled = enabled;
            changed = true;
        }
        ui.add_space(8.0);

        // 服务器地址
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("服务器地址")
                    .font(theme::medium(13.0))
                    .color(theme::text()),
            );
        });
        let mut url = self.config.sync.base_url.clone();
        if theme::input(
            ui,
            Id::new(("sync_url",)),
            &mut url,
            "https://example.com/api/winpass/v1",
            ui.available_width(),
            false,
            true,
        )
        .changed()
        {
            self.config.sync.base_url = url.trim().to_string();
            changed = true;
        }
        ui.add_space(6.0);

        // 访问令牌
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("访问令牌")
                    .font(theme::medium(13.0))
                    .color(theme::text()),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::btn(ui, if self.sync_show_token { "隐藏" } else { "显示" }, BtnKind::Ghost)
                    .clicked()
                {
                    self.sync_show_token = !self.sync_show_token;
                }
                let mut tok = self.sync_token_input.clone();
                let resp = theme::input(
                    ui,
                    Id::new(("sync_token",)),
                    &mut tok,
                    "粘贴服务端颁发的访问令牌",
                    ui.available_width(),
                    self.sync_show_token,
                    true,
                );
                if resp.changed() {
                    self.sync_token_input = tok.trim().to_string();
                    self.config.sync.token = self.sync_token_input.clone();
                    changed = true;
                }
            });
        });
        ui.add_space(6.0);

        // 同步口令（纯密钥库 / passphrase 信封）
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("同步口令")
                    .font(theme::medium(13.0))
                    .color(theme::text()),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::btn(
                    ui,
                    if self.sync_show_passphrase { "隐藏" } else { "显示" },
                    BtnKind::Ghost,
                )
                .clicked()
                {
                    self.sync_show_passphrase = !self.sync_show_passphrase;
                }
                let mut pp = self.sync_passphrase.clone();
                theme::input(
                    ui,
                    Id::new(("sync_passphrase",)),
                    &mut pp,
                    "纯密钥库 / passphrase 信封使用（仅本次运行有效）",
                    ui.available_width(),
                    self.sync_show_passphrase,
                    true,
                );
                if pp != self.sync_passphrase {
                    self.sync_passphrase = pp;
                }
            });
        });
        ui.add_space(2.0);
        ui.label(
            RichText::new(
                "主密码 + 密钥文件时，信封用主密码派生；纯密钥库（无主密码）必须设置同步口令，否则密钥文件无法上传/还原。口令只保留在内存中，重启后需重新填写。",
            )
            .font(theme::regular(11.0))
            .color(theme::text3()),
        );
        ui.add_space(6.0);

        // 设备名
        let mut device = self.config.sync.device_name.clone();
        if theme::input(
            ui,
            Id::new(("sync_device",)),
            &mut device,
            "本机名称",
            ui.available_width(),
            false,
            true,
        )
        .changed()
        {
            self.config.sync.device_name = device.trim().to_string();
            changed = true;
        }
        ui.add_space(10.0);

        // 操作按钮
        ui.horizontal(|ui| {
            if theme::btn(ui, "测试连接", BtnKind::Secondary).clicked() {
                self.sync_fetch_account();
            }
            if theme::btn(ui, "刷新库列表", BtnKind::Secondary).clicked() {
                self.sync_fetch_vaults();
            }
            let trash_label = if self.sync_show_deleted {
                "隐藏回收站"
            } else {
                "显示回收站"
            };
            if theme::btn(ui, trash_label, BtnKind::Ghost).clicked() {
                self.sync_show_deleted = !self.sync_show_deleted;
                self.sync_fetch_vaults();
            }
        });

        ui.add_space(10.0);

        // 账号信息
        if let Some(me) = &self.sync_account {
            ui.label(
                RichText::new("已连接")
                    .font(theme::semibold(12.5))
                    .color(theme::accent()),
            );
            ui.add_space(4.0);
            kv_row(ui, "账号", &me.user.name);
            kv_row(ui, "库数量", &me.quota.vault_count.to_string());
            kv_row(ui, "已用空间", &format_bytes(me.quota.used_bytes));
            if let Some(max) = me.limits.max_db_bytes {
                kv_row(ui, "单库上限", &format_bytes(max));
            }
        }

        ui.add_space(6.0);

        // 保存后自动上传
        let mut auto = self.config.sync.auto_sync_on_save;
        if theme::toggle_row(
            ui,
            &mut auto,
            "保存后自动上传",
            "数据库保存成功后自动把新版本同步到云端",
        ) {
            self.config.sync.auto_sync_on_save = auto;
            changed = true;
        }

        ui.add_space(10.0);

        // 当前数据库的同步操作
        if self.mode == Mode::Unlocked {
            let path = self.open.as_ref().map(|o| o.path.clone());
            let (bound, version) = match &path {
                Some(p) => {
                    let key = path_key(p);
                    (
                        self.config.sync.vault_bindings.get(&key).cloned(),
                        self.config.sync.synced_versions.get(&key).copied(),
                    )
                }
                None => (None, None),
            };
            match bound.clone() {
                Some(_) => {
                    ui.label(
                        RichText::new(format!(
                            "当前数据库已绑定云端库（本地基线 v{}）",
                            version.unwrap_or(0)
                        ))
                        .font(theme::regular(12.0))
                        .color(theme::text2()),
                    );
                }
                None => {
                    ui.label(
                        RichText::new("当前数据库尚未绑定云端库")
                            .font(theme::regular(12.0))
                            .color(theme::text2()),
                    );
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if theme::btn(ui, "上传为新库", BtnKind::Primary).clicked() {
                    self.sync_upload_current();
                }
                if theme::btn(ui, "上传新版本", BtnKind::Secondary).clicked() {
                    self.sync_upload_revision();
                }
                if let Some(vid) = bound.clone() {
                    if theme::btn(ui, "拉取并合并", BtnKind::Secondary).clicked() {
                        self.sync_download_remote(&vid, "", false);
                    }
                    if theme::btn(ui, "版本历史", BtnKind::Secondary).clicked() {
                        let name = self
                            .sync_vaults
                            .iter()
                            .find(|v| v.id == vid)
                            .map(|v| v.name.clone())
                            .unwrap_or_else(|| "云端库".to_string());
                        self.show_sync_history(&vid, &name);
                    }
                }
            });
            let pure_keyfile = self
                .open
                .as_ref()
                .map(|o| o.keyfile.is_some() && o.password.is_empty())
                .unwrap_or(false);
            if pure_keyfile && self.sync_passphrase.is_empty() {
                ui.add_space(4.0);
                theme::info_banner(
                    ui,
                    "当前是纯密钥库：请填写上方「同步口令」，否则密钥文件信封无法上传或还原。",
                );
            }
            if bound.is_none() {
                ui.add_space(4.0);
                ui.label(
                    RichText::new("提示：首次使用请点击「上传为新库」；其它设备可在下方云端库列表中「拉取到文件…」。")
                        .font(theme::regular(11.0))
                        .color(theme::text3()),
                );
            }
        }

        // 冲突处理
        if let Some(c) = self.sync_conflict.clone() {
            ui.add_space(8.0);
            theme::error_banner(
                ui,
                &format!("{}（远端当前 v{}）", c.message, c.remote_version),
            );
            if let Some(copy) = &c.conflict_copy {
                ui.label(
                    RichText::new(format!("冲突副本：{}", copy.display()))
                        .font(theme::regular(11.0))
                        .color(theme::text2()),
                );
            }
            ui.horizontal(|ui| {
                if theme::btn(ui, "拉取远端并合并", BtnKind::Primary).clicked() {
                    let vid = c.vault_id.clone();
                    self.sync_conflict = None;
                    self.sync_download_remote(&vid, "", false);
                }
                if theme::btn(ui, "忽略", BtnKind::Ghost).clicked() {
                    self.sync_conflict = None;
                }
            });
        }

        ui.add_space(10.0);

        // 状态与消息
        ui.label(
            RichText::new(format!("同步状态：{}", self.sync_state.label()))
                .font(theme::medium(12.5))
                .color(theme::text()),
        );
        if let Some(msg) = &self.sync_message {
            ui.add_space(4.0);
            theme::info_banner(ui, msg);
        }
        if let Some(err) = &self.sync_error {
            ui.add_space(4.0);
            theme::error_banner(ui, err);
        }

        // 远端库列表
        if !self.sync_vaults.is_empty() {
            ui.add_space(10.0);
            ui.label(
                RichText::new("云端密码库")
                    .font(theme::semibold(12.5))
                    .color(theme::text()),
            );
            ui.add_space(4.0);
            let vaults = self.sync_vaults.clone();
            let current_bound = self.open.as_ref().and_then(|o| {
                self.config
                    .sync
                    .vault_bindings
                    .get(&path_key(&o.path))
                    .cloned()
            });
            let active: Vec<sync::api::Vault> = vaults
                .iter()
                .filter(|v| v.deleted_at.is_none())
                .cloned()
                .collect();
            let deleted: Vec<sync::api::Vault> = vaults
                .iter()
                .filter(|v| v.deleted_at.is_some())
                .cloned()
                .collect();
            for v in &active {
                let is_bound = current_bound.as_deref() == Some(v.id.as_str());
                ui.horizontal(|ui| {
                    let label = if is_bound {
                        format!("{}（当前绑定）", v.name)
                    } else {
                        v.name.clone()
                    };
                    ui.label(
                        RichText::new(label)
                            .font(theme::medium(12.5))
                            .color(theme::text()),
                    );
                    ui.label(
                        RichText::new(format!("v{}", v.version))
                            .font(theme::regular(11.5))
                            .color(theme::text3()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::btn(ui, "删除", BtnKind::Ghost).clicked() {
                            self.sync_dialog = Some(SyncDialog::Delete {
                                vault_id: v.id.clone(),
                                name: v.name.clone(),
                            });
                        }
                        if theme::btn(ui, "重命名", BtnKind::Ghost).clicked() {
                            self.sync_dialog = Some(SyncDialog::Rename {
                                vault_id: v.id.clone(),
                                name: v.name.clone(),
                                error: None,
                            });
                        }
                        if theme::btn(ui, "历史", BtnKind::Ghost).clicked() {
                            self.show_sync_history(&v.id, &v.name);
                        }
                        if theme::btn(ui, "拉取到文件…", BtnKind::Ghost).clicked() {
                            self.sync_dialog = Some(SyncDialog::Download {
                                vaults: vaults.clone(),
                                selected: Some(v.id.clone()),
                                target: None,
                                passphrase: self.sync_passphrase.clone(),
                                error: None,
                            });
                        }
                        if is_bound
                            && theme::btn(ui, "合并到当前", BtnKind::Ghost).clicked()
                        {
                            let vid = v.id.clone();
                            self.sync_download_remote(&vid, "", false);
                        }
                    });
                });
            }
            if !deleted.is_empty() {
                ui.add_space(6.0);
                ui.label(
                    RichText::new("回收站（30 天内可恢复）")
                        .font(theme::semibold(12.0))
                        .color(theme::text2()),
                );
                for v in &deleted {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{}（v{}，已删除）", v.name, v.version))
                                .font(theme::regular(12.0))
                                .color(theme::text3()),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::btn(ui, "恢复", BtnKind::Ghost).clicked() {
                                if let Some(h) = &self.sync {
                                    h.send(sync::SyncCommand::UndeleteVault {
                                        vault_id: v.id.clone(),
                                    });
                                }
                            }
                        });
                    });
                }
            }
        }

        changed
    }

    // ---------------- 同步弹窗 ----------------

    fn ui_sync_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut dlg) = self.sync_dialog.take() else {
            return;
        };
        let mut keep = true;

        match &mut dlg {
            SyncDialog::Upload { name, error } => {
                let mut confirm = false;
                let mut cancel = false;
                theme::modal(ctx, "sync_upload_dialog", 440.0, |ui| {
                    theme::modal_header(
                        ui,
                        "上传当前数据库为新库",
                        "在云端创建新的密码库，并上传当前打开数据库的首个版本",
                    );
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new("云端库名")
                            .font(theme::medium(13.0))
                            .color(theme::text()),
                    );
                    theme::input(
                        ui,
                        Id::new("sync_upload_name"),
                        name,
                        "例如：个人密码库",
                        ui.available_width(),
                        false,
                        true,
                    );
                    if let Some(e) = error.as_ref() {
                        ui.add_space(6.0);
                        theme::error_banner(ui, e);
                    }
                    ui.add_space(8.0);
                    theme::modal_actions(ui, |ui| {
                        if theme::btn(ui, "上传", BtnKind::Primary).clicked() {
                            confirm = true;
                        }
                        if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                            cancel = true;
                        }
                    });
                });
                if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                    cancel = true;
                }
                if confirm {
                    let nm = name.trim().to_string();
                    match self.start_sync_upload(&nm) {
                        Ok(()) => keep = false,
                        Err(e) => {
                            *error = Some(e);
                            keep = true;
                        }
                    }
                } else if cancel {
                    keep = false;
                }
            }
            SyncDialog::Download {
                vaults,
                selected,
                target,
                passphrase,
                error,
            } => {
                let mut confirm = false;
                let mut cancel = false;
                let mut pick_file = false;
                theme::modal(ctx, "sync_download_dialog", 500.0, |ui| {
                    theme::modal_header(
                        ui,
                        "拉取云端库到文件",
                        "下载远端 KDBX 并还原密钥文件到本机指定位置（不会改动当前打开的数据库）",
                    );
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("选择云端库")
                            .font(theme::medium(13.0))
                            .color(theme::text()),
                    );
                    egui::ScrollArea::vertical()
                        .id_salt("sync_dl_list")
                        .max_height(140.0)
                        .show(ui, |ui| {
                            for v in vaults.iter().filter(|v| v.deleted_at.is_none()) {
                                let label = format!(
                                    "{}（v{}，{}）",
                                    v.name,
                                    v.version,
                                    format_bytes(v.db.size)
                                );
                                let is_sel = selected.as_deref() == Some(v.id.as_str());
                                if ui.selectable_label(is_sel, label).clicked() {
                                    *selected = Some(v.id.clone());
                                    if target.is_none() {
                                        // 默认文件名沿用远端库的文件名
                                        let fname = if v.file_name.trim().is_empty() {
                                            "vault.kdbx".to_string()
                                        } else {
                                            v.file_name.clone()
                                        };
                                        if let Some(dir) = self
                                            .open
                                            .as_ref()
                                            .and_then(|o| o.path.parent().map(|p| p.to_path_buf()))
                                        {
                                            *target = Some(dir.join(fname));
                                        }
                                    }
                                }
                            }
                        });
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("保存到")
                            .font(theme::medium(13.0))
                            .color(theme::text()),
                    );
                    ui.horizontal(|ui| {
                        let txt = target
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "尚未选择保存位置".to_string());
                        ui.label(
                            RichText::new(txt)
                                .font(theme::regular(12.0))
                                .color(theme::text2()),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::btn(ui, "选择…", BtnKind::Secondary).clicked() {
                                pick_file = true;
                            }
                        });
                    });
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("同步口令（选填）")
                            .font(theme::medium(13.0))
                            .color(theme::text()),
                    );
                    theme::input(
                        ui,
                        Id::new("sync_dl_passphrase"),
                        passphrase,
                        "远端密钥文件为 passphrase 方案 / 纯密钥库时需要填写",
                        ui.available_width(),
                        false,
                        true,
                    );
                    if let Some(e) = error.as_ref() {
                        ui.add_space(6.0);
                        theme::error_banner(ui, e);
                    }
                    ui.add_space(8.0);
                    theme::modal_actions(ui, |ui| {
                        if theme::btn(ui, "下载", BtnKind::Primary).clicked() {
                            confirm = true;
                        }
                        if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                            cancel = true;
                        }
                    });
                });
                if pick_file {
                    let fname = selected
                        .as_ref()
                        .and_then(|id| vaults.iter().find(|v| &v.id == id))
                        .map(|v| {
                            if v.file_name.trim().is_empty() {
                                "vault.kdbx".to_string()
                            } else {
                                v.file_name.clone()
                            }
                        })
                        .unwrap_or_else(|| "vault.kdbx".to_string());
                    let mut fd = rfd::FileDialog::new()
                        .set_title("保存云端密码库到…")
                        .set_file_name(&fname)
                        .add_filter("KeePass 数据库 (*.kdbx)", &["kdbx"]);
                    if let Some(dir) = target
                        .as_ref()
                        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                        .or_else(|| {
                            self.open
                                .as_ref()
                                .and_then(|o| o.path.parent().map(|d| d.to_path_buf()))
                        })
                    {
                        fd = fd.set_directory(dir);
                    }
                    if let Some(mut p) = fd.save_file() {
                        if p.extension().is_none() {
                            p.set_extension("kdbx");
                        }
                        *target = Some(p);
                    }
                }
                if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                    cancel = true;
                }
                if cancel {
                    keep = false;
                } else if confirm {
                    match (selected.clone(), target.clone()) {
                        (None, _) => *error = Some("请先选择要拉取的云端库".into()),
                        (_, None) => *error = Some("请选择保存位置".into()),
                        (Some(vid), Some(t)) => {
                            let pp = passphrase.clone();
                            keep = false;
                            self.sync_dialog = None;
                            self.sync_download_to_file(&vid, t, pp);
                        }
                    }
                }
            }
            SyncDialog::Rename {
                vault_id,
                name,
                error,
            } => {
                let mut confirm = false;
                let mut cancel = false;
                theme::modal(ctx, "sync_rename_dialog", 420.0, |ui| {
                    theme::modal_header(ui, "重命名云端库", "只修改显示名称，不影响版本号与内容");
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new("新名称")
                            .font(theme::medium(13.0))
                            .color(theme::text()),
                    );
                    theme::input(
                        ui,
                        Id::new("sync_rename_name"),
                        name,
                        "1–120 个字符",
                        ui.available_width(),
                        false,
                        true,
                    );
                    if let Some(e) = error.as_ref() {
                        ui.add_space(6.0);
                        theme::error_banner(ui, e);
                    }
                    ui.add_space(8.0);
                    theme::modal_actions(ui, |ui| {
                        if theme::btn(ui, "保存", BtnKind::Primary).clicked() {
                            confirm = true;
                        }
                        if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                            cancel = true;
                        }
                    });
                });
                if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                    cancel = true;
                }
                if confirm {
                    let nm = name.trim().to_string();
                    if nm.is_empty() {
                        *error = Some("名称不能为空".into());
                    } else {
                        if let Some(h) = &self.sync {
                            h.send(sync::SyncCommand::PatchVault {
                                vault_id: vault_id.clone(),
                                name: Some(nm),
                            });
                        }
                        keep = false;
                    }
                } else if cancel {
                    keep = false;
                }
            }
            SyncDialog::Delete { vault_id, name } => {
                let mut confirm = false;
                let mut cancel = false;
                theme::modal(ctx, "sync_delete_dialog", 420.0, |ui| {
                    theme::modal_header(ui, "删除云端库？", "云端库将进入回收站，30 天内可恢复");
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "「{}」及其全部历史版本会从云端列表移除；本机文件不受影响。",
                                truncate(name, 40)
                            ))
                            .font(theme::regular(13.0))
                            .color(theme::text2()),
                        )
                        .wrap(),
                    );
                    ui.add_space(8.0);
                    theme::modal_actions(ui, |ui| {
                        if theme::btn_ex(
                            ui,
                            "删除云端库",
                            BtnKind::Danger,
                            None,
                            Some(Icon::Trash),
                            true,
                        )
                        .clicked()
                        {
                            confirm = true;
                        }
                        if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                            cancel = true;
                        }
                    });
                });
                if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                    cancel = true;
                }
                if confirm {
                    if let Some(h) = &self.sync {
                        h.send(sync::SyncCommand::DeleteVault {
                            vault_id: vault_id.clone(),
                        });
                    }
                    keep = false;
                } else if cancel {
                    keep = false;
                }
            }
            SyncDialog::History {
                vault_id,
                name,
                versions,
                requested,
                error,
            } => {
                if !*requested {
                    *requested = true;
                    if let Some(h) = &self.sync {
                        h.send(sync::SyncCommand::ListVersions {
                            vault_id: vault_id.clone(),
                            limit: Some(20),
                            before: None,
                        });
                    }
                }
                let vid = vault_id.clone();
                let current_version = self
                    .sync_vaults
                    .iter()
                    .find(|v| v.id == vid)
                    .map(|v| v.version)
                    .unwrap_or(0);
                let is_bound = self
                    .open
                    .as_ref()
                    .map(|o| {
                        self.config
                            .sync
                            .vault_bindings
                            .get(&path_key(&o.path))
                            .map(|id| id == &vid)
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                let mut restore: Option<i64> = None;
                let mut cancel = false;
                let mut reload = false;
                theme::modal(ctx, "sync_history_dialog", 520.0, |ui| {
                    theme::modal_header(
                        ui,
                        &format!("版本历史 · {}", truncate(name, 24)),
                        "每个版本都是不可变的 (KDBX, 密钥文件信封) 快照；恢复会生成一个新版本",
                    );
                    ui.add_space(8.0);
                    if let Some(e) = error.as_ref() {
                        theme::error_banner(ui, e);
                        ui.add_space(4.0);
                    }
                    match versions.as_ref() {
                        None => {
                            ui.label(
                                RichText::new("正在加载版本列表…")
                                    .font(theme::regular(12.5))
                                    .color(theme::text2()),
                            );
                        }
                        Some(list) if list.is_empty() => {
                            ui.label(
                                RichText::new("暂无历史版本")
                                    .font(theme::regular(12.5))
                                    .color(theme::text2()),
                            );
                        }
                        Some(list) => {
                            egui::ScrollArea::vertical()
                                .id_salt("sync_history_scroll")
                                .max_height(250.0)
                                .show(ui, |ui| {
                                    for rev in list {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(format!("v{}", rev.version))
                                                    .font(theme::semibold(13.0))
                                                    .color(theme::text()),
                                            );
                                            let tag = if rev.version == current_version {
                                                "（当前版本）"
                                            } else {
                                                ""
                                            };
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} · {} · {}{}",
                                                    rev.created_at,
                                                    format_bytes(rev.db.size),
                                                    rev.device_name
                                                        .clone()
                                                        .unwrap_or_else(|| "未知设备".into()),
                                                    tag
                                                ))
                                                .font(theme::regular(11.5))
                                                .color(theme::text2()),
                                            );
                                            if rev.version != current_version {
                                                ui.with_layout(
                                                    Layout::right_to_left(Align::Center),
                                                    |ui| {
                                                        if !is_bound {
                                                            ui.label(
                                                                RichText::new("仅绑定当前库可恢复")
                                                                    .font(theme::regular(11.0))
                                                                    .color(theme::text3()),
                                                            );
                                                        } else if theme::btn(
                                                            ui,
                                                            "恢复",
                                                            BtnKind::Secondary,
                                                        )
                                                        .clicked()
                                                        {
                                                            restore = Some(rev.version);
                                                        }
                                                    },
                                                );
                                            }
                                        });
                                    }
                                });
                        }
                    }
                    if !is_bound {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("提示：版本历史只读；恢复到本机前请先把当前打开的数据库绑定到该云端库。")
                                .font(theme::regular(11.0))
                                .color(theme::text3()),
                        );
                    }
                    ui.add_space(8.0);
                    theme::modal_actions(ui, |ui| {
                        if theme::btn(ui, "刷新", BtnKind::Secondary).clicked() {
                            reload = true;
                        }
                        if theme::btn(ui, "关闭", BtnKind::Secondary).clicked() {
                            cancel = true;
                        }
                    });
                });
                if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                    cancel = true;
                }
                if let Some(v) = restore {
                    match self.start_sync_restore(&vid, v, current_version) {
                        Ok(()) => keep = false,
                        Err(e) => {
                            *error = Some(e);
                            keep = true;
                        }
                    }
                } else if reload {
                    *versions = None;
                    *requested = false;
                    keep = true;
                } else if cancel {
                    keep = false;
                }
            }
            SyncDialog::LoginFetch {
                base_url,
                token,
                show_token,
                passphrase,
                master_password,
                show_secret,
                manual,
                connecting,
                connected,
                loaded,
                selected,
                target,
                target_auto,
                downloading,
                error,
            } => {
                let vaults = self.sync_vaults.clone();
                let account_name = self.sync_account.as_ref().map(|m| m.user.name.clone());
                let recent = self.config.recent_files.clone();

                // 列表加载完成后自动选中第一个可用的云端库并填入默认保存位置
                if *loaded {
                    let still_valid = selected
                        .as_ref()
                        .map(|id| {
                            vaults
                                .iter()
                                .any(|v| &v.id == id && v.deleted_at.is_none())
                        })
                        .unwrap_or(false);
                    if !still_valid {
                        *selected = None;
                        if *target_auto {
                            *target = None;
                        }
                    }
                    if selected.is_none() {
                        if let Some(v) = vaults.iter().find(|v| v.deleted_at.is_none()) {
                            *selected = Some(v.id.clone());
                            if *target_auto || target.is_none() {
                                *target = Some(default_sync_target(&recent, v));
                                *target_auto = true;
                            }
                        }
                    }
                }

                let mut do_connect = false;
                let mut do_download = false;
                let mut do_pick = false;
                let mut do_cancel = false;
                theme::modal(ctx, "login_sync_dialog", 520.0, |ui| {
                    theme::modal_header(
                        ui,
                        "从同步服务器获取数据库",
                        "在新设备上连接同步服务器，把云端密码库拉取到本地后再用主密码解锁",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("服务器地址")
                                .font(theme::medium(12.5))
                                .color(theme::text()),
                        );
                        theme::input(
                            ui,
                            Id::new("login_sync_url"),
                            base_url,
                            "https://example.com/api/winpass/v1",
                            ui.available_width(),
                            false,
                            true,
                        );
                    });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("访问令牌")
                                .font(theme::medium(12.5))
                                .color(theme::text()),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::btn(
                                ui,
                                if *show_token { "隐藏" } else { "显示" },
                                BtnKind::Ghost,
                            )
                            .clicked()
                            {
                                *show_token = !*show_token;
                            }
                            theme::input(
                                ui,
                                Id::new("login_sync_token"),
                                token,
                                "粘贴服务端颁发的访问令牌",
                                ui.available_width(),
                                !*show_token,
                                true,
                            );
                        });
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let label = if *connecting { "连接中…" } else { "连接服务器" };
                        if theme::btn_enabled(
                            ui,
                            label,
                            BtnKind::Secondary,
                            !*connecting && !*downloading,
                        )
                        .clicked()
                        {
                            do_connect = true;
                        }
                        if *connecting {
                            ui.label(
                                RichText::new("正在连接服务器并获取库列表…")
                                    .font(theme::regular(11.5))
                                    .color(theme::text2()),
                            );
                        } else if *connected {
                            let who = account_name
                                .clone()
                                .filter(|s| !s.is_empty())
                                .map(|s| format!("已连接：{s}"))
                                .unwrap_or_else(|| "已连接".to_string());
                            ui.label(
                                RichText::new(who)
                                    .font(theme::medium(12.0))
                                    .color(theme::accent()),
                            );
                        }
                    });
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("选择云端库")
                            .font(theme::medium(12.5))
                            .color(theme::text()),
                    );
                    ui.add_space(3.0);
                    if *loaded {
                        let active: Vec<&sync::api::Vault> = vaults
                            .iter()
                            .filter(|v| v.deleted_at.is_none())
                            .collect();
                        if active.is_empty() {
                            ui.label(
                                RichText::new("服务器上还没有密码库。请先在已解锁的设备上「上传为新库」。")
                                    .font(theme::regular(12.0))
                                    .color(theme::text2()),
                            );
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("login_sync_dl_list")
                                .max_height(96.0)
                                .show(ui, |ui| {
                                    for v in active {
                                        let mut label = format!(
                                            "{}（v{}，{}",
                                            v.name,
                                            v.version,
                                            format_bytes(v.db.size)
                                        );
                                        if v.keyfile.is_some() {
                                            label.push_str("，含密钥文件");
                                        }
                                        label.push('）');
                                        let is_sel = selected.as_deref() == Some(v.id.as_str());
                                        if ui.selectable_label(is_sel, label).clicked() {
                                            *selected = Some(v.id.clone());
                                            if *target_auto || target.is_none() {
                                                *target = Some(default_sync_target(&recent, v));
                                                *target_auto = true;
                                            }
                                        }
                                    }
                                });
                        }
                    } else if *connecting {
                        ui.label(
                            RichText::new("正在获取云端库列表…")
                                .font(theme::regular(12.0))
                                .color(theme::text2()),
                        );
                    } else {
                        ui.label(
                            RichText::new("填写服务器地址与访问令牌后点击「连接服务器」，即可选择要拉取的云端库。")
                                .font(theme::regular(12.0))
                                .color(theme::text2()),
                        );
                    }
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("保存到")
                            .font(theme::medium(12.5))
                            .color(theme::text()),
                    );
                    ui.add_space(3.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::btn_enabled(ui, "选择…", BtnKind::Secondary, !*downloading)
                                .clicked()
                            {
                                do_pick = true;
                            }
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                let txt = target
                                    .as_ref()
                                    .map(|p| p.display().to_string())
                                    .unwrap_or_else(|| "选择云端库后自动填入默认位置".to_string());
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(txt.clone())
                                            .font(theme::regular(11.5))
                                            .color(theme::text2()),
                                    )
                                    .truncate(),
                                );
                                resp.on_hover_text(txt);
                            });
                        });
                    });
                    ui.add_space(6.0);
                    ui.columns(2, |cols| {
                        let w0 = cols[0].available_width();
                        cols[0].label(
                            RichText::new("同步口令（选填）")
                                .font(theme::medium(11.5))
                                .color(theme::text2()),
                        );
                        cols[0].add_space(3.0);
                        theme::input(
                            &mut cols[0],
                            Id::new("login_sync_passphrase"),
                            passphrase,
                            "纯密钥库 / passphrase 信封",
                            w0,
                            !*show_secret,
                            true,
                        );
                        let w1 = cols[1].available_width();
                        cols[1].label(
                            RichText::new("主密码（选填）")
                                .font(theme::medium(11.5))
                                .color(theme::text2()),
                        );
                        cols[1].add_space(3.0);
                        theme::input(
                            &mut cols[1],
                            Id::new("login_sync_master"),
                            master_password,
                            "还原密钥文件时使用",
                            w1,
                            !*show_secret,
                            true,
                        );
                    });
                    ui.add_space(2.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new("仅云端库含密钥文件时需要：同步口令保护的填左栏，主密码保护的填右栏（会同时填入解锁框）。")
                                .font(theme::regular(10.5))
                                .color(theme::text3()),
                        )
                        .wrap(),
                    );
                    if let Some(e) = error.as_ref() {
                        ui.add_space(4.0);
                        theme::error_banner(ui, e);
                    }
                    if *downloading {
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new("正在下载并校验云端版本，完成后会自动填入解锁表单…")
                                .font(theme::regular(11.5))
                                .color(theme::text2()),
                        );
                    }
                    ui.add_space(6.0);
                    theme::modal_actions(ui, |ui| {
                        if theme::btn_enabled(
                            ui,
                            if *downloading { "下载中…" } else { "下载到本地" },
                            BtnKind::Primary,
                            *connected && *loaded && selected.is_some() && !*downloading,
                        )
                        .clicked()
                        {
                            do_download = true;
                        }
                        if theme::btn_enabled(ui, "取消", BtnKind::Secondary, !*downloading)
                            .clicked()
                        {
                            do_cancel = true;
                        }
                        if theme::btn(
                            ui,
                            if *show_secret { "隐藏口令" } else { "显示口令" },
                            BtnKind::Ghost,
                        )
                        .clicked()
                        {
                            *show_secret = !*show_secret;
                        }
                    });
                });
                if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && !*downloading {
                    do_cancel = true;
                }

                if do_connect {
                    let url = base_url.trim().to_string();
                    let tok = token.trim().to_string();
                    if url.is_empty() {
                        *error = Some("请填写同步服务器地址".into());
                    } else if tok.is_empty() {
                        *error = Some("请填写访问令牌".into());
                    } else {
                        *base_url = url.clone();
                        *token = tok.clone();
                        *manual = true;
                        *connecting = true;
                        *connected = false;
                        *loaded = false;
                        *downloading = false;
                        *error = None;
                        *selected = None;
                        if *target_auto {
                            *target = None;
                        }
                        self.login_sync_begin_connect(&url, &tok);
                    }
                } else if do_pick {
                    let fname = selected
                        .as_ref()
                        .and_then(|id| vaults.iter().find(|v| &v.id == id))
                        .map(|v| sanitize_vault_file_name(&v.file_name))
                        .unwrap_or_else(|| "vault.kdbx".to_string());
                    let mut fd = rfd::FileDialog::new()
                        .set_title("选择数据库保存位置")
                        .set_file_name(&fname)
                        .add_filter("KeePass 数据库 (*.kdbx)", &["kdbx"]);
                    let dir = target
                        .as_ref()
                        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                        .unwrap_or_else(|| default_sync_download_dir(&recent));
                    if dir.is_dir() {
                        fd = fd.set_directory(dir);
                    }
                    if let Some(mut p) = fd.save_file() {
                        if p.extension().is_none() {
                            p.set_extension("kdbx");
                        }
                        *target = Some(p);
                        *target_auto = false;
                        *error = None;
                    }
                } else if do_download {
                    let want = (
                        base_url.trim().to_string(),
                        token.trim().to_string(),
                    );
                    if self.sync_engine_creds != want || self.sync.is_none() {
                        *error =
                            Some("服务器地址或访问令牌已修改，请先重新点击「连接服务器」".into());
                    } else if let (Some(vid), Some(t)) = (selected.clone(), target.clone()) {
                        let vault_has_kf = vaults
                            .iter()
                            .find(|v| v.id == vid)
                            .map(|v| v.keyfile.is_some())
                            .unwrap_or(false);
                        let kf_path = sync::engine::default_keyfile_path(&t);
                        if t.exists() {
                            *error = Some(format!(
                                "目标文件已存在：{}。请更换保存位置，避免覆盖本地已有数据库。",
                                t.display()
                            ));
                        } else if vault_has_kf && kf_path.exists() {
                            *error = Some(format!(
                                "同目录已存在同名密钥文件：{}。请更换保存位置，避免覆盖已有密钥文件。",
                                kf_path.display()
                            ));
                        } else {
                            let dir_err = t
                                .parent()
                                .filter(|d| !d.as_os_str().is_empty())
                                .map(std::fs::create_dir_all)
                                .and_then(|r| r.err());
                            if let Some(e) = dir_err {
                                *error = Some(format!("无法创建保存目录：{e}"));
                            } else {
                                let pp = passphrase.clone();
                                let pw = master_password.clone();
                                match self.login_sync_start_download(vid, t, pw, pp) {
                                    Ok(()) => {
                                        *downloading = true;
                                        *error = None;
                                    }
                                    Err(e) => {
                                        *error = Some(e);
                                    }
                                }
                            }
                        }
                    }
                } else if do_cancel && !*downloading {
                    passphrase.zeroize();
                    master_password.zeroize();
                    keep = false;
                    self.login_sync_restore_engine();
                }
            }
        }

        if keep && self.sync_dialog.is_none() {
            self.sync_dialog = Some(dlg);
        }
    }
}

/// 取文件路径的稳定标识（用于绑定本地库与云端库）
fn path_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// 调用系统默认浏览器打开网址的命令（按平台选择）
fn open_url_command(target: &str) -> (&'static str, Vec<String>) {
    #[cfg(target_os = "macos")]
    {
        ("open", vec![target.to_string()])
    }
    #[cfg(windows)]
    {
        (
            "rundll32",
            vec!["url.dll,FileProtocolHandler".to_string(), target.to_string()],
        )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        ("xdg-open", vec![target.to_string()])
    }
}

/// 本地文件相对上次同步基线是否有变化：有则上传（409 会自动合并云端再上传），否则拉取合并
fn local_changed_since_sync(local_sha: Option<&str>, synced_sha: Option<&str>) -> bool {
    match (local_sha, synced_sha) {
        (Some(l), Some(s)) if !s.is_empty() => !l.eq_ignore_ascii_case(s),
        _ => true,
    }
}

/// 侧栏底部的云同步快捷入口行（图标 + 状态文案；悬停高亮，点击立即同步）
fn sync_footer_row(ui: &mut Ui, label: &str, color: Color32, busy: bool) -> Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 26.0), Sense::click());
    let painter = ui.painter().clone();
    if resp.hovered() {
        painter.rect_filled(rect, CornerRadius::same(6), theme::overlay(8));
    }
    let cy = rect.center().y;
    theme::draw_icon(
        &painter,
        Icon::Refresh,
        pos2(rect.left() + 13.0, cy),
        14.0,
        color,
    );
    painter.text(
        pos2(rect.left() + 26.0, cy),
        Align2::LEFT_CENTER,
        label,
        theme::regular(11.5),
        if resp.hovered() { theme::text() } else { color },
    );
    if !busy {
        painter.text(
            pos2(rect.right() - 2.0, cy),
            Align2::RIGHT_CENTER,
            "同步",
            theme::regular(10.5),
            theme::accent(),
        );
    }
    resp
}

/// 是否需要把内存数据库写回文件：只有存在未保存修改（或「另存为」强制写入）才写
fn should_write_on_save(dirty: bool, force: bool) -> bool {
    force || dirty
}

/// 保存快捷键的显示文本（macOS 用 ⌘S，其它平台用 Ctrl+S；实际按键统一按 command 修饰键判断）
fn save_key() -> &'static str {
    if cfg!(target_os = "macos") {
        "⌘S"
    } else {
        "Ctrl+S"
    }
}

/// 当前时间戳（秒）
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 把字节数格式化为可读字符串
fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

#[cfg(test)]
mod login_sync_tests {
    use super::*;

    #[test]
    fn picks_platform_browser_command() {
        let target = "https://example.com/a?b=1&c=中文";
        let (cmd, args) = open_url_command(target);
        #[cfg(target_os = "macos")]
        {
            assert_eq!(cmd, "open");
            assert_eq!(args, vec![target.to_string()]);
        }
        #[cfg(windows)]
        {
            assert_eq!(cmd, "rundll32");
            assert_eq!(args, vec!["url.dll,FileProtocolHandler".to_string(), target.to_string()]);
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            assert_eq!(cmd, "xdg-open");
            assert_eq!(args, vec![target.to_string()]);
        }
    }

    #[test]
    fn repeated_save_without_changes_skips_write_and_upload() {
        // 没有未保存修改时按保存键：不写文件、不上传（即使开启保存后自动上传）
        assert!(!should_write_on_save(false, false));
        assert!(should_write_on_save(true, false));
        // 「另存为」即使没有修改也必须写入新路径
        assert!(should_write_on_save(false, true));
        assert!(should_write_on_save(true, true));
    }

    #[test]
    fn quick_sync_uploads_only_when_local_file_differs_from_baseline() {
        assert!(!local_changed_since_sync(Some("abc"), Some("abc")));
        assert!(!local_changed_since_sync(Some("ABC"), Some("abc")));
        assert!(local_changed_since_sync(Some("abc"), Some("def")));
        assert!(local_changed_since_sync(Some("abc"), Some("")));
        assert!(local_changed_since_sync(Some("abc"), None));
        assert!(local_changed_since_sync(None, Some("abc")));
    }

    #[test]
    fn sanitizes_vault_file_name() {
        assert_eq!(sanitize_vault_file_name("passwords.kdbx"), "passwords.kdbx");
        assert_eq!(sanitize_vault_file_name("  my vault.kdbx  "), "my vault.kdbx");
        assert_eq!(sanitize_vault_file_name("../../evil.kdbx"), "evil.kdbx");
        assert_eq!(sanitize_vault_file_name(r"C:\Users\a\personal.kdbx"), "personal.kdbx");
        assert_eq!(sanitize_vault_file_name(""), "vault.kdbx");
        assert_eq!(sanitize_vault_file_name("   "), "vault.kdbx");
        assert_eq!(sanitize_vault_file_name(".."), "vault.kdbx");
        assert_eq!(sanitize_vault_file_name("dir/"), "dir");
    }

    #[test]
    fn default_sync_target_uses_sanitized_name() {
        let v = sync::api::Vault {
            id: "v1".into(),
            name: "个人密码库".into(),
            file_name: "../passwords.kdbx".into(),
            version: 3,
            db: sync::api::BlobInfo {
                size: 2048,
                sha256: String::new(),
                updated_at: String::new(),
            },
            keyfile: None,
            device_name: None,
            created_at: String::new(),
            updated_at: String::new(),
            deleted_at: None,
        };
        let dir = std::env::temp_dir().join("onepass-login-sync-test");
        std::fs::create_dir_all(&dir).unwrap();
        let recent = vec![dir.join("a.kdbx").to_string_lossy().to_string()];
        let target = default_sync_target(&recent, &v);
        assert_eq!(target, dir.join("passwords.kdbx"));
        let empty: Vec<String> = Vec::new();
        let target2 = default_sync_target(&empty, &v);
        assert_eq!(target2.file_name().and_then(|s| s.to_str()), Some("passwords.kdbx"));
    }
}

#[cfg(test)]
mod window_chrome_tests {
    use super::*;

    #[test]
    fn caption_buttons_sit_flush_at_top_right() {
        let top_right = pos2(1180.0, 0.0);
        let rects = theme::caption_button_rects(top_right, TOOLBAR_H);
        assert!(
            (rects[2].right() - top_right.x).abs() < 0.01,
            "关闭按钮应贴住窗口右边缘"
        );
        assert!(
            (rects[0].left() - (top_right.x - theme::CAPTION_BAR_W)).abs() < 0.01,
            "整组宽度应为三个按钮宽"
        );
        for r in rects {
            assert!((r.width() - theme::CAPTION_BTN_W).abs() < 0.01);
            assert_eq!(r.top(), top_right.y);
            assert_eq!(r.bottom(), top_right.y + TOOLBAR_H);
        }
        assert_eq!(rects[0].right(), rects[1].left());
        assert_eq!(rects[1].right(), rects[2].left());
    }

    #[test]
    fn toolbar_right_controls_leave_room_for_caption_buttons() {
        let bar = Rect::from_min_size(pos2(0.0, 0.0), vec2(1180.0, TOOLBAR_H));
        let right = toolbar_right_rect(bar);
        if cfg!(target_os = "macos") {
            assert_eq!(right.right(), bar.right());
        } else {
            let caption = theme::caption_button_rects(pos2(bar.right(), bar.top()), TOOLBAR_H);
            assert!(
                right.right() <= caption[0].left() + 0.01,
                "工具栏右侧控件不应与右上角窗口控制按钮重叠"
            );
        }
    }
}


#[cfg(test)]
mod theme_click_tests {
    use super::*;
    use egui::Pos2;

    impl OnePassApp {
        fn test_instance() -> Self {
            Self {
            config: AppConfig::default(),
            _tray: None,
            tray_queue: Arc::new(Mutex::new(Vec::new())),
            autotype: autotype::start(egui::Context::default(), false),
            hotkey_error: None,
            app_icon: None,
            mode: Mode::Locked,
            open: None,
            login_path: String::new(),
            login_password: String::new(),
            login_keyfile: None,
            login_error: None,
            login_notice: None,
            login_show_pw: false,
            login_focus: true,
            new_path: String::new(),
            new_password: String::new(),
            new_confirm: String::new(),
            new_keyfile: None,
            new_kf_format: KeyfileFormat::XmlV2,
            new_error: None,
            new_info: None,
            new_show_pw: false,
            rows: Vec::new(),
            groups: Vec::new(),
            need_refresh: false,
            selected: None,
            draft: EntryFields::default(),
            draft_group: GroupId::new(),
            show_pw: false,
            show_totp: false,
            search: String::new(),
            filter_group: None,
            collapsed: HashSet::new(),
            sidebar_open: true,
            focus_title: false,
            focus_search: false,
            enter_pressed: false,
            more_open: false,
            confirm_delete: None,
            confirm_delete_group: None,
            group_edit: None,
            show_change_key: false,
            ck_password: String::new(),
            ck_confirm: String::new(),
            ck_keyfile: None,
            ck_error: None,
            ck_show_pw: false,
            ck_focus: false,
            show_settings: false,
            show_generator: false,
            gen_opts: GenOptions::default(),
            gen_result: String::new(),
            at_pick: None,
            at_confirm: None,
            scheme_editor: None,
            restore_confirm: None,
            show_scheme_help: false,
            at_progress: None,
            at_report: None,
            at_confirm_after_edit: None,
            toast: None,
            last_activity: Instant::now(),
            clipboard_deadline: None,
            clipboard_marker: String::new(),
            hidden: false,
            quitting: false,
            maximized: false,
            sync: None,
            sync_state: sync::engine::SyncState::Disabled,
            sync_engine_creds: (String::new(), String::new()),
            sync_vaults: Vec::new(),
            sync_vaults_loaded: false,
            sync_account: None,
            sync_message: None,
            sync_error: None,
            sync_token_input: String::new(),
            sync_show_token: false,
            sync_dialog: None,
            sync_conflict: None,
            sync_passphrase: String::new(),
            sync_show_passphrase: false,
            sync_show_deleted: false,
            auto_pull_checked: false,
            update_phase: UpdatePhase::Idle,
            update_rx: None,
            show_update: false,
            }
        }
    }

    fn text_rects(shapes: &[egui::epaint::ClippedShape]) -> Vec<(String, Rect)> {
        fn walk(shape: &egui::Shape, out: &mut Vec<(String, Rect)>) {
            match shape {
                egui::Shape::Text(t) => out.push((
                    t.galley.text().to_owned(),
                    Rect::from_min_size(t.pos, t.galley.size()),
                )),
                egui::Shape::Vec(v) => {
                    for s in v {
                        walk(s, out);
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        for c in shapes {
            walk(&c.shape, &mut out);
        }
        out
    }

    #[test]
    fn settings_theme_picker_is_clickable() {
        let _guard = theme::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        theme::apply_appearance(&ctx, theme::SYSTEM_KEY);
        let mut app = OnePassApp::test_instance();
        app.show_settings = true;
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(1180.0, 760.0));
        let mut pos = Pos2::ZERO;
        for frame in 0..10 {
            let mut input = egui::RawInput {
                screen_rect: Some(screen),
                time: Some(frame as f64 * 0.05),
                ..Default::default()
            };
            if frame == 5 {
                input.events.push(egui::Event::PointerMoved(pos));
            }
            if frame == 6 {
                input.events.push(egui::Event::PointerMoved(pos));
                input.events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: Default::default(),
                });
            }
            if frame == 7 {
                input.events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: Default::default(),
                });
            }
            let mut out = ctx.run_ui(input, |ui| {
                app.draw(ui);
            });
            if frame == 5 {
                let rects = text_rects(&out.shapes);
                pos = rects
                    .iter()
                    .find(|(t, _)| t == "黑金")
                    .map(|(_, r)| r.center())
                    .expect("黑金 label");
            }
            out.textures_delta.clear();
        }
        assert_eq!(app.config.theme, "gold");
        assert_eq!(theme::appearance_key(), "gold");
        assert_eq!(theme::window_bg(), theme::GOLD.window_bg);
    }
}
