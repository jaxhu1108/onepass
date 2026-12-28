//! 主题：Apple Human Interface Guidelines 在 egui 中的落地，内置浅色 / 深色 / 黑金三套色板。
//!
//! 主题系统是数据驱动的：每套主题 = 一个 `Palette` 常量（全部语义色），登记在 `THEMES` 表里；
//! 界面只通过本模块的语义色函数取色。新增主题只需写一个 `Palette` 并加入 `THEMES`，
//! 设置里的「外观主题」选择行（`appearance_picker`）会自动多出一项。
//!
//! 规范要点（取自 Apple HIG）：
//!   - 字体：正文 13pt，最小 11pt，避免细字重（Regular / Medium / Semibold / Bold）；
//!     英文与中文都使用操作系统的原生界面字体（Windows 10 为 Segoe UI + 微软雅黑 UI，
//!     Windows 11 为 Segoe UI Variable + 微软雅黑 UI，macOS 为 SF Pro + 苹方）；
//!   - 颜色：系统语义色——label `#1D1D1F`、secondaryLabel `#6E6E73`、accent `#007AFF`、
//!     windowBackground `#F5F5F7`、卡片纯白、分隔线 `#E5E5EA`、红 `#FF3B30`、绿 `#34C759`、橙 `#FF9500`；
//!   - 材质：半透明侧栏（vibrancy，透出底层的柔和色晕）、白色卡片 + 细描边 + 轻阴影；
//!   - 布局：8pt 网格、视觉层级、圆角（控件 6~8，卡片 10~12，弹窗 14）；
//!   - 控件：Windows 风格窗口控制按钮（右上角最小化 / 最大化 / 关闭）、macOS 风格开关（Toggle）、复选框、分段控件、
//!     推按钮（重点操作实心强调色，普通操作白底描边）、聚焦时强调色描边 + 光晕；
//!   - 工具栏：不过载，低频操作收进「⋯」溢出菜单。

use std::sync::Arc;
use std::sync::atomic::{AtomicI8, AtomicUsize, Ordering};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily, FontId,
    Id, Layout, Margin, Painter, Pos2, Rect, Response, Sense, Shadow, Shape, Stroke, StrokeKind,
    TextStyle, Ui, Visuals, pos2, vec2,
};

// ============================ 主题色板（浅色 / 深色 / 黑金 …） ============================
//
// 一套主题 = 一个 `Palette` 常量（全部语义色 + 元信息），登记在 `THEMES` 表里。
// 界面与组件只通过下面的语义色函数取色，不直接写死颜色；
// 以后新增主题只需：写一个 `Palette` 常量 → 加进 `THEMES` → 设置里的「外观主题」自动多出一项。

/// 一套主题的完整语义色板 + 元信息
#[derive(Clone, Copy)]
pub struct Palette {
    /// 配置里保存的标识（config.json 的 `theme` 字段）
    pub key: &'static str,
    /// 设置里显示的名称
    pub name: &'static str,
    /// 设置里的一行说明
    pub hint: &'static str,
    /// 是否为深色型主题（跟随系统时决定选深色还是浅色底，也决定 egui 主题槽）
    pub dark: bool,

    pub window_bg: Color32,
    pub card: Color32,
    pub sep: Color32,
    pub border: Color32,
    pub text: Color32,
    pub text2: Color32,
    pub text3: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_pressed: Color32,
    pub accent_soft: Color32,
    pub accent_soft_hi: Color32,
    /// 强调色实心底（选中行 / 主按钮）上的文字与图标色
    pub on_accent: Color32,
    pub danger: Color32,
    pub danger_hover: Color32,
    pub danger_pressed: Color32,
    pub danger_soft: Color32,
    pub danger_soft_hover: Color32,
    pub danger_soft_pressed: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub field_bg: Color32,
    pub field_soft: Color32,
    pub toast_bg: Color32,
    pub sidebar_bg: Color32,
    pub toolbar_bg: Color32,
    pub list_bg: Color32,
    pub subtle_surface: Color32,
    pub info_text: Color32,
    pub error_text: Color32,
    pub tag_text: Color32,
    pub disabled_fill: Color32,
    pub disabled_soft_fill: Color32,
    pub disabled_fg: Color32,
    pub secondary_hover: Color32,
    pub secondary_pressed: Color32,
    pub control_track: Color32,
    pub toggle_off: Color32,
    pub toggle_off_knob: Color32,
    pub toggle_on_knob: Color32,
    pub checkbox_border: Color32,
    /// 悬停 / 按下 / 分隔线的叠加色基色（浅色底用黑、深色底用白、黑金用暖金）
    pub overlay: Color32,
    /// 窗口背景上的三团柔和色晕（让半透明侧栏有层次感）
    pub backdrop: [Color32; 3],
    /// 每层色晕的透明度（叠加 10 层）
    pub backdrop_alpha: u8,
    /// 文本选中高亮底色
    pub selection_bg: Color32,
    /// egui 自带控件（输入框 / 滚动条等）悬停 / 按下底色
    pub hover_bg: Color32,
    pub active_bg: Color32,
    /// 窗口与弹出层阴影的不透明度
    pub shadow_alpha: u8,
    pub popup_shadow_alpha: u8,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

/// 常量半透明色（编译期按预乘 alpha 计算，与 egui `from_rgba_unmultiplied` 同义）
const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Color32 {
    const fn pm(v: u8, a: u8) -> u8 {
        ((v as u16 * a as u16 + 127) / 255) as u8
    }
    Color32::from_rgba_premultiplied(pm(r, a), pm(g, a), pm(b, a), a)
}

/// 浅色（Apple HIG 浅色外观，系统默认）
pub static LIGHT: Palette = Palette {
    key: "light",
    name: "浅色",
    hint: "明亮清爽的浅色外观",
    dark: false,
    window_bg: rgb(0xF5, 0xF5, 0xF7),
    card: Color32::WHITE,
    sep: rgb(0xE5, 0xE5, 0xEA),
    border: rgb(0xD1, 0xD1, 0xD6),
    text: rgb(0x1D, 0x1D, 0x1F),
    text2: rgb(0x6E, 0x6E, 0x73),
    text3: rgb(0x8E, 0x8E, 0x93),
    accent: rgb(0x00, 0x7A, 0xFF),
    accent_hover: rgb(0x1A, 0x88, 0xFF),
    accent_pressed: rgb(0x00, 0x62, 0xCC),
    accent_soft: rgb(0xE8, 0xF2, 0xFF),
    accent_soft_hi: Color32::WHITE,
    on_accent: Color32::WHITE,
    danger: rgb(0xFF, 0x3B, 0x30),
    danger_hover: rgb(0xFF, 0x52, 0x48),
    danger_pressed: rgb(0xD7, 0x00, 0x15),
    danger_soft: rgb(0xFF, 0xEE, 0xED),
    danger_soft_hover: rgb(0xFF, 0xE4, 0xE2),
    danger_soft_pressed: rgb(0xFF, 0xDC, 0xD9),
    ok: rgb(0x34, 0xC7, 0x59),
    warn: rgb(0xFF, 0x95, 0x00),
    warn_soft: rgb(0xFF, 0xF5, 0xE3),
    field_bg: Color32::WHITE,
    field_soft: rgb(0xE9, 0xE9, 0xEE),
    toast_bg: rgb(0x2C, 0x2C, 0x2E),
    sidebar_bg: rgba(0xF3, 0xF3, 0xF7, 0xDC),
    toolbar_bg: rgba(0xF7, 0xF7, 0xFA, 0xE6),
    list_bg: rgb(0xFB, 0xFB, 0xFD),
    subtle_surface: rgb(0xF7, 0xF7, 0xFA),
    info_text: rgb(0x0A, 0x4A, 0x99),
    error_text: rgb(0xB3, 0x26, 0x1E),
    tag_text: rgb(0x0A, 0x5B, 0xC2),
    disabled_fill: rgb(0xE9, 0xE9, 0xEE),
    disabled_soft_fill: rgb(0xF5, 0xF5, 0xF7),
    disabled_fg: rgb(0xA8, 0xA8, 0xAE),
    secondary_hover: rgb(0xF6, 0xF6, 0xF8),
    secondary_pressed: rgb(0xE4, 0xE4, 0xEA),
    control_track: rgb(0xE4, 0xE4, 0xEA),
    toggle_off: rgb(0xE3, 0xE3, 0xE8),
    toggle_off_knob: Color32::WHITE,
    toggle_on_knob: Color32::WHITE,
    checkbox_border: rgb(0xBC, 0xBC, 0xC2),
    overlay: Color32::BLACK,
    backdrop: [
        rgb(0x4A, 0x8D, 0xFF),
        rgb(0x8A, 0x6D, 0xFF),
        rgb(0x3F, 0xBF, 0xD4),
    ],
    backdrop_alpha: 5,
    selection_bg: rgba(0, 122, 255, 70),
    hover_bg: rgb(0xF2, 0xF2, 0xF7),
    active_bg: rgb(0xE6, 0xE6, 0xEC),
    shadow_alpha: 70,
    popup_shadow_alpha: 45,
};

/// 深色（Apple HIG 深色外观）
pub static DARK: Palette = Palette {
    key: "dark",
    name: "深色",
    hint: "沉稳的深色外观",
    dark: true,
    window_bg: rgb(0x1E, 0x1E, 0x20),
    card: rgb(0x2C, 0x2C, 0x2E),
    sep: rgb(0x3A, 0x3A, 0x3C),
    border: rgb(0x54, 0x54, 0x58),
    text: rgb(0xF5, 0xF5, 0xF7),
    text2: rgb(0xA1, 0xA1, 0xA6),
    text3: rgb(0x80, 0x80, 0x86),
    accent: rgb(0x0A, 0x84, 0xFF),
    accent_hover: rgb(0x3A, 0x9B, 0xFF),
    accent_pressed: rgb(0x00, 0x6A, 0xD8),
    accent_soft: rgb(0x12, 0x36, 0x5E),
    accent_soft_hi: rgb(0x1D, 0x49, 0x75),
    on_accent: Color32::WHITE,
    danger: rgb(0xFF, 0x45, 0x3A),
    danger_hover: rgb(0xFF, 0x69, 0x61),
    danger_pressed: rgb(0xB8, 0x2A, 0x22),
    danger_soft: rgb(0x3E, 0x20, 0x1E),
    danger_soft_hover: rgb(0x4D, 0x28, 0x25),
    danger_soft_pressed: rgb(0x5A, 0x2E, 0x2A),
    ok: rgb(0x30, 0xD1, 0x58),
    warn: rgb(0xFF, 0x9F, 0x0A),
    warn_soft: rgb(0x3E, 0x2F, 0x14),
    field_bg: rgb(0x1C, 0x1C, 0x1E),
    field_soft: rgb(0x3A, 0x3A, 0x3C),
    toast_bg: rgb(0x3A, 0x3A, 0x3C),
    sidebar_bg: rgba(0x28, 0x28, 0x2A, 0xE6),
    toolbar_bg: rgba(0x28, 0x28, 0x2A, 0xEE),
    list_bg: rgb(0x23, 0x23, 0x25),
    subtle_surface: rgb(0x32, 0x32, 0x35),
    info_text: rgb(0x8C, 0xC4, 0xFF),
    error_text: rgb(0xFF, 0xA8, 0xA2),
    tag_text: rgb(0x8C, 0xC4, 0xFF),
    disabled_fill: rgb(0x3A, 0x3A, 0x3C),
    disabled_soft_fill: rgb(0x33, 0x33, 0x35),
    disabled_fg: rgb(0x6E, 0x6E, 0x73),
    secondary_hover: rgb(0x3A, 0x3A, 0x3C),
    secondary_pressed: rgb(0x48, 0x48, 0x4A),
    control_track: rgb(0x3A, 0x3A, 0x3C),
    toggle_off: rgb(0x48, 0x48, 0x4A),
    toggle_off_knob: Color32::WHITE,
    toggle_on_knob: Color32::WHITE,
    checkbox_border: rgb(0x6E, 0x6E, 0x73),
    overlay: Color32::WHITE,
    backdrop: [
        rgb(0x4A, 0x8D, 0xFF),
        rgb(0x8A, 0x6D, 0xFF),
        rgb(0x3F, 0xBF, 0xD4),
    ],
    backdrop_alpha: 5,
    selection_bg: rgba(10, 132, 255, 95),
    hover_bg: rgb(0x3A, 0x3A, 0x3C),
    active_bg: rgb(0x48, 0x48, 0x4A),
    shadow_alpha: 110,
    popup_shadow_alpha: 90,
};

/// 黑金（取自应用图标：炭黑底 + 香槟金；暗色型主题）
pub static GOLD: Palette = Palette {
    key: "gold",
    name: "黑金",
    hint: "炭黑底 + 香槟金强调色，沉稳有质感",
    dark: true,
    window_bg: rgb(0x0E, 0x0D, 0x0F),
    card: rgb(0x1B, 0x19, 0x17),
    sep: rgb(0x2E, 0x2A, 0x24),
    border: rgb(0x4E, 0x44, 0x32),
    text: rgb(0xF5, 0xEF, 0xE2),
    text2: rgb(0xB8, 0xAC, 0x95),
    text3: rgb(0x8F, 0x86, 0x74),
    accent: rgb(0xD4, 0xAF, 0x6A),
    accent_hover: rgb(0xE2, 0xC2, 0x7F),
    accent_pressed: rgb(0xB8, 0x94, 0x5A),
    accent_soft: rgb(0x3A, 0x2F, 0x1C),
    accent_soft_hi: rgb(0x4D, 0x3F, 0x24),
    on_accent: rgb(0x1A, 0x14, 0x08),
    danger: rgb(0xFF, 0x45, 0x3A),
    danger_hover: rgb(0xFF, 0x69, 0x61),
    danger_pressed: rgb(0xB8, 0x2A, 0x22),
    danger_soft: rgb(0x3E, 0x20, 0x1E),
    danger_soft_hover: rgb(0x4D, 0x28, 0x25),
    danger_soft_pressed: rgb(0x5A, 0x2E, 0x2A),
    ok: rgb(0x34, 0xC7, 0x59),
    warn: rgb(0xF0, 0xA6, 0x3A),
    warn_soft: rgb(0x3A, 0x2E, 0x18),
    field_bg: rgb(0x12, 0x11, 0x10),
    field_soft: rgb(0x2B, 0x27, 0x21),
    toast_bg: rgb(0x2E, 0x27, 0x1C),
    sidebar_bg: rgba(0x14, 0x12, 0x11, 0xE6),
    toolbar_bg: rgba(0x17, 0x15, 0x13, 0xF0),
    list_bg: rgb(0x12, 0x11, 0x14),
    subtle_surface: rgb(0x24, 0x21, 0x1D),
    info_text: rgb(0xE6, 0xC6, 0x84),
    error_text: rgb(0xFF, 0xA8, 0xA2),
    tag_text: rgb(0xE6, 0xC6, 0x84),
    disabled_fill: rgb(0x2A, 0x26, 0x21),
    disabled_soft_fill: rgb(0x20, 0x1E, 0x1B),
    disabled_fg: rgb(0x7A, 0x72, 0x63),
    secondary_hover: rgb(0x2A, 0x25, 0x1E),
    secondary_pressed: rgb(0x36, 0x30, 0x26),
    control_track: rgb(0x2A, 0x26, 0x20),
    toggle_off: rgb(0x4A, 0x43, 0x36),
    toggle_off_knob: rgb(0xE8, 0xDF, 0xCB),
    toggle_on_knob: rgb(0x1A, 0x14, 0x08),
    checkbox_border: rgb(0x75, 0x6A, 0x54),
    overlay: rgb(0xD9, 0xB8, 0x78),
    backdrop: [
        rgb(0xC9, 0xA2, 0x5A),
        rgb(0x8A, 0x5A, 0x2B),
        rgb(0xE0, 0xB8, 0x6A),
    ],
    backdrop_alpha: 7,
    selection_bg: rgba(212, 175, 106, 80),
    hover_bg: rgb(0x2A, 0x25, 0x1E),
    active_bg: rgb(0x36, 0x30, 0x26),
    shadow_alpha: 140,
    popup_shadow_alpha: 110,
};

/// 全部可选主题（设置里的「外观主题」按此顺序生成，新增主题加一项即可）
pub static THEMES: &[&Palette] = &[&LIGHT, &DARK, &GOLD];

/// 「跟随系统」在 config.json 里的值（也是缺省值）
pub const SYSTEM_KEY: &str = "system";
/// 设置里「跟随系统」选项的显示名
pub const SYSTEM_LABEL: &str = "跟随系统";
const SYSTEM_HINT: &str = "随系统自动切换浅色 / 深色";

/// 当前生效色板在 `THEMES` 中的下标
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
/// 用户选择：-1 = 跟随系统，否则为 `THEMES` 下标
static PREFERENCE: AtomicI8 = AtomicI8::new(-1);

/// 当前生效的主题色板
pub fn active() -> &'static Palette {
    let i = ACTIVE.load(Ordering::Relaxed).min(THEMES.len() - 1);
    THEMES[i]
}

/// 全部可选主题
pub fn themes() -> &'static [&'static Palette] {
    THEMES
}

/// 当前是否处于深色型主题（浅色 / 深色 / 黑金都按 `Palette::dark` 判定）
pub fn is_dark() -> bool {
    active().dark
}

/// 按 key 归一化配置值：未知或空值回落到「跟随系统」
fn normalize_key(key: &str) -> &'static str {
    let k = key.trim();
    for p in THEMES {
        if p.key.eq_ignore_ascii_case(k) {
            return p.key;
        }
    }
    SYSTEM_KEY
}

/// 当前用户选择（配置里保存的 key）
pub fn appearance_key() -> &'static str {
    match PREFERENCE.load(Ordering::Relaxed) {
        i if i >= 0 => THEMES[(i as usize).min(THEMES.len() - 1)].key,
        _ => SYSTEM_KEY,
    }
}

/// 某个外观选项的一行说明（设置页用）
pub fn appearance_hint(key: &str) -> &'static str {
    let k = normalize_key(key);
    THEMES
        .iter()
        .find(|p| p.key == k)
        .map(|p| p.hint)
        .unwrap_or(SYSTEM_HINT)
}

/// 设置某个外观选项：立即切换调色板、egui 主题槽并重建控件样式
pub fn apply_appearance(ctx: &egui::Context, key: &str) {
    let k = normalize_key(key);
    let pref = THEMES.iter().position(|p| p.key == k);
    PREFERENCE.store(pref.map(|i| i as i8).unwrap_or(-1), Ordering::Relaxed);
    match pref {
        Some(i) => {
            let pal = THEMES[i];
            ctx.set_theme(if pal.dark {
                egui::ThemePreference::Dark
            } else {
                egui::ThemePreference::Light
            });
            ACTIVE.store(i, Ordering::Relaxed);
            install_styles(ctx, pal);
        }
        None => {
            ctx.set_theme(egui::ThemePreference::System);
            let pal = system_palette(ctx);
            ACTIVE.store(palette_index(pal), Ordering::Relaxed);
            install_styles(ctx, pal);
        }
    }
}

/// 跟随系统时按 egui 解析出的当前主题选色板
fn system_palette(ctx: &egui::Context) -> &'static Palette {
    if ctx.theme() == egui::Theme::Dark || ctx.system_theme() == Some(egui::Theme::Dark) {
        &DARK
    } else {
        &LIGHT
    }
}

fn palette_index(pal: &Palette) -> usize {
    THEMES
        .iter()
        .position(|p| std::ptr::eq(*p, pal))
        .unwrap_or(0)
}

/// 直接切换深浅色板（「跟随系统」状态被清除，后续 `sync_system_theme` 按 egui 当前主题走）
pub fn set_dark_mode(dark: bool) -> bool {
    PREFERENCE.store(-1, Ordering::Relaxed);
    let idx = if dark { 1 } else { 0 };
    ACTIVE.swap(idx, Ordering::Relaxed) != idx
}

/// 跟随系统外观：按用户偏好（跟随系统 / 指定主题）与系统主题同步当前色板；
/// 色板变化时重建控件样式。返回是否发生变化
pub fn sync_system_theme(ctx: &egui::Context) -> bool {
    let pal: &'static Palette = match PREFERENCE.load(Ordering::Relaxed) {
        i if i >= 0 => THEMES[(i as usize).min(THEMES.len() - 1)],
        _ => system_palette(ctx),
    };
    let idx = palette_index(pal);
    if ACTIVE.swap(idx, Ordering::Relaxed) != idx {
        install_styles(ctx, pal);
        true
    } else {
        false
    }
}

/// 按当前外观在两色之间取值（用于不区分主题的细节；只区分深浅时使用）
pub fn adapt(light: Color32, dark: Color32) -> Color32 {
    if is_dark() { dark } else { light }
}

/// 半透明叠加色：基色取当前主题的 `overlay`（浅色底黑、深色底白、黑金暖金）
pub fn overlay(alpha: u8) -> Color32 {
    let o = active().overlay;
    Color32::from_rgba_unmultiplied(o.r(), o.g(), o.b(), alpha)
}

/// 窗口背景（windowBackground）
pub fn window_bg() -> Color32 {
    active().window_bg
}
/// 卡片 / 弹窗底色（elevated surface）
pub fn card() -> Color32 {
    active().card
}
/// 分隔线（separator，发丝线）
pub fn sep() -> Color32 {
    active().sep
}
/// 控件描边
pub fn border() -> Color32 {
    active().border
}
/// 主文本（label）
pub fn text() -> Color32 {
    active().text
}
/// 次级文本（secondaryLabel）
pub fn text2() -> Color32 {
    active().text2
}
/// 三级文本 / 占位符（tertiaryLabel）
pub fn text3() -> Color32 {
    active().text3
}
/// 系统强调色（黑金主题为香槟金）
pub fn accent() -> Color32 {
    active().accent
}
pub fn accent_hover() -> Color32 {
    active().accent_hover
}
pub fn accent_pressed() -> Color32 {
    active().accent_pressed
}
/// 强调色淡底（选中态 / 信息条 / 标签）
pub fn accent_soft() -> Color32 {
    active().accent_soft
}
/// 强调色半透明（聚焦光晕 / 描边）
pub fn accent_tint(alpha: u8) -> Color32 {
    let a = accent();
    Color32::from_rgba_unmultiplied(a.r(), a.g(), a.b(), alpha)
}
/// 强调淡底上的圆形图标底（悬停时比底色更亮一档）
pub fn accent_soft_hi() -> Color32 {
    active().accent_soft_hi
}
/// 强调色实心底（主按钮 / 选中行）上的文字与图标色（黑金主题为深色）
pub fn on_accent() -> Color32 {
    active().on_accent
}
/// 强调色实心底上的半透明文字 / 图标色
pub fn on_accent_alpha(alpha: u8) -> Color32 {
    let c = on_accent();
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), alpha)
}
/// systemRed（破坏性操作 / 错误）
pub fn danger() -> Color32 {
    active().danger
}
pub fn danger_hover() -> Color32 {
    active().danger_hover
}
pub fn danger_pressed() -> Color32 {
    active().danger_pressed
}
pub fn danger_soft() -> Color32 {
    active().danger_soft
}
pub fn danger_soft_hover() -> Color32 {
    active().danger_soft_hover
}
pub fn danger_soft_pressed() -> Color32 {
    active().danger_soft_pressed
}
/// systemGreen / systemOrange
pub fn ok() -> Color32 {
    active().ok
}
pub fn warn() -> Color32 {
    active().warn
}
pub fn warn_soft() -> Color32 {
    active().warn_soft
}
/// 文本输入框底色
pub fn field_bg() -> Color32 {
    active().field_bg
}
/// 侧栏内联搜索框底色（半透明灰）
pub fn field_soft() -> Color32 {
    active().field_soft
}
/// 提示条（toast）底色
pub fn toast_bg() -> Color32 {
    active().toast_bg
}
/// 侧栏毛玻璃底（半透明，透出底层色晕）
pub fn sidebar_bg() -> Color32 {
    active().sidebar_bg
}
/// 顶部工具栏半透明底
pub fn toolbar_bg() -> Color32 {
    active().toolbar_bg
}
/// 条目列表列底色
pub fn list_bg() -> Color32 {
    active().list_bg
}
/// 次级表面（候选卡片等，比卡片略深 / 略浅一档）
pub fn subtle_surface() -> Color32 {
    active().subtle_surface
}
/// 信息条文字
pub fn info_text() -> Color32 {
    active().info_text
}
/// 错误条文字
pub fn error_text() -> Color32 {
    active().error_text
}
/// 标签胶囊文字
pub fn tag_text() -> Color32 {
    active().tag_text
}
/// 禁用态控件底色 / 文字
fn disabled_fill() -> Color32 {
    active().disabled_fill
}
fn disabled_soft_fill() -> Color32 {
    active().disabled_soft_fill
}
fn disabled_fg() -> Color32 {
    active().disabled_fg
}
/// 普通按钮悬停 / 按下底色
fn secondary_hover() -> Color32 {
    active().secondary_hover
}
fn secondary_pressed() -> Color32 {
    active().secondary_pressed
}
/// 开关关闭态轨道 / 复选框描边 / 分段控件轨道
fn control_track() -> Color32 {
    active().control_track
}
fn toggle_off() -> Color32 {
    active().toggle_off
}
fn toggle_off_knob() -> Color32 {
    active().toggle_off_knob
}
fn toggle_on_knob() -> Color32 {
    active().toggle_on_knob
}
fn checkbox_border() -> Color32 {
    active().checkbox_border
}

// ============================ 字体族 ============================

const FAM_REGULAR: &str = "wp.regular";
const FAM_MEDIUM: &str = "wp.medium";
const FAM_SEMIBOLD: &str = "wp.semibold";
const FAM_BOLD: &str = "wp.bold";

/// 字号只取整像素：1x 屏下整数 ppem 才能让字体 hinting 把笔画对齐像素网格，
/// 12.5 / 13.5 这类小数字号会绕过 hinting，边缘发虚并在重绘时显得闪烁。
fn px(size: f32) -> f32 {
    size.round()
}

/// 常规字重（对应 SF Pro Text Regular）
pub fn regular(size: f32) -> FontId {
    FontId::new(px(size), FontFamily::Name(FAM_REGULAR.into()))
}
/// 中等字重（对应 SF Pro Text Medium）
pub fn medium(size: f32) -> FontId {
    FontId::new(px(size), FontFamily::Name(FAM_MEDIUM.into()))
}
/// 半粗字重（对应 SF Pro Text Semibold，用于强调标题）
pub fn semibold(size: f32) -> FontId {
    FontId::new(px(size), FontFamily::Name(FAM_SEMIBOLD.into()))
}
/// 粗体（对应 SF Pro Display Bold，用于大标题）
pub fn bold(size: f32) -> FontId {
    FontId::new(px(size), FontFamily::Name(FAM_BOLD.into()))
}
/// 等宽（序列 / 密码等）
pub fn mono(size: f32) -> FontId {
    FontId::monospace(px(size))
}

/// 应用主题：安装字体、按用户偏好与系统主题初始化外观、设置 macOS 风格度量
pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);
    // 跟随系统外观：winit 会在系统切换深浅色时发送 ThemeChanged，egui 据此更新当前主题
    ctx.set_theme(egui::ThemePreference::System);
    // 系统主题暂时不可得时回退浅色（egui 默认回退深色，会让首帧不可预期）
    ctx.options_mut(|o| o.fallback_theme = egui::Theme::Light);
    let pal: &'static Palette = match PREFERENCE.load(Ordering::Relaxed) {
        i if i >= 0 => THEMES[(i as usize).min(THEMES.len() - 1)],
        _ => system_palette(ctx),
    };
    ACTIVE.store(palette_index(pal), Ordering::Relaxed);
    install_styles(ctx, pal);
}

/// 把色板写进 egui 的浅色 / 深色两个样式槽。
/// 浅色 / 深色两套是「跟随系统」的一对，各槽各用其一；其它主题（黑金等）两槽都用同一套。
fn install_styles(ctx: &egui::Context, pal: &'static Palette) {
    let is_system_pair =
        std::ptr::eq(pal, &LIGHT as *const Palette) || std::ptr::eq(pal, &DARK as *const Palette);
    for (theme, slot_dark) in [(egui::Theme::Light, false), (egui::Theme::Dark, true)] {
        let slot_pal: &'static Palette = if is_system_pair {
            if slot_dark { &DARK } else { &LIGHT }
        } else {
            pal
        };
        ctx.style_mut_of(theme, |style| {
            style.visuals = build_visuals_for(slot_pal);
            style.spacing.item_spacing = vec2(8.0, 6.0);
            style.spacing.button_padding = vec2(12.0, 6.0);
            style.spacing.interact_size.y = 30.0;
            style.spacing.window_margin = Margin::same(16);
            style.spacing.indent = 16.0;
            style.spacing.menu_margin = Margin::same(6);
            // 滚动条：细、悬浮、圆头（macOS 叠加式滚动条）
            style.spacing.scroll.floating = true;
            style.spacing.scroll.bar_width = 8.0;
            style.spacing.scroll.floating_width = 4.0;
            style.spacing.scroll.handle_min_length = 36.0;
            style.spacing.scroll.bar_inner_margin = 4.0;
            style.spacing.scroll.bar_outer_margin = 0.0;
            // HIG：正文 13pt
            style.text_styles.insert(TextStyle::Body, regular(13.0));
            style.text_styles.insert(TextStyle::Button, medium(13.0));
            style.text_styles.insert(TextStyle::Small, regular(11.0));
            style.text_styles.insert(TextStyle::Heading, semibold(17.0));
            style
                .text_styles
                .insert(TextStyle::Monospace, FontId::monospace(12.5));
        });
    }
}

/// egui 自带控件（输入框 / 滚动条 / 菜单等）的 `Visuals`，完全由色板决定
fn build_visuals_for(pal: &Palette) -> Visuals {
    let mut v = if pal.dark { Visuals::dark() } else { Visuals::light() };
    v.override_text_color = Some(pal.text);
    v.panel_fill = pal.window_bg;
    v.window_fill = pal.card;
    v.window_stroke = Stroke::new(1.0, pal.sep);
    v.window_corner_radius = CornerRadius::same(12);
    v.window_shadow = Shadow {
        offset: [0, 12],
        blur: 32,
        spread: 0,
        color: Color32::from_black_alpha(pal.shadow_alpha),
    };
    v.menu_corner_radius = CornerRadius::same(8);
    v.popup_shadow = Shadow {
        offset: [0, 6],
        blur: 22,
        spread: 0,
        color: Color32::from_black_alpha(pal.popup_shadow_alpha),
    };
    v.extreme_bg_color = pal.field_bg;
    v.faint_bg_color = pal.list_bg;
    v.hyperlink_color = pal.accent;
    v.warn_fg_color = pal.warn;
    v.error_fg_color = pal.danger;
    v.selection.bg_fill = pal.selection_bg;
    v.selection.stroke = Stroke::new(1.0, pal.accent);

    let w = &mut v.widgets;
    for state in [
        &mut w.noninteractive,
        &mut w.inactive,
        &mut w.hovered,
        &mut w.active,
        &mut w.open,
    ] {
        state.corner_radius = CornerRadius::same(7);
    }
    w.noninteractive.bg_stroke = Stroke::new(1.0, pal.sep);
    w.noninteractive.fg_stroke = Stroke::new(1.0, pal.text);
    w.inactive.bg_fill = pal.card;
    w.inactive.weak_bg_fill = pal.card;
    w.inactive.bg_stroke = Stroke::new(1.0, pal.border);
    w.inactive.fg_stroke = Stroke::new(1.0, pal.text);
    w.hovered.bg_fill = pal.hover_bg;
    w.hovered.weak_bg_fill = pal.hover_bg;
    w.hovered.bg_stroke = Stroke::new(1.0, pal.border);
    w.hovered.fg_stroke = Stroke::new(1.0, pal.text);
    w.active.bg_fill = pal.active_bg;
    w.active.weak_bg_fill = pal.active_bg;
    w.active.bg_stroke = Stroke::new(1.0, pal.border);
    w.active.fg_stroke = Stroke::new(1.0, pal.text);
    w.open.bg_fill = pal.hover_bg;
    w.open.weak_bg_fill = pal.hover_bg;
    w.open.bg_stroke = Stroke::new(1.0, pal.border);
    w.open.fg_stroke = Stroke::new(1.0, pal.text);
    v
}

/// 浅色 / 深色两套内置色板的 `Visuals`（测试用）
#[cfg(test)]
fn build_visuals(dark: bool) -> Visuals {
    build_visuals_for(if dark { &DARK } else { &LIGHT })
}

/// 设置里的「外观主题」选择行（选项按 `THEMES` 表生成，新增主题自动出现）+ 当前主题的一行说明。
/// 切换后立即生效；返回 true 表示用户改了选择（调用方负责保存配置）。
pub fn appearance_picker(ui: &mut Ui, current_key: &mut String) -> bool {
    let keys: Vec<&'static str> = std::iter::once(SYSTEM_KEY)
        .chain(THEMES.iter().map(|p| p.key))
        .collect();
    let mut labels: Vec<&str> = vec![SYSTEM_LABEL];
    labels.extend(THEMES.iter().map(|p| p.name));
    let mut sel = keys
        .iter()
        .position(|k| *k == normalize_key(current_key))
        .unwrap_or(0);
    let mut changed = false;
    // 主题多了以后一行放不下时，改成分段控件另起一行（左对齐），避免溢出卡片
    let title = "外观主题";
    let title_w = text_size(ui, title, medium(13.0)).x + 12.0;
    let fits_one_row = ui.available_width() >= title_w + segmented_width(ui, &labels);
    if fits_one_row {
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(title)
                    .font(medium(13.0))
                    .color(self::text()),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if segmented(ui, &labels, &mut sel) {
                    changed = true;
                }
            });
        });
    } else {
        ui.label(
            egui::RichText::new(title)
                .font(medium(13.0))
                .color(self::text()),
        );
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if segmented(ui, &labels, &mut sel) {
                changed = true;
            }
        });
    }
    if changed {
        let key = keys[sel];
        *current_key = key.to_owned();
        apply_appearance(ui.ctx(), key);
    }
    ui.add_space(2.0);
    ui.label(
        egui::RichText::new(appearance_hint(current_key))
            .font(regular(11.5))
            .color(self::text2()),
    );
    changed
}

/// 可执行文件同级 `fonts/`（便携版随包放字体时用）+ 各平台系统字体目录。
fn system_font_dirs() -> Vec<std::path::PathBuf> {
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            dirs.push(d.join("fonts"));
        }
    }

    // Windows：%WINDIR%\Fonts
    if let Some(w) = std::env::var_os("WINDIR") {
        dirs.push(std::path::PathBuf::from(w).join("Fonts"));
    }

    // macOS：系统字体目录（含 SFNS.ttf / PingFang.ttc，与 Apple HIG 观感一致）
    #[cfg(target_os = "macos")]
    {
        dirs.push(std::path::PathBuf::from("/System/Library/Fonts"));
        dirs.push(std::path::PathBuf::from("/Library/Fonts"));
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(std::path::PathBuf::from(home).join("Library/Fonts"));
        }
    }

    // Linux：发行版常见字体目录
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for base in ["/usr/share/fonts", "/usr/local/share/fonts"] {
            dirs.push(std::path::PathBuf::from(base));
            dirs.push(std::path::PathBuf::from(base).join("truetype"));
            dirs.push(std::path::PathBuf::from(base).join("opentype"));
        }
        dirs.push(std::path::PathBuf::from("/usr/share/fonts/truetype/dejavu"));
        dirs.push(std::path::PathBuf::from("/usr/share/fonts/truetype/noto"));
        dirs.push(std::path::PathBuf::from("/usr/share/fonts/truetype/liberation"));
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(std::path::PathBuf::from(home).join(".local/share/fonts"));
        }
    }

    dirs
}

/// 在系统字体目录中查找指定字体文件，返回（字体数据, 集合内序号）。
///
/// 找不到时返回 `None`，此时由 egui 的系统字体 provider
/// （macOS→CoreText / Windows→DirectWrite / Linux→fontconfig）兜底回退。
fn load_system_face(names: &[(&str, u32)]) -> Option<(Vec<u8>, u32)> {
    for d in system_font_dirs() {
        for (n, index) in names {
            let p = d.join(n);
            if let Ok(b) = std::fs::read(&p) {
                if !b.is_empty() {
                    return Some((b, *index));
                }
            }
        }
    }
    None
}

/// 中文字体候选（文件名, 集合内序号）。
///
/// Windows 的 `msyh.ttc` / `msyhbd.ttc` 第 0 个字形是 Microsoft YaHei，
/// 第 1 个是系统 UI 默认使用的 Microsoft YaHei UI，所以取序号 1。
const CJK_FONT_NAMES: &[(&str, u32)] = &[
    // Windows：微软雅黑 UI / 黑体 / 等线
    ("msyh.ttc", 1),
    ("msyh.ttc", 0),
    ("msyh.ttf", 0),
    ("simhei.ttf", 0),
    ("Deng.ttf", 0),
    // macOS：苹方 / 冬青黑体 / 华文宋体
    ("PingFang.ttc", 0),
    ("Hiragino Sans GB.ttc", 0),
    ("STHeiti Medium.ttc", 0),
    ("Songti.ttc", 0),
    // Linux：思源黑体 / 文泉驿
    ("NotoSansCJK-Regular.ttc", 0),
    ("wqy-microhei.ttc", 0),
    ("wqy-zenhei.ttc", 0),
];

/// 中文字体（粗体）候选。
const CJK_FONT_NAMES_BOLD: &[(&str, u32)] = &[
    ("msyhbd.ttc", 1),
    ("msyhbd.ttc", 0),
    ("msyhbd.ttf", 0),
    ("PingFang.ttc", 0),
    ("Hiragino Sans GB.ttc", 0),
    ("NotoSansCJK-Bold.ttc", 0),
    ("wqy-zenhei.ttc", 0),
];

/// 把一份字体数据按指定字重登记到 `fonts`。
/// `weight` 为 `Some(w)` 时设置可变字体的 `wght` 轴（Segoe UI Variable / SF Pro 等）。
fn insert_font(
    fonts: &mut FontDefinitions,
    key: &str,
    bytes: Vec<u8>,
    index: u32,
    weight: Option<f32>,
) {
    let mut fd = FontData::from_owned(bytes);
    fd.index = index;
    if let Some(w) = weight {
        fd.tweak.coords = egui::epaint::text::VariationCoords::new([(b"wght", w)]);
    }
    fonts.font_data.insert(key.to_owned(), Arc::new(fd));
}

/// 加载某平台的界面英文字体：
/// - Windows 11（存在 `SegUIVar.ttf`）：Segoe UI Variable 可变字体，按字重取 400 / 500 / 600 / 700；
/// - Windows 10（无 `SegUIVar.ttf`）：Segoe UI 静态字重（常规 / Semibold / Bold，无 Medium，沿用常规或 Semibold）；
/// - macOS：SF Pro（`SFNS.ttf` 可变字体），退到 Helvetica；
/// - Linux：Noto Sans / DejaVu Sans。
fn load_latin_fonts(fonts: &mut FontDefinitions) {
    #[cfg(target_os = "windows")]
    {
        if let Some((bytes, index)) = load_system_face(&[("SegUIVar.ttf", 0)]) {
            for (key, w) in [("wp-reg", 400.0), ("wp-med", 500.0), ("wp-semi", 600.0), ("wp-bold", 700.0)] {
                insert_font(fonts, key, bytes.clone(), index, Some(w));
            }
            return;
        }
        // Windows 10：Segoe UI
        let reg = load_system_face(&[("segoeui.ttf", 0)]);
        let semi = load_system_face(&[("seguisb.ttf", 0)]).or_else(|| reg.clone());
        let bold = load_system_face(&[("segoeuib.ttf", 0)]).or_else(|| semi.clone());
        if let Some((b, i)) = reg.clone() {
            insert_font(fonts, "wp-reg", b, i, None);
            // Segoe UI 没有 Medium 字重，中等字重沿用常规，避免标签整体偏粗
            insert_font(fonts, "wp-med", reg.unwrap().0, i, None);
        }
        if let Some((b, i)) = semi {
            insert_font(fonts, "wp-semi", b, i, None);
        }
        if let Some((b, i)) = bold {
            insert_font(fonts, "wp-bold", b, i, None);
        }
        return;
    }

    #[cfg(target_os = "macos")]
    {
        if let Some((bytes, index)) = load_system_face(&[("SFNS.ttf", 0)]) {
            for (key, w) in [("wp-reg", 400.0), ("wp-med", 500.0), ("wp-semi", 600.0), ("wp-bold", 700.0)] {
                insert_font(fonts, key, bytes.clone(), index, Some(w));
            }
            return;
        }
        if let Some((b, i)) = load_system_face(&[("Helvetica.ttc", 0)]) {
            for key in ["wp-reg", "wp-med", "wp-semi", "wp-bold"] {
                insert_font(fonts, key, b.clone(), i, None);
            }
        }
        return;
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some((b, i)) = load_system_face(&[("NotoSans-Regular.ttf", 0), ("DejaVuSans.ttf", 0)]) {
            insert_font(fonts, "wp-reg", b.clone(), i, None);
            insert_font(fonts, "wp-med", b, i, None);
        }
        if let Some((b, i)) = load_system_face(&[("NotoSans-SemiBold.ttf", 0), ("NotoSans-Bold.ttf", 0), ("DejaVuSans-Bold.ttf", 0)]) {
            insert_font(fonts, "wp-semi", b.clone(), i, None);
            insert_font(fonts, "wp-bold", b, i, None);
        }
    }
}

/// 字体栈：系统原生英文字体 → 系统原生中文字体 → egui 自带符号字体。
/// 不再内嵌任何字体文件；全部找不到时由 egui 的系统字体 provider 兜底。
fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    load_latin_fonts(&mut fonts);

    // 中文字体：优先安装目录 fonts/ 下的字体，其次各平台系统字体目录
    // （Windows 微软雅黑 UI / macOS 苹方 / Linux 思源黑体）。
    let cjk_reg = load_system_face(CJK_FONT_NAMES);
    let cjk_bold = load_system_face(CJK_FONT_NAMES_BOLD).or_else(|| cjk_reg.clone());
    if let Some((b, i)) = cjk_reg {
        insert_font(&mut fonts, "wp-cjk", b, i, None);
    }
    if let Some((b, i)) = cjk_bold {
        insert_font(&mut fonts, "wp-cjk-bold", b, i, None);
    }

    // 等宽：系统等宽字体（Windows: Cascadia Mono / Consolas；macOS: Menlo；Linux: DejaVu Sans Mono）
    let mono_candidates: &[(&str, u32)] = &[
        ("CascadiaMono.ttf", 0),
        ("consola.ttf", 0),
        ("Menlo.ttc", 0),
        ("DejaVuSansMono.ttf", 0),
        ("LiberationMono-Regular.ttf", 0),
    ];
    if let Some((b, i)) = load_system_face(mono_candidates) {
        insert_font(&mut fonts, "wp-mono", b, i, None);
    }

    let make_family = |fonts: &FontDefinitions, latin: &str, cjk: &str| -> Vec<String> {
        let mut list = Vec::new();
        if fonts.font_data.contains_key(latin) {
            list.push(latin.to_owned());
        }
        if fonts.font_data.contains_key(cjk) {
            list.push(cjk.to_owned());
        }
        for fb in ["NotoEmoji-Regular", "emoji-icon-font"] {
            if fonts.font_data.contains_key(fb) {
                list.push(fb.to_owned());
            }
        }
        list
    };

    let reg = make_family(&fonts, "wp-reg", "wp-cjk");
    let med = make_family(&fonts, "wp-med", "wp-cjk");
    // 半粗（界面小标题 / 按钮）：中文回退到常规字重。Windows 的微软雅黑没有 Medium 字重，
    // 直接落到 Bold 在 12–13px 下笔画会粘连发糊（深色主题更明显）；层级改由字号、颜色、留白与英文半粗体现。
    let semi = make_family(&fonts, "wp-semi", "wp-cjk");
    let bold_f = make_family(&fonts, "wp-bold", "wp-cjk-bold");

    let fallback = if reg.is_empty() { fonts.families[&FontFamily::Proportional].clone() } else { reg.clone() };
    fonts.families.insert(FontFamily::Proportional, fallback.clone());
    fonts
        .families
        .insert(FontFamily::Name(FAM_REGULAR.into()), fallback);
    fonts
        .families
        .insert(FontFamily::Name(FAM_MEDIUM.into()), if med.is_empty() { reg.clone() } else { med });
    fonts
        .families
        .insert(FontFamily::Name(FAM_SEMIBOLD.into()), if semi.is_empty() { reg.clone() } else { semi });
    fonts
        .families
        .insert(FontFamily::Name(FAM_BOLD.into()), if bold_f.is_empty() { reg.clone() } else { bold_f });

    // 等宽族：系统等宽字体在前，中文回退在后（egui 自带 Hack 保留为最后兜底）
    let has_mono = fonts.font_data.contains_key("wp-mono");
    let has_cjk = fonts.font_data.contains_key("wp-cjk");
    let mono = fonts.families.entry(FontFamily::Monospace).or_default();
    if has_mono {
        mono.insert(0, "wp-mono".to_owned());
    }
    if has_cjk {
        mono.push("wp-cjk".to_owned());
    }

    ctx.set_fonts(fonts);
}

// ============================ 矢量图标（SF Symbols 风格线性图标） ============================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Sidebar,
    Search,
    Plus,
    Minus,
    Lock,
    Unlock,
    Gear,
    Ellipsis,
    Keyboard,
    Copy,
    Eye,
    EyeOff,
    Trash,
    Key,
    Dice,
    ChevronRight,
    ChevronDown,
    Check,
    X,
    External,
    Info,
    Warning,
    Folder,
    Tag,
    User,
    Globe,
    Refresh,
    Shield,
    Pencil,
}

#[derive(Clone, Copy)]
struct Pen<'a> {
    p: &'a Painter,
    r: Rect,
    c: Color32,
    w: f32,
}

impl<'a> Pen<'a> {
    fn new(p: &'a Painter, r: Rect, c: Color32) -> Self {
        Self {
            p,
            r,
            c,
            w: 1.5,
        }
    }
    fn x(&self, v: f32) -> f32 {
        self.r.left() + v * self.r.width() / 16.0
    }
    fn y(&self, v: f32) -> f32 {
        self.r.top() + v * self.r.height() / 16.0
    }
    fn pt(&self, v: (f32, f32)) -> Pos2 {
        pos2(self.x(v.0), self.y(v.1))
    }
    fn s(&self, v: f32) -> f32 {
        v * self.r.width() / 16.0
    }
    fn stroke(&self) -> Stroke {
        Stroke::new(self.s(self.w).max(1.0), self.c)
    }
    fn wgt(mut self, w: f32) -> Self {
        self.w = w;
        self
    }

    fn poly(&self, pts: &[(f32, f32)], closed: bool) {
        let mut v: Vec<Pos2> = pts.iter().map(|q| self.pt(*q)).collect();
        if closed {
            v.push(v[0]);
        }
        let st = self.stroke();
        // 圆头线帽：在每个顶点补一个圆点，视觉上更接近 SF Symbols 的圆角端点
        let dot_r = st.width * 0.5;
        for p in &v {
            self.p.circle_filled(*p, dot_r, self.c);
        }
        self.p.add(Shape::line(v, st));
    }
    fn fill(&self, pts: &[(f32, f32)]) {
        let v: Vec<Pos2> = pts.iter().map(|q| self.pt(*q)).collect();
        self.p
            .add(Shape::convex_polygon(v, self.c, Stroke::NONE));
    }
    fn circ(&self, cx: f32, cy: f32, r: f32) {
        self.p.circle_stroke(
            self.pt((cx, cy)),
            self.s(r),
            self.stroke(),
        );
    }
    fn dot(&self, cx: f32, cy: f32, r: f32) {
        self.p.circle_filled(self.pt((cx, cy)), self.s(r), self.c);
    }
    fn rrect(&self, x0: f32, y0: f32, x1: f32, y1: f32, rad: f32, filled: bool) {
        let rect = Rect::from_min_max(self.pt((x0, y0)), self.pt((x1, y1)));
        let cr = CornerRadius::same(self.s(rad).round().clamp(1.0, 255.0) as u8);
        if filled {
            self.p.rect_filled(rect, cr, self.c);
        } else {
            self.p
                .rect_stroke(rect, cr, self.stroke(), StrokeKind::Middle);
        }
    }
    fn quad(&self, p0: (f32, f32), c: (f32, f32), p1: (f32, f32)) {
        let mut pts = Vec::new();
        for i in 0..=10 {
            let t = i as f32 / 10.0;
            let u = 1.0 - t;
            pts.push((
                u * u * p0.0 + 2.0 * u * t * c.0 + t * t * p1.0,
                u * u * p0.1 + 2.0 * u * t * c.1 + t * t * p1.1,
            ));
        }
        self.poly(&pts, false);
    }
}

fn arc_pts(cx: f32, cy: f32, rx: f32, ry: f32, a0: f32, a1: f32) -> Vec<(f32, f32)> {
    let n = (((a1 - a0).abs() / 22.0).ceil() as usize).max(2);
    (0..=n)
        .map(|i| {
            let a = (a0 + (a1 - a0) * i as f32 / n as f32).to_radians();
            (cx + rx * a.cos(), cy + ry * a.sin())
        })
        .collect()
}

impl Icon {
    pub fn paint(self, painter: &Painter, rect: Rect, color: Color32) {
        let pen = Pen::new(painter, rect, color);
        match self {
            Icon::Sidebar => {
                let p = pen.wgt(1.5);
                p.rrect(1.8, 2.6, 14.2, 13.4, 2.2, false);
                p.poly(&[(6.0, 2.8), (6.0, 13.2)], false);
            }
            Icon::Search => {
                let p = pen.wgt(1.7);
                p.circ(7.0, 7.0, 4.1);
                p.poly(&[(10.0, 10.0), (13.5, 13.5)], false);
            }
            Icon::Plus => {
                let p = pen.wgt(1.8);
                p.poly(&[(8.0, 3.2), (8.0, 12.8)], false);
                p.poly(&[(3.2, 8.0), (12.8, 8.0)], false);
            }
            Icon::Minus => {
                let p = pen.wgt(1.8);
                p.poly(&[(3.4, 8.0), (12.6, 8.0)], false);
            }
            Icon::Lock => {
                let p = pen.wgt(1.6);
                p.rrect(3.3, 7.1, 12.7, 13.6, 2.0, true);
                let mut pts = vec![(5.2, 7.3), (5.2, 5.7)];
                pts.extend(arc_pts(8.0, 5.7, 2.8, 2.8, 180.0, 360.0));
                pts.push((10.8, 7.3));
                // 锁梁只描边，去掉两端圆点被锁体遮挡的部分
                let st = p.stroke();
                let v: Vec<Pos2> = pts.iter().map(|q| p.pt(*q)).collect();
                painter.add(Shape::line(v, st));
            }
            Icon::Unlock => {
                let p = pen.wgt(1.6);
                p.rrect(3.3, 7.1, 12.7, 13.6, 2.0, true);
                let mut pts = vec![(5.2, 7.3), (5.2, 5.7)];
                pts.extend(arc_pts(8.0, 5.7, 2.8, 2.8, 180.0, 355.0));
                let st = p.stroke();
                let v: Vec<Pos2> = pts.iter().map(|q| p.pt(*q)).collect();
                painter.add(Shape::line(v, st));
            }
            Icon::Gear => {
                let p = pen.wgt(1.9);
                for i in 0..8 {
                    let a = (i as f32 * 45.0 + 22.5).to_radians();
                    p.poly(
                        &[
                            (8.0 + 4.7 * a.cos(), 8.0 + 4.7 * a.sin()),
                            (8.0 + 6.3 * a.cos(), 8.0 + 6.3 * a.sin()),
                        ],
                        false,
                    );
                }
                let p = pen.wgt(1.6);
                p.circ(8.0, 8.0, 4.5);
                p.circ(8.0, 8.0, 1.7);
            }
            Icon::Ellipsis => {
                let p = pen.wgt(1.4);
                for x in [3.6, 8.0, 12.4] {
                    p.dot(x, 8.0, 1.25);
                }
            }
            Icon::Keyboard => {
                let p = pen.wgt(1.4);
                p.rrect(1.6, 3.8, 14.4, 12.2, 2.0, false);
                for x in [4.2, 6.5, 8.8, 11.1] {
                    p.dot(x, 6.7, 0.72);
                }
                for x in [4.5, 6.4, 9.8, 11.5] {
                    p.dot(x, 9.3, 0.72);
                }
            }
            Icon::Copy => {
                let p = pen.wgt(1.4);
                p.rrect(5.4, 2.2, 13.8, 10.6, 1.9, false);
                p.rrect(2.2, 5.4, 10.6, 13.8, 1.9, false);
            }
            Icon::Eye => {
                let p = pen.wgt(1.5);
                p.quad((1.6, 8.0), (8.0, 1.4), (14.4, 8.0));
                p.quad((14.4, 8.0), (8.0, 14.6), (1.6, 8.0));
                p.dot(8.0, 8.0, 2.2);
            }
            Icon::EyeOff => {
                let p = pen.wgt(1.5);
                p.quad((1.6, 8.0), (8.0, 1.4), (14.4, 8.0));
                p.quad((14.4, 8.0), (8.0, 14.6), (1.6, 8.0));
                p.dot(8.0, 8.0, 2.2);
                let p = pen.wgt(1.7);
                p.poly(&[(2.6, 2.6), (13.4, 13.4)], false);
            }
            Icon::Trash => {
                let p = pen.wgt(1.45);
                p.poly(&[(2.8, 4.4), (13.2, 4.4)], false);
                p.poly(&[(6.0, 4.4), (6.0, 2.8), (10.0, 2.8), (10.0, 4.4)], false);
                p.poly(
                    &[(4.2, 4.5), (11.8, 4.5), (11.15, 13.4), (4.85, 13.4)],
                    true,
                );
                p.poly(&[(6.6, 7.0), (6.6, 11.0)], false);
                p.poly(&[(9.4, 7.0), (9.4, 11.0)], false);
            }
            Icon::Key => {
                let p = pen.wgt(1.6);
                p.circ(5.4, 10.6, 3.2);
                p.poly(&[(7.7, 8.3), (13.4, 2.6)], false);
                p.poly(&[(10.4, 5.6), (12.2, 7.4)], false);
                p.poly(&[(12.4, 3.6), (13.8, 5.0)], false);
            }
            Icon::Dice => {
                let p = pen.wgt(1.5);
                p.rrect(2.4, 2.4, 13.6, 13.6, 2.6, false);
                let p = pen.wgt(1.2);
                for (x, y) in [(5.6, 5.6), (10.4, 5.6), (8.0, 8.0), (5.6, 10.4), (10.4, 10.4)] {
                    p.dot(x, y, 1.0);
                }
            }
            Icon::ChevronRight => {
                let p = pen.wgt(1.7);
                p.poly(&[(6.0, 3.6), (10.4, 8.0), (6.0, 12.4)], false);
            }
            Icon::ChevronDown => {
                let p = pen.wgt(1.7);
                p.poly(&[(3.6, 6.0), (8.0, 10.4), (12.4, 6.0)], false);
            }
            Icon::Check => {
                let p = pen.wgt(2.0);
                p.poly(&[(3.2, 8.6), (6.4, 11.8), (12.8, 4.6)], false);
            }
            Icon::X => {
                let p = pen.wgt(1.7);
                p.poly(&[(4.0, 4.0), (12.0, 12.0)], false);
                p.poly(&[(12.0, 4.0), (4.0, 12.0)], false);
            }
            Icon::External => {
                let p = pen.wgt(1.5);
                p.poly(
                    &[(6.2, 3.2), (3.2, 3.2), (3.2, 12.8), (12.8, 12.8), (12.8, 9.8)],
                    false,
                );
                p.poly(&[(7.4, 8.6), (13.0, 3.0)], false);
                p.poly(&[(9.4, 3.0), (13.0, 3.0), (13.0, 6.6)], false);
            }
            Icon::Info => {
                let p = pen.wgt(1.5);
                p.circ(8.0, 8.0, 5.7);
                let p = pen.wgt(1.6);
                p.dot(8.0, 4.9, 0.95);
                p.poly(&[(8.0, 7.3), (8.0, 11.4)], false);
            }
            Icon::Warning => {
                let p = pen.wgt(1.5);
                p.poly(&[(8.0, 2.2), (14.6, 13.2), (1.4, 13.2)], true);
                p.poly(&[(8.0, 6.2), (8.0, 9.6)], false);
                p.dot(8.0, 11.5, 0.95);
            }
            Icon::Folder => {
                let p = pen.wgt(1.5);
                p.poly(
                    &[
                        (1.8, 4.2),
                        (6.2, 4.2),
                        (7.5, 5.8),
                        (14.2, 5.8),
                        (14.2, 12.8),
                        (1.8, 12.8),
                    ],
                    true,
                );
            }
            Icon::Tag => {
                let p = pen.wgt(1.5);
                p.poly(
                    &[
                        (2.2, 9.4),
                        (9.4, 2.2),
                        (13.8, 2.2),
                        (13.8, 6.6),
                        (6.6, 13.8),
                    ],
                    true,
                );
                p.dot(11.0, 5.0, 1.05);
            }
            Icon::User => {
                let p = pen.wgt(1.5);
                p.circ(8.0, 5.4, 2.7);
                p.quad((3.0, 13.4), (8.0, 8.2), (13.0, 13.4));
            }
            Icon::Globe => {
                let p = pen.wgt(1.5);
                p.circ(8.0, 8.0, 5.8);
                let p = pen.wgt(1.25);
                p.poly(&arc_pts(8.0, 8.0, 5.8, 2.5, 0.0, 360.0), true);
                p.poly(&arc_pts(8.0, 8.0, 2.6, 5.8, 0.0, 360.0), true);
            }
            Icon::Refresh => {
                let p = pen.wgt(1.6);
                p.poly(&arc_pts(8.0, 8.0, 5.2, 5.2, -50.0, 250.0), false);
                // 箭头
                let a = 250.0_f32.to_radians();
                let end = (8.0 + 5.2 * a.cos(), 8.0 + 5.2 * a.sin());
                let t = (-a.sin(), a.cos());
                let n = (a.cos(), a.sin());
                let tip = (end.0 + t.0 * 1.7, end.1 + t.1 * 1.7);
                let b1 = (end.0 - t.0 * 0.3 + n.0 * 1.7, end.1 - t.1 * 0.3 + n.1 * 1.7);
                let b2 = (end.0 - t.0 * 0.3 - n.0 * 1.7, end.1 - t.1 * 0.3 - n.1 * 1.7);
                p.poly(&[b1, tip, b2], false);
            }
            Icon::Shield => {
                let p = pen.wgt(1.5);
                p.poly(
                    &[
                        (8.0, 1.8),
                        (13.4, 3.9),
                        (13.4, 7.8),
                        (8.0, 14.2),
                        (2.6, 7.8),
                        (2.6, 3.9),
                    ],
                    true,
                );
                p.poly(&[(5.6, 7.8), (7.3, 9.6), (10.5, 6.0)], false);
            }
            Icon::Pencil => {
                let p = pen.wgt(1.5);
                p.poly(
                    &[
                        (3.0, 13.0),
                        (3.8, 10.0),
                        (10.6, 3.2),
                        (12.8, 5.4),
                        (6.0, 12.2),
                    ],
                    true,
                );
                p.poly(&[(9.4, 4.4), (11.6, 6.6)], false);
            }
        }
    }
}

/// 在一个正方形区域内居中绘制图标
pub fn draw_icon(painter: &Painter, icon: Icon, center: Pos2, size: f32, color: Color32) {
    icon.paint(
        painter,
        Rect::from_center_size(center, vec2(size, size)),
        color,
    );
}

// ============================ 通用绘制辅助 ============================

fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let m = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round() as u8 };
    Color32::from_rgba_unmultiplied(
        m(a.r(), b.r()),
        m(a.g(), b.g()),
        m(a.b(), b.b()),
        m(a.a(), b.a()),
    )
}

/// 窗口底色 + 柔和色晕（macOS 桌面壁纸透出的色彩，让半透明侧栏有层次感）
pub fn paint_backdrop(painter: &Painter, rect: Rect) {
    let pal = self::active();
    painter.rect_filled(rect, 0.0, pal.window_bg);
    let [c1, c2, c3] = pal.backdrop;
    let alpha = pal.backdrop_alpha;
    let blobs: [(Pos2, f32, Color32); 3] = [
        (pos2(rect.right() - 60.0, rect.top() - 80.0), 640.0, c1),
        (pos2(rect.left() + 10.0, rect.bottom() + 80.0), 560.0, c2),
        (pos2(rect.right() - 360.0, rect.bottom() + 140.0), 520.0, c3),
    ];
    for (c, r, col) in blobs {
        // 多层低透明度同心圆叠出柔和的径向渐变
        for i in 0..10 {
            let k = 1.0 - i as f32 * 0.085;
            painter.circle_filled(
                c,
                r * k,
                Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), alpha),
            );
        }
    }
}

/// 弹出菜单（「⋯」更多菜单、右键菜单）的容器样式
pub fn popup_menu_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(self::card())
        .corner_radius(CornerRadius::same(10))
        .stroke(Stroke::new(1.0, self::sep()))
        .shadow(Shadow {
            offset: [0, 8],
            blur: 24,
            spread: 0,
            color: Color32::from_black_alpha(50),
        })
        .inner_margin(Margin::same(6))
}

/// 卡片容器：白底、10pt 圆角、发丝描边、极轻阴影
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(self::card())
        .corner_radius(CornerRadius::same(10))
        .stroke(Stroke::new(1.0, self::sep()))
        .shadow(Shadow {
            offset: [0, 1],
            blur: 4,
            spread: 0,
            color: Color32::from_black_alpha(10),
        })
        .inner_margin(Margin::same(16))
}

/// 发丝分隔线
pub fn hairline(ui: &Ui, rect: Rect) {
    ui.painter().line_segment(
        [pos2(rect.left(), rect.center().y), pos2(rect.right(), rect.center().y)],
        Stroke::new(1.0, self::sep()),
    );
}

// ============================ 按钮 ============================

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BtnKind {
    /// 重点操作：实心强调色 + 白字
    Primary,
    /// 普通操作：白底、细描边、深色字（macOS push button）
    Secondary,
    /// 无底色图标/文字按钮（悬停浅灰底）
    Ghost,
    /// 破坏性操作的实心红按钮（确认删除）
    Danger,
    /// 破坏性操作的浅红底红字
    DangerSoft,
    /// 纯文字链接样式
    Link,
}

fn text_size(ui: &Ui, text: &str, font: FontId) -> egui::Vec2 {
    ui.painter().layout_no_wrap(text.to_owned(), font, self::text()).size()
}

/// 按钮（按内容自适应宽度）
pub fn btn(ui: &mut Ui, text: &str, kind: BtnKind) -> Response {
    btn_ex(ui, text, kind, None, None, true)
}

/// 禁用态按钮
pub fn btn_enabled(ui: &mut Ui, text: &str, kind: BtnKind, enabled: bool) -> Response {
    btn_ex(ui, text, kind, None, None, enabled)
}

/// 按钮（可指定宽度、前置图标、禁用）
pub fn btn_ex(
    ui: &mut Ui,
    text: &str,
    kind: BtnKind,
    width: Option<f32>,
    icon: Option<Icon>,
    enabled: bool,
) -> Response {
    let font = match kind {
        BtnKind::Primary | BtnKind::Danger => semibold(13.0),
        _ => medium(13.0),
    };
    let ts = text_size(ui, text, font.clone());
    let icon_w = if icon.is_some() { 16.0 + 6.0 } else { 0.0 };
    let pad = match kind {
        BtnKind::Link => 6.0,
        _ => 14.0,
    };
    let h = 30.0;
    let w = width
        .unwrap_or(ts.x + icon_w + pad * 2.0)
        .max(if kind == BtnKind::Link { 0.0 } else { 36.0 });
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(vec2(w, h), sense);
    let hovered = enabled && resp.hovered();
    let down = enabled && resp.is_pointer_button_down_on();

    let (fill, stroke_col, fg) = if !enabled {
        match kind {
            BtnKind::Primary | BtnKind::Danger | BtnKind::Ghost | BtnKind::Link => (
                if kind == BtnKind::Ghost || kind == BtnKind::Link {
                    Color32::TRANSPARENT
                } else {
                    self::disabled_fill()
                },
                Color32::TRANSPARENT,
                if kind == BtnKind::Primary || kind == BtnKind::Danger {
                    self::disabled_fg()
                } else {
                    self::text3()
                },
            ),
            _ => (
                self::disabled_soft_fill(),
                self::sep(),
                self::text3(),
            ),
        }
    } else {
        match kind {
            BtnKind::Primary => (
                if down {
                    self::accent_pressed()
                } else if hovered {
                    self::accent_hover()
                } else {
                    self::accent()
                },
                Color32::TRANSPARENT,
                self::on_accent(),
            ),
            BtnKind::Danger => (
                if down {
                    self::danger_pressed()
                } else if hovered {
                    self::danger_hover()
                } else {
                    self::danger()
                },
                Color32::TRANSPARENT,
                Color32::WHITE,
            ),
            BtnKind::DangerSoft => (
                if down {
                    self::danger_soft_pressed()
                } else if hovered {
                    self::danger_soft_hover()
                } else {
                    self::danger_soft()
                },
                Color32::TRANSPARENT,
                self::danger(),
            ),
            BtnKind::Secondary => (
                if down {
                    self::secondary_pressed()
                } else if hovered {
                    self::secondary_hover()
                } else {
                    self::card()
                },
                if down { self::border() } else { self::border() },
                self::text(),
            ),
            BtnKind::Ghost => (
                if down {
                    self::overlay(18)
                } else if hovered {
                    self::overlay(10)
                } else {
                    Color32::TRANSPARENT
                },
                Color32::TRANSPARENT,
                self::text(),
            ),
            BtnKind::Link => (
                if hovered {
                    self::accent_tint(22)
                } else {
                    Color32::TRANSPARENT
                },
                Color32::TRANSPARENT,
                self::accent(),
            ),
        }
    };

    let radius = CornerRadius::same(if kind == BtnKind::Link { 6 } else { 8 });
    let painter = ui.painter();
    if fill != Color32::TRANSPARENT {
        // 普通按钮在按下/悬停时的投影
        if kind == BtnKind::Secondary && enabled {
            let sh = if down { 0 } else if hovered { 14 } else { 10 };
            painter.rect_filled(
                rect.translate(vec2(0.0, 1.0)),
                radius,
                Color32::from_black_alpha(sh),
            );
        }
        painter.rect_filled(rect, radius, fill);
    }
    if stroke_col != Color32::TRANSPARENT {
        painter.rect_stroke(rect, radius, Stroke::new(1.0, stroke_col), StrokeKind::Inside);
    }

    let content_w = ts.x + icon_w;
    let mut x = rect.center().x - content_w / 2.0;
    let cy = rect.center().y;
    if let Some(ic) = icon {
        draw_icon(painter, ic, pos2(x + 8.0, cy), 16.0, fg);
        x += 22.0;
    }
    painter.text(pos2(x, cy), Align2::LEFT_CENTER, text, font, fg);

    if enabled && hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

/// 方形图标按钮（28~32 见方，悬停浅灰圆角底）
pub fn icon_btn(ui: &mut Ui, icon: Icon, size: f32, tip: &str, enabled: bool) -> Response {
    icon_btn_tinted(ui, icon, size, tip, enabled, None, 0.56)
}

/// 可指定图标颜色 / 大小的图标按钮（用于强调色选中行上的白色图标）
pub fn icon_btn_tinted(
    ui: &mut Ui,
    icon: Icon,
    size: f32,
    tip: &str,
    enabled: bool,
    tint: Option<Color32>,
    scale: f32,
) -> Response {
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(vec2(size, size), sense);
    let hovered = enabled && resp.hovered();
    let down = enabled && resp.is_pointer_button_down_on();
    if enabled && (hovered || down) {
        let bg = match tint {
            Some(_) => {
                if down {
                    Color32::from_white_alpha(46)
                } else {
                    Color32::from_white_alpha(34)
                }
            }
            None => {
                if down {
                    Color32::from_black_alpha(20)
                } else {
                    Color32::from_black_alpha(10)
                }
            }
        };
        ui.painter().rect_filled(rect, CornerRadius::same(7), bg);
    }
    let color = if !enabled {
        match tint {
            Some(_) => Color32::from_white_alpha(110),
            None => Color32::from_rgba_unmultiplied(0x8E, 0x8E, 0x93, 130),
        }
    } else {
        match tint {
            Some(c) => c,
            None => {
                if hovered {
                    self::text()
                } else {
                    self::text2()
                }
            }
        }
    };
    draw_icon(
        ui.painter(),
        icon,
        rect.center(),
        (size * scale).max(12.0),
        color,
    );
    if enabled && hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    if tip.is_empty() { resp } else { resp.on_hover_text(tip) }
}

// ============================ 开关 / 复选框 / 分段控件 ============================

/// macOS 风格开关（Toggle）：开启为强调色，滑块白色带投影
pub fn toggle(ui: &mut Ui, on: &mut bool) -> Response {
    let (rect, mut resp) = ui.allocate_exact_size(vec2(38.0, 22.0), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool_with_time(resp.id, *on, 0.14);
    let painter = ui.painter();
    let bg = mix(self::toggle_off(), self::accent(), t);
    painter.rect_filled(rect, CornerRadius::same(11), bg);
    if t < 0.99 {
        painter.rect_stroke(
            rect,
            CornerRadius::same(11),
            Stroke::new(1.0, self::overlay(14)),
            StrokeKind::Inside,
        );
    }
    let r = 9.0;
    let cx = egui::lerp((rect.left() + 11.0)..=(rect.right() - 11.0), t);
    let cy = rect.center().y;
    painter.circle_filled(pos2(cx, cy + 1.0), r, Color32::from_black_alpha(36));
    painter.circle_filled(
        pos2(cx, cy),
        r,
        mix(self::toggle_off_knob(), self::toggle_on_knob(), t),
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

/// 带文字说明的开关行：返回改变后的值（true 表示被切换）
pub fn toggle_row(ui: &mut Ui, on: &mut bool, title: &str, subtitle: &str) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(egui::RichText::new(title).font(medium(13.0)).color(self::text()));
            if !subtitle.is_empty() {
                ui.add_space(1.0);
                ui.label(
                    egui::RichText::new(subtitle)
                        .font(regular(11.5))
                        .color(self::text2()),
                );
            }
        });
        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
            let r = toggle(ui, on);
            if r.changed() {
                changed = true;
            }
        });
    });
    changed
}

/// macOS 风格复选框：蓝色圆角方块 + 白色对勾
pub fn checkbox(ui: &mut Ui, on: &mut bool, label: &str) -> Response {
    let ts = text_size(ui, label, regular(13.0));
    let (rect, mut resp) = ui.allocate_exact_size(vec2(20.0 + ts.x, 22.0), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let box_rect = Rect::from_min_size(pos2(rect.left() + 1.0, rect.center().y - 8.0), vec2(16.0, 16.0));
    let painter = ui.painter();
    if *on {
        painter.rect_filled(box_rect, CornerRadius::same(4), self::accent());
        let c = box_rect.center();
        let pts = vec![
            pos2(c.x - 3.5, c.y + 0.1),
            pos2(c.x - 1.0, c.y + 2.6),
            pos2(c.x + 3.8, c.y - 2.6),
        ];
        painter.add(Shape::line(pts, Stroke::new(1.9, self::on_accent())));
    } else {
        painter.rect_filled(box_rect, CornerRadius::same(4), self::card());
        painter.rect_stroke(
            box_rect,
            CornerRadius::same(4),
            Stroke::new(1.0, self::checkbox_border()),
            StrokeKind::Inside,
        );
    }
    painter.text(
        pos2(rect.left() + 24.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        regular(13.0),
        self::text(),
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

/// 分段控件总宽度（供右对齐布局预留空间）
pub fn segmented_width(ui: &Ui, options: &[&str]) -> f32 {
    if options.is_empty() {
        return 0.0;
    }
    let font = medium(12.5);
    let max_w = options
        .iter()
        .map(|o| text_size(ui, o, font.clone()).x)
        .fold(0.0_f32, f32::max);
    ((max_w + 24.0).max(52.0)) * options.len() as f32
}

/// macOS 分段控件（Segmented Control）：返回是否有切换
pub fn segmented(ui: &mut Ui, options: &[&str], selected: &mut usize) -> bool {
    if options.is_empty() {
        return false;
    }
    let font = medium(12.5);
    let max_w = options
        .iter()
        .map(|o| text_size(ui, o, font.clone()).x)
        .fold(0.0_f32, f32::max);
    let seg_w = (max_w + 24.0).max(52.0);
    let total_w = seg_w * options.len() as f32;
    let h = 26.0;
    // 用自动分配的控件 id 作为分段 id 的基：ui.id() 是 scope id，同层多个分段控件会撞 id，
    // 后登记的会覆盖先登记的交互区（设置里的主题选择器就被下面的行覆盖过）。
    let (rect, track) = ui.allocate_exact_size(vec2(total_w, h), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(8), self::control_track());
    let mut changed = false;
    for (i, opt) in options.iter().enumerate() {
        let seg = Rect::from_min_size(
            pos2(rect.left() + i as f32 * seg_w, rect.top()),
            vec2(seg_w, h),
        );
        let rid = track.id.with(("seg", i));
        let resp = ui.interact(seg, rid, Sense::click());
        if i == *selected {
            let inner = seg.shrink2(vec2(2.0, 2.0));
            painter.rect_filled(
                inner.translate(vec2(0.0, 1.0)),
                CornerRadius::same(6),
                self::adapt(Color32::from_black_alpha(18), Color32::from_black_alpha(50)),
            );
            painter.rect_filled(inner, CornerRadius::same(6), self::card());
        }
        let fg = if i == *selected {
            self::text()
        } else if resp.hovered() {
            self::text()
        } else {
            self::text2()
        };
        painter.text(
            seg.center(),
            Align2::CENTER_CENTER,
            *opt,
            if i == *selected { semibold(12.5) } else { font.clone() },
            fg,
        );
        if resp.clicked() && i != *selected {
            *selected = i;
            changed = true;
        }
        if resp.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
    }
    changed
}

// ============================ 文本输入 ============================

fn field_frame(focused: bool, fill: Color32, border: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(fill)
        .corner_radius(CornerRadius::same(7))
        .stroke(Stroke::new(1.0, if focused { self::accent() } else { border }))
        .inner_margin(Margin::symmetric(10, 6))
}

/// 单行输入框：聚焦时强调色描边 + 柔和光晕；密码框以圆点遮蔽
pub fn input(
    ui: &mut Ui,
    id: Id,
    value: &mut String,
    hint: &str,
    width: f32,
    password: bool,
    enabled: bool,
) -> Response {
    let focused = ui.memory(|m| m.has_focus(id));
    let frame = field_frame(focused, self::field_bg(), self::border());
    let mut te = egui::TextEdit::singleline(value)
        .id(id)
        .frame(frame)
        .hint_text(egui::RichText::new(hint).font(regular(13.0)).color(self::text3()))
        .font(regular(13.0))
        .text_color(self::text())
        .desired_width(width)
        .vertical_align(egui::Align::Center)
        .margin(Margin::symmetric(10, 6));
    if password {
        te = te.password(true);
    }
    let resp = ui.add_enabled(enabled, te);
    if focused {
        ui.painter().rect_stroke(
            resp.rect.expand(3.0),
            CornerRadius::same(10),
            Stroke::new(3.0, self::accent_tint(55)),
            StrokeKind::Outside,
        );
    }
    resp
}

/// 多行输入框（备注等）
pub fn text_area(
    ui: &mut Ui,
    id: Id,
    value: &mut String,
    hint: &str,
    width: f32,
    rows: usize,
) -> Response {
    let focused = ui.memory(|m| m.has_focus(id));
    let frame = field_frame(focused, self::field_bg(), self::border());
    let resp = ui.add(
        egui::TextEdit::multiline(value)
            .id(id)
            .frame(frame)
            .hint_text(egui::RichText::new(hint).font(regular(13.0)).color(self::text3()))
            .font(regular(13.0))
            .text_color(self::text())
            .desired_width(width)
            .desired_rows(rows)
            .margin(Margin::symmetric(10, 8)),
    );
    if focused {
        ui.painter().rect_stroke(
            resp.rect.expand(3.0),
            CornerRadius::same(10),
            Stroke::new(3.0, self::accent_tint(55)),
            StrokeKind::Outside,
        );
    }
    resp
}

/// 表单字段：上方小标签 + 输入框
pub fn labeled_input(
    ui: &mut Ui,
    id: Id,
    label: &str,
    value: &mut String,
    hint: &str,
    width: f32,
    password: bool,
) -> Response {
    ui.label(egui::RichText::new(label).font(medium(11.5)).color(self::text2()));
    ui.add_space(3.0);
    input(ui, id, value, hint, width, password, true)
}

/// 错误提示条（浅红底 + 红字 + 图标）
pub fn error_banner(ui: &mut Ui, msg: &str) {
    let width = ui.available_width().max(80.0);
    egui::Frame::new()
        .fill(self::danger_soft())
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(width - 24.0);
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
                draw_icon(ui.painter(), Icon::Warning, r.center(), 15.0, self::danger());
                ui.add_space(4.0);
                let text_w = (width - 24.0 - 20.0).max(40.0);
                ui.allocate_ui_with_layout(
                    vec2(text_w, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(msg)
                                    .font(regular(12.5))
                                    .color(self::error_text()),
                            )
                            .wrap(),
                        );
                    },
                );
            });
        });
}

/// 信息提示条（浅蓝底）
pub fn info_banner(ui: &mut Ui, msg: &str) {
    let width = ui.available_width().max(80.0);
    egui::Frame::new()
        .fill(self::accent_soft())
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(width - 24.0);
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
                draw_icon(ui.painter(), Icon::Info, r.center(), 15.0, self::accent());
                ui.add_space(4.0);
                let text_w = (width - 24.0 - 20.0).max(40.0);
                ui.allocate_ui_with_layout(
                    vec2(text_w, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(msg)
                                    .font(regular(12.5))
                                    .color(self::info_text()),
                            )
                            .wrap(),
                        );
                    },
                );
            });
        });
}

// ============================ 弹窗（Sheet） ============================

/// 居中模态卡片：半透明遮罩拦截底层交互，白色圆角卡片 + 大阴影。
/// 返回闭包的结果。
pub fn modal<R>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    let screen = ctx.content_rect();
    // 遮罩：拦截点击，避免误触下层控件
    egui::Area::new(Id::new((id, "dim")))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, _resp) = ui.allocate_exact_size(screen.size(), Sense::click_and_drag());
            ui.painter()
                .rect_filled(rect, 0.0, Color32::from_black_alpha(55));
        });
    egui::Area::new(Id::new((id, "card")))
        .order(egui::Order::Foreground)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(self::card())
                .corner_radius(CornerRadius::same(14))
                .stroke(Stroke::new(1.0, self::sep()))
                .shadow(Shadow {
                    offset: [0, 18],
                    blur: 48,
                    spread: 0,
                    color: Color32::from_black_alpha(80),
                })
                .inner_margin(Margin::same(22))
                .show(ui, |ui| {
                    ui.set_width(width);
                    add(ui)
                })
                .inner
        })
        .inner
}

/// 弹窗标题：大标题 + 可选副标题
pub fn modal_header(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(egui::RichText::new(title).font(bold(17.0)).color(self::text()));
    if !subtitle.is_empty() {
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(subtitle)
                .font(regular(12.5))
                .color(self::text2()),
        );
    }
}

/// 弹窗底部按钮行（右对齐：主操作在最右）
///
/// 用 `allocate_ui_with_layout` 把这一行限制在单行按钮高度内，不能用 `with_layout`：
/// egui 0.38 里 `with_layout` 创建的子 Ui 会继承父 Ui 的全部剩余高度，横向且垂直居中的
/// 布局又会把第一行撑到整个剩余高度——于是这个「按钮行」会吃掉卡片的剩余空间、把按钮
/// 放到垂直中央，排在它后面的正文（例如帮助弹窗的滚动区）会被挤到卡片之外看不见。
pub fn modal_actions(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    ui.add_space(6.0);
    let row_h = ui.spacing().interact_size.y.max(30.0);
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), row_h),
        Layout::right_to_left(egui::Align::Center),
        |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            add(ui);
        },
    );
}

// ============================ 窗口控制按钮（Windows 风格） ============================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowAction {
    None,
    Close,
    Minimize,
    Maximize,
}

/// 单个窗口控制按钮的宽度（最小化 / 最大化 / 关闭）。
pub const CAPTION_BTN_W: f32 = 46.0;
/// 右上角三个窗口控制按钮占用的总宽度（工具栏右侧需让出的空间）。
pub const CAPTION_BAR_W: f32 = CAPTION_BTN_W * 3.0;

/// 右上角三个窗口控制按钮的矩形，从左到右依次为最小化、最大化（还原）、关闭。
/// `top_right` 为整组按钮的右上角，`bar_h` 与标题栏（工具栏）高度一致。
pub fn caption_button_rects(top_right: Pos2, bar_h: f32) -> [Rect; 3] {
    let mut out = [Rect::NOTHING; 3];
    for (i, r) in out.iter_mut().enumerate() {
        let right = top_right.x - (2 - i) as f32 * CAPTION_BTN_W;
        *r = Rect::from_min_max(
            pos2(right - CAPTION_BTN_W, top_right.y),
            pos2(right, top_right.y + bar_h),
        );
    }
    out
}

/// 自绘 Windows 风格窗口控制按钮（右上角：最小化 / 最大化·还原 / 关闭）。
/// `top_right` 为整组按钮的右上角；返回本帧被点击的按钮。
pub fn window_controls(
    ui: &mut Ui,
    top_right: Pos2,
    bar_h: f32,
    maximized: bool,
) -> WindowAction {
    let rects = caption_button_rects(top_right, bar_h);
    let tips = ["最小化", if maximized { "还原" } else { "最大化" }, "关闭"];
    let mut hovers = [false; 3];
    let mut downs = [false; 3];
    let mut clicks = [false; 3];
    for i in 0..3 {
        let resp = ui
            .interact(rects[i], ui.id().with(("win_controls", i)), Sense::click())
            .on_hover_text(tips[i]);
        hovers[i] = resp.hovered();
        downs[i] = resp.is_pointer_button_down_on();
        clicks[i] = resp.clicked();
    }
    let action = if clicks[2] {
        WindowAction::Close
    } else if clicks[0] {
        WindowAction::Minimize
    } else if clicks[1] {
        WindowAction::Maximize
    } else {
        WindowAction::None
    };

    let painter = ui.painter();
    for i in 0..3 {
        let rect = rects[i];
        let hovered = hovers[i];
        let pressed = downs[i];
        // 悬停 / 按下底：圆角小方块（Windows 11 风格）；关闭按钮悬停变红、图标变白
        let (bg, fg) = if i == 2 && hovered {
            let bg = if pressed {
                Color32::from_rgb(0xB0, 0x26, 0x18)
            } else {
                Color32::from_rgb(0xC4, 0x2B, 0x1C)
            };
            (Some(bg), Color32::WHITE)
        } else if hovered {
            (Some(if pressed { overlay(34) } else { overlay(20) }), text())
        } else {
            (None, text())
        };
        if let Some(bg) = bg {
            let pill = rect.shrink2(vec2(2.0, 7.0));
            painter.rect_filled(pill, CornerRadius::same(4), bg);
        }
        let c = rect.center();
        let stroke = Stroke::new(1.1, fg);
        match i {
            0 => {
                // 最小化：一条横线
                painter.line_segment([pos2(c.x - 5.0, c.y), pos2(c.x + 5.0, c.y)], stroke);
            }
            1 => {
                if maximized {
                    // 已最大化：两个重叠方框（还原）
                    let s = 7.0;
                    painter.rect_stroke(
                        Rect::from_center_size(pos2(c.x - 1.5, c.y - 1.5), vec2(s, s)),
                        CornerRadius::same(1),
                        stroke,
                        StrokeKind::Middle,
                    );
                    painter.rect_stroke(
                        Rect::from_center_size(pos2(c.x + 1.5, c.y + 1.5), vec2(s, s)),
                        CornerRadius::same(1),
                        stroke,
                        StrokeKind::Middle,
                    );
                } else {
                    // 最大化：一个方框
                    painter.rect_stroke(
                        Rect::from_center_size(c, vec2(9.0, 9.0)),
                        CornerRadius::same(1),
                        stroke,
                        StrokeKind::Middle,
                    );
                }
            }
            _ => {
                // 关闭：叉号
                let close_stroke = Stroke::new(1.2, fg);
                painter.line_segment(
                    [pos2(c.x - 5.0, c.y - 5.0), pos2(c.x + 5.0, c.y + 5.0)],
                    close_stroke,
                );
                painter.line_segment(
                    [pos2(c.x + 5.0, c.y - 5.0), pos2(c.x - 5.0, c.y + 5.0)],
                    close_stroke,
                );
            }
        }
    }
    action
}

/// 绘制一条顶部标题栏区域的拖拽手柄所需的交互（在窗口按钮之前调用，
/// 这样窗口按钮与工具栏按钮会优先获得点击）。
pub fn drag_region(ui: &mut Ui, rect: Rect, maximized: bool) -> bool {
    let resp = ui.interact(rect, ui.id().with("titlebar_drag"), Sense::click_and_drag());
    let ctx = ui.ctx().clone();
    if resp.drag_started() {
        ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
    }
    if resp.double_clicked() {
        ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
    }
    resp.dragged()
}

// ============================ 其它 ============================

/// 从内嵌 PNG 解码出指定边长的 RGBA 像素（用于窗口图标 / 托盘图标）。
pub fn icon_rgba(px: u32) -> Option<(Vec<u8>, u32, u32)> {
    let bytes: &[u8] = include_bytes!("../assets/icon.png");
    let img = image::load_from_memory(bytes).ok()?;
    let rgba = img.to_rgba8();
    let out = if rgba.width() != px || rgba.height() != px {
        image::imageops::resize(&rgba, px, px, image::imageops::FilterType::Lanczos3)
    } else {
        rgba
    };
    Some((out.into_raw(), px, px))
}

#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod appearance_tests {
    use super::*;

    /// 主题状态是全局的：本模块测试串行执行，避免互相改写当前色板


    #[test]
    fn appearance_follows_system_theme_and_switches_palette() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // 浅色
        set_dark_mode(false);
        assert_eq!(window_bg(), Color32::from_rgb(0xF5, 0xF5, 0xF7));
        assert_eq!(text(), Color32::from_rgb(0x1D, 0x1D, 0x1F));
        assert!(!build_visuals(false).dark_mode);

        // 深色
        set_dark_mode(true);
        assert_eq!(window_bg(), Color32::from_rgb(0x1E, 0x1E, 0x20));
        assert_eq!(text(), Color32::from_rgb(0xF5, 0xF5, 0xF7));
        assert_eq!(field_bg(), Color32::from_rgb(0x1C, 0x1C, 0x1E));
        assert!(build_visuals(true).dark_mode);
        assert_eq!(
            overlay(10),
            Color32::from_white_alpha(10),
            "深色底上的悬停叠加色应为白色"
        );

        // 跟随 egui 解析出的系统主题（ThemePreference::Dark / Light）
        let ctx = egui::Context::default();
        ctx.set_theme(egui::ThemePreference::Light);
        sync_system_theme(&ctx);
        assert!(!is_dark());
        ctx.set_theme(egui::ThemePreference::Dark);
        sync_system_theme(&ctx);
        assert!(is_dark(), "系统切到深色时应切换为深色调色板");
        ctx.set_theme(egui::ThemePreference::Light);
        sync_system_theme(&ctx);
        assert!(!is_dark(), "系统切回浅色时应切换回浅色调色板");

        // 还原默认浅色，避免影响其它测试
        set_dark_mode(false);
    }

    #[test]
    fn theme_registry_lists_gold_and_normalizes_keys() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // 注册表包含黑金，新增主题只需加 Palette + 入表
        assert!(themes().iter().any(|p| p.key == "gold" && p.name == "黑金"));
        assert_eq!(normalize_key("GOLD"), "gold");
        assert_eq!(normalize_key(""), SYSTEM_KEY);
        assert_eq!(normalize_key("unknown-theme"), SYSTEM_KEY);
        assert_eq!(appearance_hint("gold"), GOLD.hint);
        assert_eq!(appearance_hint("system"), SYSTEM_HINT);

        // 通过 apply_appearance 切到黑金：立即生效且为深色型主题
        let ctx = egui::Context::default();
        apply_appearance(&ctx, "gold");
        assert_eq!(appearance_key(), "gold");
        assert!(is_dark());
        assert_eq!(active().key, "gold");
        assert_eq!(window_bg(), Color32::from_rgb(0x0E, 0x0D, 0x0F));
        assert_eq!(accent(), Color32::from_rgb(0xD4, 0xAF, 0x6A));
        assert_eq!(
            on_accent(),
            Color32::from_rgb(0x1A, 0x14, 0x08),
            "黑金主题的主按钮文字应为深色"
        );
        assert_eq!(
            overlay(10),
            Color32::from_rgba_unmultiplied(0xD9, 0xB8, 0x78, 10)
        );
        let v = build_visuals_for(&GOLD);
        assert!(v.dark_mode);
        assert_eq!(v.panel_fill, GOLD.window_bg);
        assert_eq!(v.window_fill, GOLD.card);
        // 三套主题的主色确实不同
        let bgs: Vec<Color32> = themes().iter().map(|p| p.window_bg).collect();
        assert_eq!(bgs.len(), 3);
        assert!(bgs[0] != bgs[1] && bgs[1] != bgs[2] && bgs[0] != bgs[2]);

        // 切回跟随系统
        apply_appearance(&ctx, SYSTEM_KEY);
        assert_eq!(appearance_key(), SYSTEM_KEY);
        set_dark_mode(false);
    }
}

