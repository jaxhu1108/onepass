//! 自动输入方案（Auto-Type Scheme）：可继承、可单独设置的步骤式键入方案。
//!
//! 与旧版「自定义序列」的关系：
//! - 旧版序列是一整条模板字符串（`{USERNAME}{TAB}{PASSWORD}{ENTER}`），仍然兼容；
//! - 新方案 = 一组有序步骤，每步可以是「输入文本 / 等待 / 清空输入框」，并可带执行条件；
//! - 方案按层级生效：条目单独设置 > 条目旧版序列 > 最近的祖先分组 > … > 根分组（全局设置）> 内置默认；
//! - 同一层里，新方案优先于旧版序列。
//!
//! 本模块只负责纯数据模型、校验、描述与编译；读写 KDBX 的继承解析在 `kdbx.rs`。

use std::collections::HashMap;

use keepass::db::{CustomDataItem, CustomDataValue, EntryId, GroupId, Times};
use serde::{Deserialize, Serialize};

use crate::sequence::{self, Action, SequenceContext};

/// KDBX custom_data 中保存方案的键（与云同步合并逻辑共用同一键名）。
pub const CUSTOM_DATA_KEY: &str = "WinPass.AutoTypeScheme";
/// 恢复跟随 / 恢复默认时写入的删除墓碑键（Unix 秒字符串）：
/// 记录「这一层在规定时间删掉了自己的方案」，供云同步判断远端旧方案是否还能加回来。
/// 它不代表任何方案内容，界面也不会把它当成方案显示。
pub const CUSTOM_DATA_TOMBSTONE_KEY: &str = "WinPass.AutoTypeScheme.DeletedAt";
/// 一个方案最多包含的步骤数
pub const MAX_STEPS: usize = 20;
/// 单步等待上限（毫秒）
pub const MAX_WAIT_MS: u64 = 30_000;
/// 单步模板文本上限（字符）
pub const MAX_TEMPLATE_CHARS: usize = 2000;
/// 方案名称上限（字符）
pub const MAX_NAME_CHARS: usize = 60;

// ===================== 数据模型 =====================

/// 自动输入方案。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Scheme {
    /// 方案名称，例如「登录（含延迟）」
    pub name: String,
    /// 按顺序执行的步骤
    pub steps: Vec<Step>,
}

impl Default for Scheme {
    fn default() -> Self {
        Self::builtin()
    }
}

impl Scheme {
    /// 内置默认方案：`用户名 → Tab → 密码 → Enter`（与旧版默认序列完全一致）。
    pub fn builtin() -> Self {
        Self {
            name: "默认方案".to_string(),
            steps: vec![Step {
                name: String::new(),
                action: StepAction::Template {
                    template: sequence::DEFAULT_SEQUENCE.to_string(),
                },
                condition: Condition::Always,
            }],
        }
    }

    /// 把旧版序列模板包装成单步骤方案（用于兼容旧版条目/分组序列与窗口关联序列）。
    pub fn legacy(template: &str, name: &str) -> Self {
        Self {
            name: name.to_string(),
            steps: vec![Step {
                name: String::new(),
                action: StepAction::Template {
                    template: template.to_string(),
                },
                condition: Condition::Always,
            }],
        }
    }
}

/// 方案里的一步。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Step {
    /// 可选的自定义名称（用于步骤列表与错误提示）；为空时用动作类型名
    pub name: String,
    /// 这一步做什么
    pub action: StepAction,
    /// 执行条件；不满足时跳过这一步
    pub condition: Condition,
}

impl Default for Step {
    fn default() -> Self {
        Self {
            name: String::new(),
            action: StepAction::default(),
            condition: Condition::Always,
        }
    }
}

impl Step {
    /// 步骤的展示名：自定义名称优先，否则用动作类型名。
    pub fn display_name(&self) -> String {
        let n = self.name.trim();
        if n.is_empty() {
            self.action.type_label().to_string()
        } else {
            n.to_string()
        }
    }
}

/// 步骤的动作。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StepAction {
    /// 按旧版序列语法输入一段文本/占位符/按键组合
    Template { template: String },
    /// 等待指定毫秒
    Wait { ms: u64 },
    /// 清空当前焦点输入框
    ClearField,
}

impl Default for StepAction {
    fn default() -> Self {
        Self::Template {
            template: sequence::DEFAULT_SEQUENCE.to_string(),
        }
    }
}

impl StepAction {
    /// 动作类型名（编辑器里的类型选项 / 错误提示用）
    pub fn type_label(&self) -> &'static str {
        match self {
            StepAction::Template { .. } => "输入文本",
            StepAction::Wait { .. } => "等待",
            StepAction::ClearField => "清空输入框",
        }
    }

    /// 编辑器类型分段索引：0 输入文本、1 等待、2 清空输入框
    pub fn kind_index(&self) -> usize {
        match self {
            StepAction::Template { .. } => 0,
            StepAction::Wait { .. } => 1,
            StepAction::ClearField => 2,
        }
    }
}

/// 可引用的条目字段（用于「字段不为空」条件与底部编辑状态）。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum FieldRef {
    #[default]
    Title,
    Username,
    Password,
    Url,
    Notes,
}

impl FieldRef {
    pub const ALL: [FieldRef; 5] = [
        FieldRef::Title,
        FieldRef::Username,
        FieldRef::Password,
        FieldRef::Url,
        FieldRef::Notes,
    ];

    pub fn label(self) -> &'static str {
        match self {
            FieldRef::Title => "标题",
            FieldRef::Username => "用户名",
            FieldRef::Password => "密码",
            FieldRef::Url => "网址",
            FieldRef::Notes => "备注",
        }
    }

    /// 从条目字段读值（用于条件判定）
    pub fn value(self, ctx: &SequenceContext) -> &str {
        match self {
            FieldRef::Title => &ctx.title,
            FieldRef::Username => &ctx.username,
            FieldRef::Password => &ctx.password,
            FieldRef::Url => &ctx.url,
            FieldRef::Notes => &ctx.notes,
        }
    }

    pub fn from_index(i: usize) -> FieldRef {
        Self::ALL.get(i).copied().unwrap_or(FieldRef::Title)
    }
}

/// 步骤的执行条件。条件在开始执行前判定：满足则执行，不满足则跳过该步并在结果里说明。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Condition {
    /// 总是执行
    #[default]
    Always,
    /// 条目的某个字段不为空
    FieldNotEmpty { field: FieldRef },
    /// 目标窗口标题包含指定文字
    TitleContains { text: String },
    /// 目标窗口标题不包含指定文字
    TitleNotContains { text: String },
    /// 条目网址包含指定文字
    UrlContains { text: String },
    /// 条目标签包含指定文字
    TagContains { text: String },
}

impl Condition {
    /// 编辑器下拉框中的条件类型
    pub fn kind_label(&self) -> &'static str {
        match self {
            Condition::Always => "总是执行",
            Condition::FieldNotEmpty { .. } => "字段不为空",
            Condition::TitleContains { .. } => "窗口标题包含",
            Condition::TitleNotContains { .. } => "窗口标题不包含",
            Condition::UrlContains { .. } => "网址包含",
            Condition::TagContains { .. } => "标签包含",
        }
    }

    /// 编辑器下拉框选项（顺序即索引）
    pub const KIND_LABELS: [&'static str; 6] = [
        "总是执行",
        "窗口标题包含",
        "窗口标题不包含",
        "网址包含",
        "标签包含",
        "字段不为空",
    ];

    pub fn kind_index(&self) -> usize {
        match self {
            Condition::Always => 0,
            Condition::TitleContains { .. } => 1,
            Condition::TitleNotContains { .. } => 2,
            Condition::UrlContains { .. } => 3,
            Condition::TagContains { .. } => 4,
            Condition::FieldNotEmpty { .. } => 5,
        }
    }

    /// 把下拉框选项换成条件（切换类型时尽量保留原文本）
    pub fn with_kind(kind: usize, prev: &Condition) -> Condition {
        let old_text = match prev {
            Condition::TitleContains { text }
            | Condition::TitleNotContains { text }
            | Condition::UrlContains { text }
            | Condition::TagContains { text } => text.clone(),
            _ => String::new(),
        };
        let old_field = match prev {
            Condition::FieldNotEmpty { field } => *field,
            _ => FieldRef::Title,
        };
        match kind {
            0 => Condition::Always,
            1 => Condition::TitleContains { text: old_text },
            2 => Condition::TitleNotContains { text: old_text },
            3 => Condition::UrlContains { text: old_text },
            4 => Condition::TagContains { text: old_text },
            _ => Condition::FieldNotEmpty { field: old_field },
        }
    }

    pub fn is_always(&self) -> bool {
        matches!(self, Condition::Always)
    }

    /// 条件里可编辑的文本（没有则返回 None）
    pub fn text_mut(&mut self) -> Option<&mut String> {
        match self {
            Condition::TitleContains { text }
            | Condition::TitleNotContains { text }
            | Condition::UrlContains { text }
            | Condition::TagContains { text } => Some(text),
            _ => None,
        }
    }

    /// 条件的人类语言描述（用于预览、报告与摘要）
    pub fn text(&self) -> String {
        match self {
            Condition::Always => "总是执行".to_string(),
            Condition::FieldNotEmpty { field } => {
                format!("如果「{}」不为空则继续，否则跳过", field.label())
            }
            Condition::TitleContains { text } => {
                format!("如果窗口标题包含「{text}」则继续，否则跳过")
            }
            Condition::TitleNotContains { text } => {
                format!("如果窗口标题不包含「{text}」则继续，否则跳过")
            }
            Condition::UrlContains { text } => {
                format!("如果网址包含「{text}」则继续，否则跳过")
            }
            Condition::TagContains { text } => {
                format!("如果标签包含「{text}」则继续，否则跳过")
            }
        }
    }

    /// 按当前目标窗口标题、条目上下文与标签判定条件是否满足。
    pub fn evaluate(&self, window_title: &str, ctx: &SequenceContext, tags: &[String]) -> bool {
        match self {
            Condition::Always => true,
            Condition::FieldNotEmpty { field } => !field.value(ctx).trim().is_empty(),
            Condition::TitleContains { text } => contains_ci(window_title, text),
            Condition::TitleNotContains { text } => !contains_ci(window_title, text),
            Condition::UrlContains { text } => contains_ci(&ctx.url, text),
            Condition::TagContains { text } => tags.iter().any(|t| contains_ci(t, text)),
        }
    }
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    let n = needle.trim();
    if n.is_empty() {
        return true;
    }
    haystack.to_lowercase().contains(&n.to_lowercase())
}

// ===================== 错误类型 =====================

/// 方案校验/编译错误。`step` 从 1 开始，0 表示整个方案的问题。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemeError {
    pub step: usize,
    pub step_name: String,
    pub message: String,
    pub hint: String,
}

impl SchemeError {
    pub fn whole(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            step: 0,
            step_name: String::new(),
            message: message.into(),
            hint: hint.into(),
        }
    }

    pub fn at(
        step: usize,
        step_name: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            step,
            step_name: step_name.into(),
            message: message.into(),
            hint: hint.into(),
        }
    }

    /// 单行摘要（用于 toast / 报告里的简短展示）
    pub fn summary(&self) -> String {
        self.to_string()
    }
}

impl std::fmt::Display for SchemeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hint = self.hint.trim().trim_end_matches(['。', '.', '！', '!']);
        if self.step == 0 {
            if hint.is_empty() {
                write!(f, "{}。", self.message.trim().trim_end_matches(['。', '.']))
            } else {
                write!(f, "{}：{}。", self.message.trim().trim_end_matches(['：', ':']), hint)
            }
        } else if hint.is_empty() {
            write!(f, "第 {} 步「{}」的{}。", self.step, self.step_name, self.message)
        } else {
            write!(
                f,
                "第 {} 步「{}」的{}：{}。",
                self.step, self.step_name, self.message, hint
            )
        }
    }
}

impl std::error::Error for SchemeError {}

// ===================== 校验 =====================

/// 静态校验方案（不依赖条目内容；模板语法用空上下文预检）。
pub fn validate(scheme: &Scheme) -> Result<(), SchemeError> {
    let name = scheme.name.trim();
    if name.is_empty() {
        return Err(SchemeError::whole(
            "方案还没有名称",
            "请填写名称，例如「登录（含延迟）」",
        ));
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(SchemeError::whole(
            format!("方案名称过长（最多 {MAX_NAME_CHARS} 个字符）"),
            "请缩短名称",
        ));
    }
    if scheme.steps.is_empty() {
        return Err(SchemeError::whole(
            format!("方案「{name}」还没有步骤"),
            "请添加至少一个步骤，例如「输入文本」",
        ));
    }
    if scheme.steps.len() > MAX_STEPS {
        return Err(SchemeError::whole(
            format!(
                "方案「{name}」共有 {} 步，超过上限 {MAX_STEPS} 步",
                scheme.steps.len()
            ),
            "请合并或删除多余的步骤",
        ));
    }

    for (idx, step) in scheme.steps.iter().enumerate() {
        let n = idx + 1;
        let label = step.display_name();
        match &step.action {
            StepAction::Template { template } => {
                if template.trim().is_empty() {
                    return Err(SchemeError::at(
                        n,
                        label,
                        "内容为空",
                        "请填写要键入的文本或占位符，例如 {USERNAME}",
                    ));
                }
                if template.chars().count() > MAX_TEMPLATE_CHARS {
                    return Err(SchemeError::at(
                        n,
                        label,
                        format!("内容过长（超过 {MAX_TEMPLATE_CHARS} 个字符）"),
                        "请拆成多个步骤或缩短文本",
                    ));
                }
                if let Err(e) = sequence::compile(template, &SequenceContext::default()) {
                    return Err(SchemeError::at(
                        n,
                        label,
                        "模板无法编译",
                        format!("{e}。请检查花括号里的占位符或按键名，或查看「方案怎么用？」"),
                    ));
                }
            }
            StepAction::Wait { ms } => {
                if *ms > MAX_WAIT_MS {
                    return Err(SchemeError::at(
                        n,
                        label,
                        "等待时长无效",
                        format!("请填 0–{MAX_WAIT_MS} 之间的毫秒数，例如 500"),
                    ));
                }
            }
            StepAction::ClearField => {}
        }
        match &step.condition {
            Condition::Always | Condition::FieldNotEmpty { .. } => {}
            Condition::TitleContains { text }
            | Condition::TitleNotContains { text }
            | Condition::UrlContains { text }
            | Condition::TagContains { text } => {
                if text.trim().is_empty() {
                    return Err(SchemeError::at(
                        n,
                        label,
                        "条件缺少内容",
                        "请填写要匹配的文字，或把执行条件改为「总是执行」",
                    ));
                }
            }
        }
    }
    Ok(())
}

// ===================== 模板描述 =====================

/// 模板扫描后的可读片段（只用于人类语言描述与耗时估算，不参与实际输入）
enum TplToken {
    Text(String),
    Key {
        base: String,
        shift: bool,
        ctrl: bool,
        alt: bool,
    },
    Placeholder(String),
    Delay(u64),
    Clear,
    Unsupported(String),
}

fn mods_any(shift: bool, ctrl: bool, alt: bool) -> bool {
    shift || ctrl || alt
}

fn mods_prefix(shift: bool, ctrl: bool, alt: bool) -> String {
    let mut s = String::new();
    if ctrl {
        s.push_str("Ctrl+");
    }
    if alt {
        s.push_str("Alt+");
    }
    if shift {
        s.push_str("Shift+");
    }
    s
}

fn key_label(upper: &str) -> String {
    match upper {
        "TAB" => "Tab".into(),
        "ENTER" | "RETURN" => "Enter".into(),
        "UP" => "↑".into(),
        "DOWN" => "↓".into(),
        "LEFT" => "←".into(),
        "RIGHT" => "→".into(),
        "DELETE" | "DEL" => "Delete".into(),
        "HOME" => "Home".into(),
        "END" => "End".into(),
        "PGUP" | "PAGEUP" => "PageUp".into(),
        "PGDN" | "PAGEDOWN" => "PageDown".into(),
        "SPACE" => "空格".into(),
        "BACKSPACE" | "BS" | "BKSP" => "退格".into(),
        "CAPSLOCK" => "CapsLock".into(),
        "ESC" | "ESCAPE" => "Esc".into(),
        "WIN" | "LWIN" => "Win".into(),
        "RWIN" => "右 Win".into(),
        "HELP" => "Help".into(),
        "ADD" => "小键盘 +".into(),
        "SUBTRACT" => "小键盘 -".into(),
        "MULTIPLY" => "小键盘 *".into(),
        "DIVIDE" => "小键盘 /".into(),
        other => {
            if let Some(rest) = other.strip_prefix("NUMPAD") {
                format!("小键盘 {rest}")
            } else {
                other.to_string()
            }
        }
    }
}

fn placeholder_label(name: &str) -> Option<String> {
    let trimmed = name.trim();
    let upper = trimmed.to_ascii_uppercase();
    let label = match upper.as_str() {
        "TITLE" => "标题".to_string(),
        "USERNAME" => "用户名".to_string(),
        "PASSWORD" => "密码".to_string(),
        "URL" => "网址".to_string(),
        "NOTES" => "备注".to_string(),
        "UUID" => "UUID".to_string(),
        "TOTP" | "TIMEOTP" => "两步验证码".to_string(),
        "GROUP" | "GROUP_SEL" => "分组名".to_string(),
        "GROUP_PATH" | "GROUP_SEL_PATH" => "分组路径".to_string(),
        "GROUP_NOTES" | "GROUP_SEL_NOTES" => "分组备注".to_string(),
        "DB_PATH" => "数据库路径".to_string(),
        "DB_DIR" => "数据库目录".to_string(),
        "DB_NAME" => "数据库名".to_string(),
        "DB_EXT" => "数据库扩展名".to_string(),
        "ENV_DIRSEP" => "路径分隔符".to_string(),
        "ENV_PROGRAMFILES_X86" => "Program Files (x86)".to_string(),
        _ => {
            if let Some((prefix, field)) = trimmed.split_once(':') {
                let up = prefix.trim().to_ascii_uppercase();
                if up == "S" {
                    let fname = field.trim();
                    if fname.is_empty() {
                        return Some("自定义字段".to_string());
                    }
                    return Some(format!("自定义字段「{fname}」"));
                }
                if up == "URL" {
                    let part = field.trim().to_ascii_uppercase();
                    let p = match part.as_str() {
                        "RMVSCM" => "网址（去掉协议）",
                        "SCM" => "网址协议",
                        "HOST" => "网址主机",
                        "PORT" => "网址端口",
                        "PATH" => "网址路径",
                        "QUERY" => "网址查询",
                        "USERINFO" => "网址用户信息",
                        "USERNAME" => "网址用户名",
                        "PASSWORD" => "网址密码",
                        _ => return None,
                    };
                    return Some(p.to_string());
                }
            }
            return None;
        }
    };
    Some(label)
}

fn find_close(chars: &[char], from: usize) -> Option<usize> {
    let mut i = from;
    while i < chars.len() {
        if chars[i] == '}' {
            return Some(i);
        }
        if chars[i] == '{' {
            return None;
        }
        i += 1;
    }
    None
}

fn scan_template(tmpl: &str) -> Vec<TplToken> {
    let chars: Vec<char> = tmpl.chars().collect();
    let mut out: Vec<TplToken> = Vec::new();
    let mut text = String::new();
    let mut shift = false;
    let mut ctrl = false;
    let mut alt = false;

    fn flush(text: &mut String, out: &mut Vec<TplToken>) {
        if !text.is_empty() {
            out.push(TplToken::Text(std::mem::take(text)));
        }
    }

    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '+' | '^' | '%' => {
                match c {
                    '+' => shift = true,
                    '^' => ctrl = true,
                    '%' => alt = true,
                    _ => {}
                }
                i += 1;
                continue;
            }
            '~' => {
                flush(&mut text, &mut out);
                out.push(TplToken::Key {
                    base: "Enter".into(),
                    shift,
                    ctrl,
                    alt,
                });
                shift = false;
                ctrl = false;
                alt = false;
                i += 1;
                continue;
            }
            '{' => {
                if let Some(close) = find_close(&chars, i + 1) {
                    let inner: String = chars[i + 1..close].iter().collect();
                    let trimmed = inner.trim();
                    let upper = trimmed.to_ascii_uppercase();
                    flush(&mut text, &mut out);
                    let token = if sequence::key_name_vk(trimmed).is_some() {
                        TplToken::Key {
                            base: key_label(&upper),
                            shift,
                            ctrl,
                            alt,
                        }
                    } else if upper == "CLEARFIELD" {
                        TplToken::Clear
                    } else if let Some(rest) = upper.strip_prefix("DELAY") {
                        let digits = rest.trim_start_matches([' ', '=']).trim();
                        if !digits.is_empty() && digits.chars().all(|ch| ch.is_ascii_digit()) {
                            match digits.parse::<u64>() {
                                Ok(ms) => TplToken::Delay(ms.min(60_000)),
                                Err(_) => TplToken::Text(format!("{{{inner}}}")),
                            }
                        } else {
                            TplToken::Text(format!("{{{inner}}}"))
                        }
                    } else if matches!(
                        upper.as_str(),
                        "PICKFIELD" | "PICKCHARS" | "HMACOTP" | "HOTP"
                    ) {
                        TplToken::Unsupported(format!("{{{upper}}}"))
                    } else if let Some(label) = placeholder_label(trimmed) {
                        if mods_any(shift, ctrl, alt) {
                            TplToken::Placeholder(format!(
                                "{}{}",
                                mods_prefix(shift, ctrl, alt),
                                label
                            ))
                        } else {
                            TplToken::Placeholder(label)
                        }
                    } else {
                        TplToken::Text(format!("{{{inner}}}"))
                    };
                    out.push(token);
                    shift = false;
                    ctrl = false;
                    alt = false;
                    i = close + 1;
                    continue;
                }
                text.push('{');
                shift = false;
                ctrl = false;
                alt = false;
                i += 1;
                continue;
            }
            _ => {
                if mods_any(shift, ctrl, alt) {
                    flush(&mut text, &mut out);
                    if c.is_ascii_alphanumeric() {
                        out.push(TplToken::Key {
                            base: c.to_string(),
                            shift,
                            ctrl,
                            alt,
                        });
                    } else if c == ' ' {
                        out.push(TplToken::Key {
                            base: "空格".into(),
                            shift,
                            ctrl,
                            alt,
                        });
                    } else {
                        out.push(TplToken::Text(c.to_string()));
                    }
                    shift = false;
                    ctrl = false;
                    alt = false;
                } else {
                    text.push(c);
                }
                i += 1;
                continue;
            }
        }
    }
    flush(&mut text, &mut out);
    out
}

fn short_text(s: &str) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let max = 24usize;
    for c in s.chars() {
        if count >= max {
            out.push('…');
            break;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
        count += 1;
    }
    out
}

impl TplToken {
    fn describe(&self) -> String {
        match self {
            TplToken::Text(s) => format!("文本「{}」", short_text(s)),
            TplToken::Key {
                base,
                shift,
                ctrl,
                alt,
            } => format!("{}{}", mods_prefix(*shift, *ctrl, *alt), base),
            TplToken::Placeholder(s) => s.clone(),
            TplToken::Delay(ms) => format!("等待 {ms} 毫秒"),
            TplToken::Clear => "清空当前输入框".into(),
            TplToken::Unsupported(sym) => format!("暂不支持的命令 {sym}"),
        }
    }

    fn estimate_ms(&self) -> u64 {
        match self {
            TplToken::Text(s) => s.chars().count() as u64 * 30 + 12,
            TplToken::Key { .. } => 40,
            TplToken::Placeholder(_) => 250,
            TplToken::Delay(ms) => *ms,
            TplToken::Clear => 70,
            TplToken::Unsupported(_) => 0,
        }
    }
}

/// 把模板描述成人类语言，例如 `{USERNAME}{TAB}{PASSWORD}{ENTER}` → `用户名 → Tab → 密码 → Enter`。
pub fn describe_template(template: &str) -> String {
    if template.trim().is_empty() {
        return String::new();
    }
    let tokens = scan_template(template);
    tokens
        .iter()
        .map(|t| t.describe())
        .collect::<Vec<_>>()
        .join(" → ")
}

/// 单步动作的人类语言描述（不含条件）。
pub fn describe_action(action: &StepAction) -> String {
    match action {
        StepAction::Template { template } => {
            let d = describe_template(template);
            if d.is_empty() {
                "（空）".to_string()
            } else {
                d
            }
        }
        StepAction::Wait { ms } => format!("等待 {ms} 毫秒"),
        StepAction::ClearField => "清空当前输入框".to_string(),
    }
}

/// 静态估算单步耗时（毫秒）；只用于「约 X 秒」的摘要，不影响真实执行节奏。
pub fn estimate_step_ms(action: &StepAction) -> u64 {
    match action {
        StepAction::Template { template } => scan_template(template)
            .iter()
            .map(TplToken::estimate_ms)
            .sum(),
        StepAction::Wait { ms } => *ms,
        StepAction::ClearField => 70,
    }
}

/// 静态估算整个方案耗时（毫秒）。
pub fn estimated_ms(scheme: &Scheme) -> u64 {
    scheme.steps.iter().map(|s| estimate_step_ms(&s.action)).sum()
}

/// 方案的一行摘要：`N 步 · 约 X 秒 · M 个条件`（编辑器与跟随卡片用，基于静态估算）。
pub fn scheme_summary_line(scheme: &Scheme) -> String {
    let secs = (estimated_ms(scheme) as f64 / 1000.0).max(0.1);
    let conds = scheme
        .steps
        .iter()
        .filter(|s| !s.condition.is_always())
        .count();
    format!(
        "{} 步 · 约 {:.1} 秒 · {} 个条件",
        scheme.steps.len(),
        secs,
        conds
    )
}

/// 单步在列表里的完整描述：`等待 500 毫秒` / `用户名 → Tab（如果窗口标题包含「Chrome」则继续，否则跳过）`。
pub fn describe_step(step: &Step) -> String {
    let action = describe_action(&step.action);
    if step.condition.is_always() {
        action
    } else {
        format!("{action}（{}）", step.condition.text())
    }
}

/// 方案预览用的步骤行（第 2 步起带条件说明）。
pub fn preview_lines(scheme: &Scheme) -> Vec<String> {
    scheme
        .steps
        .iter()
        .enumerate()
        .map(|(i, step)| {
            let name = step.display_name();
            let action = describe_action(&step.action);
            if step.condition.is_always() {
                format!("{}. {}：{}", i + 1, name, action)
            } else {
                format!(
                    "{}. {}：{}（{}）",
                    i + 1,
                    name,
                    action,
                    step.condition.text()
                )
            }
        })
        .collect()
}

// ===================== 编译 =====================

/// 编译后的单步：带实际动作、条件判定结果与描述。
#[derive(Debug, Clone)]
pub struct CompiledStep {
    /// 1-based 步骤序号
    pub index: usize,
    /// 展示名（自定义名称或动作类型名）
    pub name: String,
    /// 原始动作定义
    pub action: StepAction,
    /// 原始条件定义
    pub condition: Condition,
    /// 条件的人类语言描述
    pub condition_text: String,
    /// 条件是否满足；不满足时这一步会被跳过
    pub condition_met: bool,
    /// 实际要发送的动作（Template 已展开占位符）
    pub actions: Vec<Action>,
    /// 动作的人类语言描述（不含条件）
    pub summary: String,
}

impl CompiledStep {
    /// 给用户看的完整一行（条件不满足时标注「跳过」）
    pub fn display_line(&self) -> String {
        if self.condition_met {
            if self.condition.is_always() {
                format!("{}. {}：{}", self.index, self.name, self.summary)
            } else {
                format!(
                    "{}. {}：{}（✓ {}）",
                    self.index,
                    self.name,
                    self.summary,
                    self.condition_text
                )
            }
        } else {
            format!(
                "{}. {}：{}（将跳过：{}）",
                self.index, self.name, self.summary, self.condition_text
            )
        }
    }
}

/// 一次自动输入的完整执行计划（按当前目标窗口与条目上下文编译）。
#[derive(Debug, Clone)]
pub struct CompiledPlan {
    pub name: String,
    pub steps: Vec<CompiledStep>,
    /// 条件不满足、将被跳过的步骤序号（1-based）
    pub skipped: Vec<usize>,
    /// 估算耗时（毫秒，按编译后的实际动作估算）
    pub total_ms: u64,
}

impl CompiledPlan {
    /// 条件满足、会执行的步骤数
    pub fn active_count(&self) -> usize {
        self.steps.iter().filter(|s| s.condition_met).count()
    }

    /// 条件数（非「总是执行」的步骤数）
    pub fn condition_count(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| !s.condition.is_always())
            .count()
    }

    /// 是否至少有一件可做的事：条件满足且动作会产生实际效果。
    ///
    /// 「实际效果」指非空文本、按键或清空输入框；单独的等待（`Action::Delay`）与原样保留的
    /// 空文本不算——只有这些步骤时，执行器什么也不会输入，界面应阻止执行并说明原因。
    pub fn has_work(&self) -> bool {
        self.steps.iter().any(|s| {
            s.condition_met
                && s.actions
                    .iter()
                    .any(|a| match a {
                        Action::Text(t) => !t.is_empty(),
                        Action::Delay(_) => false,
                        Action::Key { .. } | Action::ClearField => true,
                    })
        })
    }

    /// 一行摘要：`N 步 · 约 X 秒 · M 个条件`
    pub fn summary_line(&self) -> String {
        let secs = (self.total_ms as f64 / 1000.0).max(0.1);
        format!(
            "{} 步 · 约 {:.1} 秒 · {} 个条件",
            self.steps.len(),
            secs,
            self.condition_count()
        )
    }

    /// 被跳过步骤的简短说明，例如 `第 2、4 步`；没有则 None
    pub fn skipped_text(&self) -> Option<String> {
        if self.skipped.is_empty() {
            return None;
        }
        let nums: Vec<String> = self.skipped.iter().map(|n| n.to_string()).collect();
        Some(format!("第 {} 步", nums.join("、")))
    }

    /// 擦除计划里的明文动作（密码等）。调用方在结束后必须调用。
    pub fn wipe(&mut self) {
        for s in &mut self.steps {
            sequence::wipe_actions(&mut s.actions);
        }
    }
}

impl Drop for CompiledPlan {
    /// 兜底擦除：计划被丢弃时（包括执行线程异常退出）也不把已展开的明文留在内存里。
    /// `wipe()` 是幂等的，正常路径显式调用后再 drop 不会有副作用。
    fn drop(&mut self) {
        self.wipe();
    }
}

fn estimate_actions_ms(actions: &[Action]) -> u64 {
    actions
        .iter()
        .map(|a| match a {
            Action::Text(s) => s.chars().count() as u64 * 30 + 12,
            Action::Key { .. } => 40,
            Action::Delay(ms) => *ms,
            Action::ClearField => 70,
        })
        .sum()
}

/// 按给定条目上下文、目标窗口标题与标签编译方案。
///
/// 条件在此时判定并记录在 `condition_met` 里；实际执行器按顺序只执行满足条件的步骤。
/// 若没有任何可执行步骤，调用方应阻止执行并提示原因（而不是静默什么都不做）。
pub fn compile_scheme(
    scheme: &Scheme,
    ctx: &SequenceContext,
    window_title: &str,
    tags: &[String],
) -> Result<CompiledPlan, SchemeError> {
    validate(scheme)?;
    let mut steps = Vec::with_capacity(scheme.steps.len());
    let mut skipped = Vec::new();
    let mut total_ms = 0u64;

    for (i, step) in scheme.steps.iter().enumerate() {
        let index = i + 1;
        let label = step.display_name();
        let actions = match &step.action {
            StepAction::Template { template } => {
                let compiled = sequence::compile(template, ctx).map_err(|e| {
                    SchemeError::at(
                        index,
                        label.clone(),
                        "模板无法编译",
                        format!("{e}。请检查花括号里的占位符或按键名，或查看「方案怎么用？」"),
                    )
                })?;
                // 模板里的 `{DELAY N}` 与「等待」步骤共用同一个上限（MAX_WAIT_MS），
                // 这样预览估算的耗时与实际执行一致，也不会出现超过上限的长时间等待。
                compiled
                    .into_iter()
                    .map(|a| match a {
                        Action::Delay(ms) => Action::Delay(ms.min(MAX_WAIT_MS)),
                        other => other,
                    })
                    .collect()
            }
            StepAction::Wait { ms } => vec![Action::Delay((*ms).min(MAX_WAIT_MS))],
            StepAction::ClearField => vec![Action::ClearField],
        };
        let condition_met = step.condition.evaluate(window_title, ctx, tags);
        if !condition_met {
            skipped.push(index);
        }
        total_ms += estimate_actions_ms(&actions);
        steps.push(CompiledStep {
            index,
            name: label,
            action: step.action.clone(),
            condition: step.condition.clone(),
            condition_text: step.condition.text(),
            condition_met,
            actions,
            summary: describe_action(&step.action),
        });
    }

    Ok(CompiledPlan {
        name: scheme.name.trim().to_string(),
        steps,
        skipped,
        total_ms,
    })
}

// ===================== 继承与来源 =====================

/// 方案来自哪一层。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemeSource {
    /// 内置默认（`用户名 → Tab → 密码 → Enter`）
    Builtin,
    /// 根分组的方案（全局设置）
    Global { group_id: GroupId },
    /// 某个非根分组的方案
    Group {
        group_id: GroupId,
        name: String,
        path: String,
    },
    /// 条目自己的方案（含旧版条目自定义序列）
    Entry { entry_id: EntryId },
    /// 条目窗口关联里的专属序列（优先级最高）
    Association { entry_id: EntryId },
}

impl SchemeSource {
    /// 来源标签（界面文案）
    pub fn label(&self) -> String {
        match self {
            SchemeSource::Builtin => "内置默认".to_string(),
            SchemeSource::Global { .. } => "全局设置".to_string(),
            SchemeSource::Group { name, .. } => format!("分组「{name}」"),
            SchemeSource::Entry { .. } => "本条目".to_string(),
            SchemeSource::Association { .. } => "窗口关联".to_string(),
        }
    }

    /// 这一层是否属于「跟随」层（相对条目而言：内置/全局/分组都算跟随）
    pub fn is_following(&self) -> bool {
        matches!(
            self,
            SchemeSource::Builtin | SchemeSource::Global { .. } | SchemeSource::Group { .. }
        )
    }

    pub fn group_id(&self) -> Option<GroupId> {
        match self {
            SchemeSource::Global { group_id } | SchemeSource::Group { group_id, .. } => {
                Some(*group_id)
            }
            _ => None,
        }
    }
}

/// 某个条目/分组最终生效的方案及其来源。
#[derive(Debug, Clone)]
pub struct EffectiveScheme {
    /// 生效的方案（当 `error` 为 Some 时回退为内置默认，仅用于界面展示）
    pub scheme: Scheme,
    /// 来源层
    pub source: SchemeSource,
    /// 是否来自旧版序列（`autotype.default_sequence` / `default_autotype_sequence` / 窗口关联序列）
    pub legacy: bool,
    /// 读取/解析错误（数据损坏等）；有错误时不得执行
    pub error: Option<SchemeError>,
}

impl EffectiveScheme {
    pub fn builtin() -> Self {
        Self {
            scheme: Scheme::builtin(),
            source: SchemeSource::Builtin,
            legacy: false,
            error: None,
        }
    }

    pub fn custom(scheme: Scheme, source: SchemeSource) -> Self {
        Self {
            scheme,
            source,
            legacy: false,
            error: None,
        }
    }

    /// 以旧版序列包装出的生效方案（`legacy: true`）
    pub fn from_legacy(scheme: Scheme, source: SchemeSource) -> Self {
        Self {
            scheme,
            source,
            legacy: true,
            error: None,
        }
    }

    pub fn broken(error: SchemeError, source: SchemeSource) -> Self {
        Self {
            scheme: Scheme::builtin(),
            source,
            legacy: false,
            error: Some(error),
        }
    }

    pub fn is_builtin(&self) -> bool {
        matches!(self.source, SchemeSource::Builtin) && self.error.is_none()
    }

    /// 来源标签，例如「全局设置」「分组「工作」」「本条目」
    pub fn source_label(&self) -> String {
        self.source.label()
    }

    /// 状态的简短文案：跟随 / 已单独设置 / 有误 / 窗口关联优先
    pub fn state_label(&self) -> &'static str {
        if self.error.is_some() {
            "有误"
        } else {
            match &self.source {
                SchemeSource::Builtin => "默认",
                SchemeSource::Global { .. } => "跟随全局设置",
                SchemeSource::Group { .. } => "跟随分组设置",
                SchemeSource::Association { .. } => "窗口关联优先",
                SchemeSource::Entry { .. } if self.legacy => "已单独设置（旧版序列）",
                SchemeSource::Entry { .. } => "已单独设置",
            }
        }
    }

    /// 是否跟随上层（内置/全局/分组）而不是本条目单独设置
    pub fn is_following(&self) -> bool {
        self.source.is_following()
    }

    /// 来源说明（给用户看的一句完整话）
    pub fn source_sentence(&self) -> String {
        match &self.source {
            SchemeSource::Builtin => "未单独设置，使用内置默认方案".to_string(),
            SchemeSource::Global { .. } => "来自全局设置（根分组）".to_string(),
            SchemeSource::Group { name, path, .. } => {
                if path.is_empty() {
                    format!("来自分组「{name}」")
                } else {
                    format!("来自分组「{path}」")
                }
            }
            SchemeSource::Association { .. } => "来自本条目窗口关联里的专属序列（仅对该窗口生效）".to_string(),
            SchemeSource::Entry { .. } if self.legacy => "来自本条目单独设置的旧版自定义序列".to_string(),
            SchemeSource::Entry { .. } => "来自本条目单独设置".to_string(),
        }
    }
}

/// 某层方案变化时会影响的条目统计（用于「保存后将影响 N 个跟随此层的条目」提示）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SchemeImpact {
    /// 跟随这一层的条目数（改动会生效）
    pub following: usize,
    /// 在条目层单独设置（或旧版自定义序列）的条目数（不受影响）
    pub custom: usize,
}

impl SchemeImpact {
    /// 给用户看的影响范围提示：`将影响 N 个跟随{what}的条目；已单独设置的 M 个不受影响。`
    pub fn sentence(&self, what: &str) -> String {
        let mut s = String::new();
        if self.following > 0 {
            s.push_str(&format!("将影响 {} 个跟随{what}的条目", self.following));
        } else {
            s.push_str(&format!("当前没有条目跟随{what}"));
        }
        if self.custom > 0 {
            s.push_str(&format!("；已单独设置的 {} 个不受影响。", self.custom));
        } else {
            s.push('。');
        }
        s
    }

    /// 移除本层设置后的影响提示（恢复跟随 / 恢复默认）
    pub fn restore_sentence(&self, what: &str) -> String {
        if self.following == 0 {
            format!("当前没有条目跟随{what}")
        } else {
            format!("{} 个跟随{what}的条目将改为继承上一层的方案", self.following)
        }
    }
}

// ===================== KDBX custom_data 存取 =====================

/// 把方案序列化成存进 `custom_data["WinPass.AutoTypeScheme"]` 的 JSON 文本。
pub fn to_json(scheme: &Scheme) -> Result<String, SchemeError> {
    serde_json::to_string(scheme).map_err(|e| {
        SchemeError::whole(
            "方案无法保存",
            format!("把方案转换成存储格式时失败（{e}）。请重试，或减少内容后再试。"),
        )
    })
}

/// 解析从 `custom_data` 里读出的 JSON 文本；失败时给出可操作的错误说明。
pub fn parse_stored(raw: &str) -> Result<Scheme, SchemeError> {
    let scheme: Scheme = serde_json::from_str(raw).map_err(|e| {
        SchemeError::whole(
            "保存的方案数据无法读取",
            format!(
                "保存在数据库里的自动输入方案已损坏或格式不兼容（{e}）。可在对应条目/分组里重新设置方案，或恢复跟随上一层。"
            ),
        )
    })?;
    Ok(scheme)
}

/// 从 `custom_data` 读取方案。
///
/// 返回 `None` 表示该层没有单独设置方案；`Some(Err(..))` 表示有数据但读不出来。
pub fn read_custom(custom: &HashMap<String, CustomDataItem>) -> Option<Result<Scheme, SchemeError>> {
    let item = custom.get(CUSTOM_DATA_KEY)?;
    let Some(value) = &item.value else {
        return Some(Err(SchemeError::whole(
            "保存的方案数据无法读取",
            "保存在数据库里的方案缺少内容。可在对应条目/分组里重新设置方案，或恢复跟随上一层。",
        )));
    };
    match value {
        CustomDataValue::String(raw) => Some(parse_stored(raw)),
        CustomDataValue::Binary(_) => Some(Err(SchemeError::whole(
            "保存的方案数据无法读取",
            "保存在数据库里的方案不是文本格式。可在对应条目/分组里重新设置方案，或恢复跟随上一层。",
        ))),
    }
}

/// 写入或移除 `custom_data` 里的方案（`None` 表示恢复跟随）。
///
/// - `Some(..)`：写入 `CUSTOM_DATA_KEY`，并清掉之前的删除墓碑（这一层又有方案了）；
/// - `None`：删掉 `CUSTOM_DATA_KEY`，同时写入 `CUSTOM_DATA_TOMBSTONE_KEY` 墓碑（Unix 秒）。
///   墓碑用于云同步：另一台设备若还带着这一层较早保存的旧方案，合并时不会把它加回来；
///   只有在墓碑之后重新保存的新方案才会生效。
pub fn write_custom(custom: &mut HashMap<String, CustomDataItem>, scheme: Option<&Scheme>) {
    match scheme {
        Some(s) => {
            if let Ok(json) = to_json(s) {
                custom.insert(
                    CUSTOM_DATA_KEY.to_string(),
                    CustomDataItem {
                        value: Some(CustomDataValue::String(json)),
                        last_modification_time: Some(Times::now()),
                    },
                );
                custom.remove(CUSTOM_DATA_TOMBSTONE_KEY);
            }
        }
        None => {
            custom.remove(CUSTOM_DATA_KEY);
            let now = Times::now();
            custom.insert(
                CUSTOM_DATA_TOMBSTONE_KEY.to_string(),
                CustomDataItem {
                    value: Some(CustomDataValue::String(
                        now.and_utc().timestamp().to_string(),
                    )),
                    last_modification_time: Some(now),
                },
            );
        }
    }
}

/// 该层是否存有方案数据（哪怕内容已损坏）。
pub fn stored_has_scheme(custom: &HashMap<String, CustomDataItem>) -> bool {
    custom.contains_key(CUSTOM_DATA_KEY)
}

/// 读取删除墓碑的 Unix 秒（`CUSTOM_DATA_TOMBSTONE_KEY`）。没有墓碑或内容无法解析时返回 `None`。
pub fn tombstone_secs(custom: &HashMap<String, CustomDataItem>) -> Option<i64> {
    let item = custom.get(CUSTOM_DATA_TOMBSTONE_KEY)?;
    let Some(CustomDataValue::String(raw)) = &item.value else {
        return None;
    };
    raw.trim().parse::<i64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> SequenceContext {
        SequenceContext {
            title: "GitHub".into(),
            username: "alice".into(),
            password: "pw1234".into(),
            url: "https://github.com/login".into(),
            notes: "备注".into(),
            uuid: "UUID-1".into(),
            group: "工作".into(),
            group_path: "工作/开发".into(),
            ..Default::default()
        }
    }

    fn scheme(name: &str, steps: Vec<Step>) -> Scheme {
        Scheme {
            name: name.into(),
            steps,
        }
    }

    fn tpl(template: &str) -> Step {
        Step {
            name: String::new(),
            action: StepAction::Template {
                template: template.into(),
            },
            condition: Condition::Always,
        }
    }

    fn wait(ms: u64) -> Step {
        Step {
            name: String::new(),
            action: StepAction::Wait { ms },
            condition: Condition::Always,
        }
    }

    fn cond(mut step: Step, c: Condition) -> Step {
        step.condition = c;
        step
    }

    #[test]
    fn builtin_default_scheme_matches_legacy_sequence() {
        let s = Scheme::builtin();
        assert_eq!(s.name, "默认方案");
        assert!(validate(&s).is_ok());
        let plan = compile_scheme(&s, &ctx(), "GitHub - Chrome", &[]).unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert!(plan.steps[0].condition_met);
        assert_eq!(plan.steps[0].summary, "用户名 → Tab → 密码 → Enter");
        let legacy = sequence::compile(sequence::DEFAULT_SEQUENCE, &ctx()).unwrap();
        assert_eq!(plan.steps[0].actions, legacy);
        assert!(plan.has_work());
        assert_eq!(plan.active_count(), 1);
        assert_eq!(plan.condition_count(), 0);
        assert!(plan.summary_line().ends_with("1 个条件") == false);
        assert!(plan.summary_line().starts_with("1 步 · 约 "));
        assert!(plan.summary_line().contains(" 秒 · 0 个条件"));
        assert_eq!(Scheme::default(), s);
    }

    #[test]
    fn validate_reports_actionable_step_errors() {
        // 空步骤
        let e = validate(&scheme("空方案", vec![])).unwrap_err();
        assert_eq!(e.step, 0);
        assert!(e.to_string().contains("“空方案”") || e.to_string().contains("「空方案」"));
        assert!(e.to_string().contains("还没有步骤"));

        // 等待超上限：与技能文档一致的句式
        let s = scheme(
            "延迟登录",
            vec![
                tpl("{USERNAME}"),
                tpl("{TAB}"),
                wait(MAX_WAIT_MS + 1),
            ],
        );
        let e = validate(&s).unwrap_err();
        assert_eq!(e.step, 3);
        assert_eq!(
            e.to_string(),
            "第 3 步「等待」的等待时长无效：请填 0–30000 之间的毫秒数，例如 500。"
        );

        // 自定义步骤名出现在错误里
        let mut step = wait(MAX_WAIT_MS + 1);
        step.name = "等页面加载".into();
        let e = validate(&scheme("x", vec![tpl("{USERNAME}"), wait(1), step])).unwrap_err();
        assert_eq!(e.step, 3);
        assert!(e.to_string().contains("「等页面加载」"));

        // 空模板
        let e = validate(&scheme("x", vec![tpl("   ")])).unwrap_err();
        assert_eq!(e.step, 1);
        assert!(e.to_string().contains("内容为空"));
        assert!(e.to_string().contains("第 1 步「输入文本」"));

        // 空条件
        let step = cond(tpl("{PASSWORD}"), Condition::TitleContains { text: "  ".into() });
        let e = validate(&scheme("x", vec![tpl("{USERNAME}"), step])).unwrap_err();
        assert_eq!(e.step, 2);
        assert!(e.to_string().contains("条件缺少内容"));

        // 不支持的模板命令
        let e = validate(&scheme("x", vec![tpl("{USERNAME}{HOTP}")])).unwrap_err();
        assert_eq!(e.step, 1);
        assert!(e.to_string().contains("模板无法编译"));
        assert!(e.to_string().contains("HMACOTP"));

        // {TOTP} / {TIMEOTP} 已支持
        assert!(validate(&scheme("x", vec![tpl("{USERNAME}{TAB}{PASSWORD}{ENTER}{TOTP}")])).is_ok());

        // 空方案名
        let e = validate(&scheme("  ", vec![tpl("{USERNAME}")])).unwrap_err();
        assert_eq!(e.step, 0);
        assert!(e.to_string().contains("还没有名称"));

        // 步骤过多
        let many: Vec<Step> = (0..=MAX_STEPS).map(|_| wait(10)).collect();
        let e = validate(&scheme("太多", many)).unwrap_err();
        assert!(e.to_string().contains("超过上限 20 步"));
    }

    #[test]
    fn legacy_scheme_wraps_template() {
        let s = Scheme::legacy("{USERNAME}{TAB}{PASSWORD}", "旧版自定义序列");
        assert_eq!(s.name, "旧版自定义序列");
        let plan = compile_scheme(&s, &ctx(), "任何窗口", &[]).unwrap();
        assert_eq!(plan.steps[0].summary, "用户名 → Tab → 密码");
        let legacy = sequence::compile("{USERNAME}{TAB}{PASSWORD}", &ctx()).unwrap();
        assert_eq!(plan.steps[0].actions, legacy);
    }

    #[test]
    fn describe_template_is_human_readable() {
        assert_eq!(
            describe_template("{USERNAME}{TAB}{PASSWORD}{ENTER}"),
            "用户名 → Tab → 密码 → Enter"
        );
        assert_eq!(describe_template("~"), "Enter");
        assert_eq!(describe_template("+{TAB}"), "Shift+Tab");
        assert_eq!(describe_template("^c"), "Ctrl+c");
        assert_eq!(describe_template("%{F4}"), "Alt+F4");
        assert_eq!(describe_template("{DELAY 500}{CLEARFIELD}"), "等待 500 毫秒 → 清空当前输入框");
        assert_eq!(describe_template("hello "), "文本「hello 」");
        assert_eq!(describe_template("{URL:HOST}{S:pin}"), "网址主机 → 自定义字段「pin」");
        assert_eq!(describe_template("{UNKNOWN}"), "文本「{UNKNOWN}」");
        assert_eq!(describe_template("{USERNAME}{TOTP}"), "用户名 → 两步验证码");
        assert_eq!(describe_template("{TIMEOTP}"), "两步验证码");
        assert_eq!(describe_template(""), "");
        // 长文本截断
        assert!(describe_template("abcdefghijklmnopqrstuvwxyz0123456789").contains('…'));
    }

    #[test]
    fn compile_evaluates_conditions_before_execution() {
        let s = scheme(
            "条件测试",
            vec![
                tpl("{USERNAME}"),
                cond(
                    tpl("{PASSWORD}"),
                    Condition::TitleContains {
                        text: "chrome".into(),
                    },
                ),
                cond(wait(100), Condition::TitleNotContains { text: "Chrome".into() }),
                cond(
                    tpl("{ENTER}"),
                    Condition::FieldNotEmpty {
                        field: FieldRef::Password,
                    },
                ),
                cond(
                    tpl("{TAB}"),
                    Condition::UrlContains {
                        text: "gitlab".into(),
                    },
                ),
                cond(
                    tpl("{TAB}"),
                    Condition::TagContains {
                        text: "构建".into(),
                    },
                ),
                cond(
                    tpl("{TAB}"),
                    Condition::FieldNotEmpty {
                        field: FieldRef::Notes,
                    },
                ),
            ],
        );
        let plan = compile_scheme(&s, &ctx(), "GitHub - Google Chrome", &["构建".into()]).unwrap();
        assert_eq!(plan.steps.len(), 7);
        assert_eq!(
            plan.steps.iter().map(|s| s.condition_met).collect::<Vec<_>>(),
            vec![true, true, false, true, false, true, true]
        );
        assert_eq!(plan.skipped, vec![3, 5]);
        assert_eq!(plan.active_count(), 5);
        assert_eq!(plan.condition_count(), 6);
        assert!(plan.has_work());
        assert_eq!(plan.skipped_text().as_deref(), Some("第 3、5 步"));
        // 条件文本
        assert_eq!(
            plan.steps[1].condition_text,
            "如果窗口标题包含「chrome」则继续，否则跳过"
        );
        assert!(plan.steps[2].display_line().contains("将跳过"));
        assert!(plan.steps[1].display_line().contains("✓"));
        // 动作与条件是否满足无关（跳过的步骤也有编译好的动作）
        assert!(!plan.steps[2].actions.is_empty());

        // 标题不含时不满足
        let plan = compile_scheme(&s, &ctx(), "Firefox", &[]).unwrap();
        assert!(plan.steps[1].condition_met == false);
        assert!(plan.steps[2].condition_met == true);
        assert!(plan.skipped_text().is_some());
    }

    #[test]
    fn all_conditions_skipped_means_no_work() {
        let s = scheme(
            "全部跳过",
            vec![
                cond(
                    tpl("{PASSWORD}"),
                    Condition::TitleContains {
                        text: "Chrome".into(),
                    },
                ),
                cond(
                    tpl("{TAB}"),
                    Condition::TitleContains {
                        text: "Chrome".into(),
                    },
                ),
            ],
        );
        let plan = compile_scheme(&s, &ctx(), "Notepad", &[]).unwrap();
        assert_eq!(plan.active_count(), 0);
        assert!(!plan.has_work());
        assert_eq!(plan.skipped, vec![1, 2]);
    }

    #[test]
    fn clear_and_wait_actions_compile() {
        let mut clear = Step::default();
        clear.action = StepAction::ClearField;
        let s = scheme("清空重输", vec![clear, wait(800), tpl("{PASSWORD}{ENTER}")]);
        let plan = compile_scheme(&s, &ctx(), "登录", &[]).unwrap();
        assert_eq!(plan.steps[0].actions, vec![Action::ClearField]);
        assert_eq!(plan.steps[1].actions, vec![Action::Delay(800)]);
        assert_eq!(plan.steps[0].summary, "清空当前输入框");
        assert_eq!(plan.steps[1].summary, "等待 800 毫秒");
        assert!(plan.total_ms >= 800);
        assert_eq!(plan.steps[1].name, "等待");
        assert_eq!(plan.steps[2].name, "输入文本");
        assert!(!plan.skipped_text().is_some());
    }

    #[test]
    fn summary_line_and_preview() {
        let mut clear = Step::default();
        clear.action = StepAction::ClearField;
        let s = scheme(
            "登录（含延迟）",
            vec![
                tpl("{USERNAME}"),
                wait(500),
                cond(
                    tpl("{PASSWORD}{ENTER}"),
                    Condition::TitleContains {
                        text: "Chrome".into(),
                    },
                ),
                clear,
            ],
        );
        let line = scheme_summary_line(&s);
        assert!(line.starts_with("4 步 · 约 "), "{line}");
        assert!(line.ends_with("秒 · 1 个条件"), "{line}");
        let lines = preview_lines(&s);
        assert_eq!(lines[0], "1. 输入文本：用户名");
        assert_eq!(lines[1], "2. 等待：等待 500 毫秒");
        assert_eq!(
            lines[2],
            "3. 输入文本：密码 → Enter（如果窗口标题包含「Chrome」则继续，否则跳过）"
        );
        assert_eq!(lines[3], "4. 清空输入框：清空当前输入框");
    }

    #[test]
    fn serde_roundtrip_and_shape() {
        let mut clear = Step::default();
        clear.name = "先清空".into();
        clear.action = StepAction::ClearField;
        let s = scheme(
            "验证码登录",
            vec![
                tpl("{USERNAME}{TAB}"),
                wait(800),
                cond(
                    tpl("{S:OTP}{ENTER}"),
                    Condition::FieldNotEmpty {
                        field: FieldRef::Username,
                    },
                ),
                clear,
            ],
        );
        let json = serde_json::to_string(&s).unwrap();
        // 内部标签结构（便于跨版本兼容）
        assert!(json.contains("\"type\":\"template\""));
        assert!(json.contains("\"type\":\"wait\""));
        assert!(json.contains("\"type\":\"clear_field\""));
        assert!(json.contains("\"type\":\"field_not_empty\""));
        let back: Scheme = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);

        // 最小 JSON：缺省字段用默认值
        let min: Scheme = serde_json::from_str(r#"{"name":"最小","steps":[{"action":{"type":"wait","ms":300}}]}"#).unwrap();
        assert_eq!(min.steps[0].action, StepAction::Wait { ms: 300 });
        assert_eq!(min.steps[0].condition, Condition::Always);
        assert_eq!(min.steps[0].name, "");

        // 未知字段被忽略
        let extra: Scheme = serde_json::from_str(
            r#"{"name":"x","future":1,"steps":[{"name":"n","action":{"type":"clear_field"},"condition":{"type":"always"}}]}"#,
        )
        .unwrap();
        assert_eq!(extra.steps[0].action, StepAction::ClearField);

        // 未知条件类型 → 反序列化失败（由读取层转成「数据无法读取」）
        assert!(serde_json::from_str::<Scheme>(r#"{"name":"x","steps":[{"condition":{"type":"nope"}}]}"#).is_err());
    }

    #[test]
    fn all_condition_kinds_have_text_and_roundtrip() {
        let cases = [
            (Condition::Always, "总是执行"),
            (
                Condition::TitleContains { text: "Chrome".into() },
                "如果窗口标题包含「Chrome」则继续，否则跳过",
            ),
            (
                Condition::TitleNotContains { text: "Private".into() },
                "如果窗口标题不包含「Private」则继续，否则跳过",
            ),
            (
                Condition::UrlContains { text: "github".into() },
                "如果网址包含「github」则继续，否则跳过",
            ),
            (
                Condition::TagContains { text: "内网".into() },
                "如果标签包含「内网」则继续，否则跳过",
            ),
            (
                Condition::FieldNotEmpty {
                    field: FieldRef::Username,
                },
                "如果「用户名」不为空则继续，否则跳过",
            ),
        ];
        for (i, (c, text)) in cases.iter().enumerate() {
            assert_eq!(&c.text(), text);
            assert_eq!(c.kind_index(), i);
            assert_eq!(Condition::KIND_LABELS[i], c.kind_label());
            let json = serde_json::to_string(c).unwrap();
            let back: Condition = serde_json::from_str(&json).unwrap();
            assert_eq!(&back, c);
        }
        // 切换条件类型保留原文本
        let c = Condition::TitleContains { text: "Chrome".into() };
        let next = Condition::with_kind(3, &c);
        assert_eq!(next, Condition::UrlContains { text: "Chrome".into() });
        assert_eq!(Condition::with_kind(0, &c), Condition::Always);
        assert_eq!(Condition::with_kind(5, &c).kind_label(), "字段不为空");
    }

    #[test]
    fn field_condition_uses_entry_fields() {
        let mut cx = ctx();
        cx.notes.clear();
        let conds = [
            Condition::FieldNotEmpty { field: FieldRef::Title },
            Condition::FieldNotEmpty { field: FieldRef::Username },
            Condition::FieldNotEmpty { field: FieldRef::Password },
            Condition::FieldNotEmpty { field: FieldRef::Url },
            Condition::FieldNotEmpty { field: FieldRef::Notes },
        ];
        let got: Vec<bool> = conds.iter().map(|c| c.evaluate("t", &cx, &[])).collect();
        assert_eq!(got, vec![true, true, true, true, false]);
    }

    #[test]
    fn wipe_clears_plaintext_in_plan() {
        let s = scheme("擦除", vec![tpl("{USERNAME}{TAB}{PASSWORD}")]);
        let mut plan = compile_scheme(&s, &ctx(), "t", &[]).unwrap();
        assert!(plan.steps[0].actions.iter().any(|a| matches!(a, Action::Text(t) if !t.is_empty())));
        plan.wipe();
        for a in &plan.steps[0].actions {
            if let Action::Text(t) = a {
                assert!(t.is_empty());
            }
        }
    }

    #[test]
    fn effective_scheme_and_impact_sentences() {
        let builtin = EffectiveScheme::builtin();
        assert!(builtin.is_builtin());
        assert!(builtin.is_following());
        assert_eq!(builtin.state_label(), "默认");
        assert_eq!(builtin.source_label(), "内置默认");

        let gid = GroupId::new();
        let group = EffectiveScheme::custom(scheme("组方案", vec![tpl("{USERNAME}")]), SchemeSource::Group { group_id: gid, name: "工作".into(), path: "工作/开发".into() });
        assert!(!group.is_builtin());
        assert!(group.is_following());
        assert_eq!(group.source_label(), "分组「工作」");
        assert_eq!(group.state_label(), "跟随分组设置");
        assert!(group.source_sentence().contains("工作/开发"));

        let eid = EntryId::new();
        let entry = EffectiveScheme::from_legacy(Scheme::legacy("{PASSWORD}", "旧版自定义序列"), SchemeSource::Entry { entry_id: eid });
        assert!(!entry.is_following());
        assert_eq!(entry.state_label(), "已单独设置（旧版序列）");

        let assoc = EffectiveScheme::from_legacy(Scheme::legacy("{PASSWORD}", "窗口关联序列"), SchemeSource::Association { entry_id: eid });
        assert_eq!(assoc.state_label(), "窗口关联优先");

        let broken = EffectiveScheme::broken(SchemeError::whole("保存的方案数据无法读取", "请重新设置"), SchemeSource::Entry { entry_id: eid });
        assert_eq!(broken.state_label(), "有误");
        assert!(!broken.is_builtin());

        let impact = SchemeImpact { following: 12, custom: 3 };
        assert_eq!(
            impact.sentence("全局设置"),
            "将影响 12 个跟随全局设置的条目；已单独设置的 3 个不受影响。"
        );
        let impact = SchemeImpact { following: 0, custom: 0 };
        assert_eq!(impact.sentence("此分组"), "当前没有条目跟随此分组。");
        let impact = SchemeImpact { following: 0, custom: 2 };
        assert_eq!(impact.sentence("此分组"), "当前没有条目跟随此分组；已单独设置的 2 个不受影响。");
        let impact = SchemeImpact { following: 5, custom: 0 };
        assert_eq!(impact.sentence("全局设置"), "将影响 5 个跟随全局设置的条目。");
        assert_eq!(impact.restore_sentence("此分组"), "5 个跟随此分组的条目将改为继承上一层的方案");
    }

    #[test]
    fn custom_data_roundtrip_reports_corruption() {
        let mut map: HashMap<String, CustomDataItem> = HashMap::new();
        assert!(read_custom(&map).is_none());
        assert!(!stored_has_scheme(&map));

        let s = scheme("登录", vec![tpl("{USERNAME}{TAB}{PASSWORD}{ENTER}")]);
        write_custom(&mut map, Some(&s));
        assert!(stored_has_scheme(&map));
        let back = read_custom(&map).unwrap().unwrap();
        assert_eq!(back, s);
        let item = &map[CUSTOM_DATA_KEY];
        assert!(matches!(item.value, Some(CustomDataValue::String(_))));
        assert!(item.last_modification_time.is_some());

        // 其它键不受影响
        map.insert(
            "Other.Key".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("keep".into())),
                last_modification_time: None,
            },
        );
        write_custom(&mut map, None);
        assert!(!stored_has_scheme(&map));
        assert_eq!(
            map["Other.Key"].value,
            Some(CustomDataValue::String("keep".into()))
        );

        // 坏 JSON
        map.insert(
            CUSTOM_DATA_KEY.into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("{not json".into())),
                last_modification_time: None,
            },
        );
        let err = read_custom(&map).unwrap().unwrap_err();
        assert_eq!(err.step, 0);
        assert!(err.message.contains("无法读取"));
        assert!(err.hint.contains("重新设置"));

        // 二进制值
        map.insert(
            CUSTOM_DATA_KEY.into(),
            CustomDataItem {
                value: Some(CustomDataValue::Binary(vec![1, 2, 3])),
                last_modification_time: None,
            },
        );
        assert!(read_custom(&map).unwrap().is_err());

        // 空值
        map.insert(
            CUSTOM_DATA_KEY.into(),
            CustomDataItem {
                value: None,
                last_modification_time: None,
            },
        );
        assert!(read_custom(&map).unwrap().is_err());
    }

    #[test]
    fn scheme_to_json_is_stable_and_parseable() {
        let s = scheme(
            "登录加等待",
            vec![
                tpl("{USERNAME}{TAB}{PASSWORD}"),
                wait(800),
                cond(tpl("{ENTER}"), Condition::TitleContains { text: "Chrome".into() }),
            ],
        );
        let json = to_json(&s).unwrap();
        assert!(json.contains(r#""type":"template""#));
        assert!(json.contains(r#""type":"wait""#));
        assert!(json.contains(r#""type":"title_contains""#));
        assert_eq!(parse_stored(&json).unwrap(), s);
    }

    #[test]
    fn wait_step_and_template_delay_share_max_wait_limit() {
        // M1：模板里的 {DELAY} 在编译时也封顶在 MAX_WAIT_MS（与等待步上限、预览估算一致）；
        // 等待步在编辑器保存前就被 validate 拦在 0–MAX_WAIT_MS 之内。
        let s = scheme("长等待", vec![tpl("{DELAY 60000}{USERNAME}")]);
        let plan = compile_scheme(&s, &ctx(), "登录", &[]).unwrap();
        let delays: Vec<u64> = plan.steps[0]
            .actions
            .iter()
            .filter_map(|a| match a {
                Action::Delay(ms) => Some(*ms),
                _ => None,
            })
            .collect();
        assert_eq!(delays, vec![MAX_WAIT_MS], "模板里的 DELAY 应封顶在 MAX_WAIT_MS");
        assert!(plan.total_ms <= MAX_WAIT_MS + 1_000, "估算按封顶后的实际等待计算");
        // 等待步的边界：上限本身合法，超过上限被 validate 拒绝
        let at_limit = compile_scheme(&scheme("上限", vec![wait(MAX_WAIT_MS)]), &ctx(), "登录", &[]).unwrap();
        assert_eq!(at_limit.steps[0].actions, vec![Action::Delay(MAX_WAIT_MS)]);
        assert!(compile_scheme(&scheme("超过", vec![wait(MAX_WAIT_MS + 1)]), &ctx(), "登录", &[]).is_err());
    }

    #[test]
    fn has_work_ignores_wait_only_and_empty_text_steps() {
        // S3：纯等待 / 空文本不产生实际输入；按键、清空输入框、非空文本才算
        let only_wait = scheme("只等待", vec![wait(500)]);
        let p = compile_scheme(&only_wait, &ctx(), "登录", &[]).unwrap();
        assert!(!p.has_work(), "只有等待步骤不应算可执行的输入");

        // 只有 {DELAY} 的模板：条件满足但同样只产生等待
        let delay_only = scheme("模板只等待", vec![tpl("{DELAY 500}")]);
        let p = compile_scheme(&delay_only, &ctx(), "登录", &[]).unwrap();
        assert!(!p.has_work(), "模板里只有 DELAY 也不算实际输入");

        // 占位符展开后为空文本（备注为空）：同样不产生实际输入
        let mut empty_ctx = ctx();
        empty_ctx.notes = String::new();
        let empty_text = scheme("空文本", vec![tpl("{NOTES}")]);
        let p = compile_scheme(&empty_text, &empty_ctx, "登录", &[]).unwrap();
        assert!(
            p.steps[0].actions.iter().all(|a| matches!(a, Action::Text(t) if t.is_empty())),
            "备注为空时 {{NOTES}} 编译为空文本：{:?}",
            p.steps[0].actions
        );
        assert!(!p.has_work(), "编译后为空文本的步骤不算实际输入");

        let key_only = scheme("按键", vec![tpl("{TAB}")]);
        let p = compile_scheme(&key_only, &ctx(), "登录", &[]).unwrap();
        assert!(p.has_work(), "只按键也会产生实际输入");

        let mut clear = Step::default();
        clear.action = StepAction::ClearField;
        let clear_only = scheme("清空", vec![clear]);
        let p = compile_scheme(&clear_only, &ctx(), "登录", &[]).unwrap();
        assert!(p.has_work(), "清空输入框会产生实际效果");

        let text = scheme("文本", vec![tpl("{USERNAME}")]);
        let p = compile_scheme(&text, &ctx(), "登录", &[]).unwrap();
        assert!(p.has_work());
    }

    #[test]
    fn restore_writes_tombstone_and_save_clears_it() {
        // M2 模型层：恢复跟随写墓碑，重新保存方案清墓碑；墓碑不改变「有没有方案」的判断
        let mut map: HashMap<String, CustomDataItem> = HashMap::new();
        let s = scheme("登录", vec![tpl("{USERNAME}{TAB}{PASSWORD}{ENTER}")]);
        write_custom(&mut map, Some(&s));
        assert!(stored_has_scheme(&map));
        assert!(tombstone_secs(&map).is_none());

        write_custom(&mut map, None);
        assert!(!stored_has_scheme(&map));
        let at = tombstone_secs(&map).expect("恢复跟随必须写入删除墓碑");
        assert!(at > 0);
        let item = &map[CUSTOM_DATA_TOMBSTONE_KEY];
        assert!(item.last_modification_time.is_some());

        // 重新保存方案：清掉墓碑
        write_custom(&mut map, Some(&s));
        assert!(stored_has_scheme(&map));
        assert!(tombstone_secs(&map).is_none());
        assert!(!map.contains_key(CUSTOM_DATA_TOMBSTONE_KEY));
    }
}
