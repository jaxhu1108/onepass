//! Auto-Type 序列引擎：对齐 KeePass 2.x / MacPass 0.8 的占位符、URL 占位符与按键命令。
//!
//! 支持：
//! - 条目字段占位符：`{TITLE}` `{USERNAME}` `{PASSWORD}` `{URL}` `{NOTES}` `{UUID}` `{TOTP}` `{S:字段名}`
//! - 分组 / 数据库 / 环境占位符：`{GROUP}` `{GROUP_PATH}` `{GROUP_NOTES}` `{GROUP_SEL*}` `{DB_PATH}` `{DB_DIR}` `{DB_NAME}` `{DB_EXT}` `{ENV_DIRSEP}` `{ENV_PROGRAMFILES_X86}`
//! - URL 分解：`{URL:RMVSCM}` `{URL:SCM}` `{URL:HOST}` `{URL:PORT}` `{URL:PATH}` `{URL:QUERY}` `{URL:USERINFO}` `{URL:USERNAME}` `{URL:PASSWORD}`
//! - 按键：`{TAB}` `{ENTER}`/~ `{UP}` `{DOWN}` `{LEFT}` `{RIGHT}` `{DELETE}` `{HOME}` `{END}` `{PGUP}` `{PGDN}` `{SPACE}` `{BACKSPACE}` `{CAPSLOCK}` `{ESC}` `{WIN}`/`{LWIN}`/`{RWIN}` `{HELP}` `{F1}`..`{F16}` 数字键盘键
//! - 修饰符前缀：`+` Shift、`^` Ctrl、`%` Alt（作用于下一个按键或单字符）
//! - 特殊命令：`{DELAY X}` / `{DELAY=X}`、`{CLEARFIELD}`
//! - 占位符值递归展开（含 `{S:...}` 自定义字段），带环检测
//!
//! 字段值里的花括号不会被当作按键命令解释（密码中的 `{TAB}` 会原样输入）。

use zeroize::Zeroize;

use crate::urlmatch;

/// KeePass / MacPass 默认序列
pub const DEFAULT_SEQUENCE: &str = "{USERNAME}{TAB}{PASSWORD}{ENTER}";

/// 序列替换所需的上下文（单条密码记录的全部可引用字段）
#[derive(Debug, Clone, Default)]
pub struct SequenceContext {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    /// 大写带连字符的 UUID
    pub uuid: String,
    pub group: String,
    pub group_path: String,
    pub group_notes: String,
    pub db_path: String,
    pub db_dir: String,
    pub db_name: String,
    pub db_ext: String,
    /// 当前时间步的 TOTP 验证码（`{TOTP}` / `{TIMEOTP}`）
    pub totp: String,
    /// 非标准字段（含自定义字段），保持原顺序
    pub custom_fields: Vec<(String, String)>,
}

/// 编译后的单个动作
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// 原样输入文本（Unicode 注入，不受输入法影响）
    Text(String),
    /// 发送一个按键（可带修饰键），`vk` 为 Win32 虚拟键码
    Key {
        vk: u16,
        shift: bool,
        ctrl: bool,
        alt: bool,
    },
    Delay(u64),
    /// 清空当前焦点单行输入框（Ctrl+A 后 Backspace）
    ClearField,
}

impl Action {
    pub fn wipe(&mut self) {
        if let Action::Text(s) = self {
            s.zeroize();
            s.clear();
        }
    }
}

/// 用后擦除序列中的明文
pub fn wipe_actions(actions: &mut [Action]) {
    for a in actions {
        a.wipe();
    }
}

// Win32 虚拟键码
pub const VK_BACK: u16 = 0x08;
pub const VK_TAB: u16 = 0x09;
pub const VK_RETURN: u16 = 0x0D;
pub const VK_SHIFT: u16 = 0x10;
pub const VK_CONTROL: u16 = 0x11;
pub const VK_MENU: u16 = 0x12;
pub const VK_CAPITAL: u16 = 0x14;
pub const VK_ESCAPE: u16 = 0x1B;
pub const VK_SPACE: u16 = 0x20;
pub const VK_PRIOR: u16 = 0x21;
pub const VK_NEXT: u16 = 0x22;
pub const VK_END: u16 = 0x23;
pub const VK_HOME: u16 = 0x24;
pub const VK_LEFT: u16 = 0x25;
pub const VK_UP: u16 = 0x26;
pub const VK_RIGHT: u16 = 0x27;
pub const VK_DOWN: u16 = 0x28;
pub const VK_DELETE: u16 = 0x2E;
pub const VK_HELP: u16 = 0x2F;
pub const VK_LWIN: u16 = 0x5B;
pub const VK_RWIN: u16 = 0x5C;
pub const VK_NUMPAD0: u16 = 0x60;
pub const VK_MULTIPLY: u16 = 0x6A;
pub const VK_ADD: u16 = 0x6B;
pub const VK_SUBTRACT: u16 = 0x6D;
pub const VK_DIVIDE: u16 = 0x6F;
pub const VK_F1: u16 = 0x70;

pub(crate) fn key_name_vk(name: &str) -> Option<u16> {
    let n = name.to_ascii_uppercase();
    let vk = match n.as_str() {
        "TAB" => VK_TAB,
        "ENTER" | "RETURN" => VK_RETURN,
        "UP" => VK_UP,
        "DOWN" => VK_DOWN,
        "LEFT" => VK_LEFT,
        "RIGHT" => VK_RIGHT,
        "DELETE" | "DEL" => VK_DELETE,
        "HOME" => VK_HOME,
        "END" => VK_END,
        "PGUP" | "PAGEUP" => VK_PRIOR,
        "PGDN" | "PAGEDOWN" => VK_NEXT,
        "SPACE" => VK_SPACE,
        "BACKSPACE" | "BS" | "BKSP" => VK_BACK,
        "CAPSLOCK" => VK_CAPITAL,
        "ESC" | "ESCAPE" => VK_ESCAPE,
        "WIN" | "LWIN" => VK_LWIN,
        "RWIN" => VK_RWIN,
        "HELP" => VK_HELP,
        "ADD" => VK_ADD,
        "SUBTRACT" => VK_SUBTRACT,
        "MULTIPLY" => VK_MULTIPLY,
        "DIVIDE" => VK_DIVIDE,
        _ => {
            if let Some(rest) = n.strip_prefix("NUMPAD") {
                if rest.len() == 1 {
                    let c = rest.chars().next().unwrap();
                    if c.is_ascii_digit() {
                        return Some(VK_NUMPAD0 + (c as u16 - '0' as u16));
                    }
                }
                return None;
            }
            if let Some(rest) = n.strip_prefix('F') {
                if let Ok(num) = rest.parse::<u16>() {
                    if (1..=16).contains(&num) {
                        return Some(VK_F1 + (num - 1));
                    }
                }
            }
            return None;
        }
    };
    Some(vk)
}

fn find_close(chars: &[char], from: usize) -> Option<usize> {
    let mut i = from;
    while i < chars.len() {
        if chars[i] == '}' {
            return Some(i);
        }
        // 嵌套的占位符 / 命令不支持，遇到 '{' 视为普通文本
        if chars[i] == '{' {
            return None;
        }
        i += 1;
    }
    None
}

fn resolve_placeholder(
    name: &str,
    ctx: &SequenceContext,
    depth: usize,
    stack: &mut Vec<String>,
) -> Option<String> {
    if depth > 8 {
        return Some(String::new());
    }
    let trimmed = name.trim();
    let upper = trimmed.to_ascii_uppercase();

    let mut expand_field = |key: &str, value: &str, stack: &mut Vec<String>| -> String {
        if stack.iter().any(|s| s.eq_ignore_ascii_case(key)) {
            // 循环引用：原样保留，避免无限递归
            return format!("{{{trimmed}}}");
        }
        stack.push(key.to_string());
        let out = expand_value(value, ctx, depth + 1, stack);
        stack.pop();
        out
    };

    match upper.as_str() {
        "TITLE" => return Some(expand_field("TITLE", &ctx.title, stack)),
        "USERNAME" => return Some(expand_field("USERNAME", &ctx.username, stack)),
        "PASSWORD" => return Some(expand_field("PASSWORD", &ctx.password, stack)),
        "URL" => return Some(expand_field("URL", &ctx.url, stack)),
        "NOTES" => return Some(expand_field("NOTES", &ctx.notes, stack)),
        "UUID" => return Some(ctx.uuid.clone()),
        "TOTP" | "TIMEOTP" => return Some(ctx.totp.clone()),
        "GROUP" | "GROUP_SEL" => return Some(ctx.group.clone()),
        "GROUP_PATH" | "GROUP_SEL_PATH" => return Some(ctx.group_path.clone()),
        "GROUP_NOTES" | "GROUP_SEL_NOTES" => return Some(ctx.group_notes.clone()),
        "DB_PATH" => return Some(ctx.db_path.clone()),
        "DB_DIR" => return Some(ctx.db_dir.clone()),
        "DB_NAME" => return Some(ctx.db_name.clone()),
        "DB_EXT" => return Some(ctx.db_ext.clone()),
        "ENV_DIRSEP" => return Some(std::path::MAIN_SEPARATOR.to_string()),
        "ENV_PROGRAMFILES_X86" => {
            // Windows 特有环境变量，兼容 KeePass 2.x 的同名占位符。
            // 非 Windows 平台没有对应概念，返回空字符串而非硬编码的 Windows 路径。
            #[cfg(windows)]
            return Some(
                std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| "C:\\Program Files (x86)".into()),
            );
            #[cfg(not(windows))]
            return Some(String::new());
        }
        _ => {}
    }

    // 自定义字段 {S:FieldName}
    if let Some((prefix, field)) = trimmed.split_once(':') {
        let up_prefix = prefix.trim().to_ascii_uppercase();
        if up_prefix == "S" {
            let fname = field.trim();
            let found = ctx
                .custom_fields
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(fname))
                .map(|(_, v)| v.clone())
                .or_else(|| match fname.to_ascii_uppercase().as_str() {
                    "TITLE" => Some(ctx.title.clone()),
                    "USERNAME" | "USER NAME" => Some(ctx.username.clone()),
                    "PASSWORD" => Some(ctx.password.clone()),
                    "URL" => Some(ctx.url.clone()),
                    "NOTES" => Some(ctx.notes.clone()),
                    _ => None,
                });
            if let Some(v) = found {
                return Some(expand_field(&format!("S:{fname}"), &v, stack));
            }
            return Some(String::new());
        }

        // URL 分解占位符
        if up_prefix == "URL" {
            let info = urlmatch::parse(&ctx.url)?;
            let part = field.trim().to_ascii_uppercase();
            let v = match part.as_str() {
                "RMVSCM" => info.without_scheme,
                "SCM" => info.scheme,
                "HOST" => info.host,
                "PORT" => info.port.map(|p| p.to_string()).unwrap_or_default(),
                "PATH" => info.path,
                "QUERY" => info.query,
                "USERINFO" => info.userinfo,
                "USERNAME" => info.username,
                "PASSWORD" => info.password,
                _ => return None,
            };
            return Some(v);
        }
    }

    None
}

/// 展开字段值中的占位符（只识别占位符，不解释按键命令；未知占位符原样保留）
fn expand_value(value: &str, ctx: &SequenceContext, depth: usize, stack: &mut Vec<String>) -> String {
    if depth > 8 || !value.contains('{') {
        return value.to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '{' {
            if let Some(close) = find_close(&chars, i + 1) {
                let inner: String = chars[i + 1..close].iter().collect();
                if let Some(val) = resolve_placeholder(&inner, ctx, depth, stack) {
                    out.push_str(&val);
                    i = close + 1;
                    continue;
                }
                out.push('{');
                out.push_str(&inner);
                out.push('}');
                i = close + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn classify_command(inner: &str, ctx: &SequenceContext) -> Result<Option<Result<Action, ()>>, String> {
    /// 命令（非占位符）的识别结果
    enum Kind {
        Key(u16),
        Delay(u64),
        Clear,
        Placeholder(String),
        Unsupported(&'static str),
        Literal,
    }

    let trimmed = inner.trim();
    let upper = trimmed.to_ascii_uppercase();

    let kind = if let Some(vk) = key_name_vk(trimmed) {
        Kind::Key(vk)
    } else if upper == "CLEARFIELD" {
        Kind::Clear
    } else if let Some(rest) = upper.strip_prefix("DELAY") {
        let digits = rest.trim_start_matches([' ', '=']).trim();
        if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
            match digits.parse::<u64>() {
                Ok(ms) => Kind::Delay(ms.min(60_000)),
                Err(_) => Kind::Literal,
            }
        } else {
            Kind::Literal
        }
    } else if matches!(
        upper.as_str(),
        "PICKFIELD" | "PICKCHARS" | "HMACOTP" | "HOTP"
    ) {
        Kind::Unsupported(match upper.as_str() {
            "PICKFIELD" => "{PICKFIELD}",
            "PICKCHARS" => "{PICKCHARS}",
            _ => "{HMACOTP}",
        })
    } else {
        // 试作占位符
        let mut probe = Vec::new();
        match resolve_placeholder(trimmed, ctx, 0, &mut probe) {
            Some(_) => Kind::Placeholder(trimmed.to_string()),
            None => Kind::Literal,
        }
    };

    Ok(match kind {
        Kind::Key(vk) => Some(Ok(Action::Key {
            vk,
            shift: false,
            ctrl: false,
            alt: false,
        })),
        Kind::Delay(ms) => Some(Ok(Action::Delay(ms))),
        Kind::Clear => Some(Ok(Action::ClearField)),
        Kind::Placeholder(name) => {
            // 已在上面的探测中确认可解析，这里带空栈重新解析
            let mut stack = Vec::new();
            let val = resolve_placeholder(&name, ctx, 0, &mut stack).unwrap_or_default();
            Some(Ok(Action::Text(val)))
        }
        Kind::Unsupported(sym) => {
            return Err(format!(
                "Auto-Type 序列包含暂不支持的命令 {sym}（支持条目/URL 占位符、按键命令、修饰符、DELAY、CLEARFIELD）"
            ));
        }
        Kind::Literal => None,
    })
}

/// 把模板编译为动作序列。模板语法错误（不支持的显式命令）返回中文错误。
pub fn compile(template: &str, ctx: &SequenceContext) -> Result<Vec<Action>, String> {
    let tmpl = if template.trim().is_empty() {
        DEFAULT_SEQUENCE
    } else {
        template
    };
    let chars: Vec<char> = tmpl.chars().collect();
    let mut actions: Vec<Action> = Vec::new();
    let mut text = String::new();
    let mut shift = false;
    let mut ctrl = false;
    let mut alt = false;

    fn flush(text: &mut String, actions: &mut Vec<Action>) {
        if !text.is_empty() {
            actions.push(Action::Text(std::mem::take(text)));
        }
    }

    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '+' | '^' | '%' => {
                // 修饰符：作用于下一个按键 / 单字符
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
                flush(&mut text, &mut actions);
                actions.push(Action::Key {
                    vk: VK_RETURN,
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
                    match classify_command(&inner, ctx)? {
                        Some(Ok(action)) => {
                            flush(&mut text, &mut actions);
                            if let Action::Text(s) = &action {
                                // 占位符展开值：若带修饰符且是单字符，合成组合键
                                if (shift || ctrl || alt) && s.chars().count() == 1 {
                                    let ch = s.chars().next().unwrap();
                                    if let Some(vk) = ascii_char_vk(ch) {
                                        actions.push(Action::Key { vk, shift, ctrl, alt });
                                        shift = false;
                                        ctrl = false;
                                        alt = false;
                                        i = close + 1;
                                        continue;
                                    }
                                }
                                actions.push(Action::Text(s.clone()));
                            } else {
                                match action {
                                    Action::Key { vk, .. } => actions.push(Action::Key {
                                        vk,
                                        shift,
                                        ctrl,
                                        alt,
                                    }),
                                    other => actions.push(other),
                                }
                            }
                            shift = false;
                            ctrl = false;
                            alt = false;
                            i = close + 1;
                            continue;
                        }
                        Some(Err(())) | None => {
                            // 未知花括号内容按字面量输入
                            text.push('{');
                            text.push_str(&inner);
                            text.push('}');
                            shift = false;
                            ctrl = false;
                            alt = false;
                            i = close + 1;
                            continue;
                        }
                    }
                }
                // 未闭合的 '{' 按字面量
                text.push('{');
                shift = false;
                ctrl = false;
                alt = false;
                i += 1;
                continue;
            }
            _ => {
                if (shift || ctrl || alt) {
                    flush(&mut text, &mut actions);
                    if let Some(vk) = ascii_char_vk(c) {
                        actions.push(Action::Key {
                            vk,
                            shift,
                            ctrl,
                            alt,
                        });
                    } else {
                        // 非 ASCII 字符无法用虚拟键表达，退化为普通文本
                        actions.push(Action::Text(c.to_string()));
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
    flush(&mut text, &mut actions);
    Ok(actions)
}

fn ascii_char_vk(c: char) -> Option<u16> {
    if c.is_ascii_alphanumeric() {
        Some(c.to_ascii_uppercase() as u16)
    } else if c == ' ' {
        Some(VK_SPACE)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> SequenceContext {
        SequenceContext {
            title: "GitHub".into(),
            username: "alice@example.com".into(),
            password: "S3cret!密码-🔑".into(),
            url: "https://user:pw@www.github.com:8443/login?next=1".into(),
            notes: "备注 {USERNAME}".into(),
            uuid: "90E4DA50-87F6-41C2-9A7D-20F5DFE0159F".into(),
            group: "工作".into(),
            group_path: "工作/开发".into(),
            group_notes: "组备注".into(),
            db_path: r"D:\Vault\passwords.kdbx".into(),
            db_dir: r"D:\Vault".into(),
            db_name: "passwords".into(),
            db_ext: "kdbx".into(),
            totp: "123456".into(),
            custom_fields: vec![("PIN".into(), "1234".into()), ("host".into(), "{URL:HOST}".into())],
        }
    }

    fn text_of(actions: &[Action]) -> String {
        actions
            .iter()
            .map(|a| match a {
                Action::Text(s) => s.clone(),
                Action::Key { vk, shift, ctrl, alt } => {
                    let m = format!(
                        "{}{}{}",
                        if *ctrl { "^" } else { "" },
                        if *alt { "%" } else { "" },
                        if *shift { "+" } else { "" }
                    );
                    format!("[{m}VK{vk:02X}]")
                }
                Action::Delay(ms) => format!("<delay {ms}>"),
                Action::ClearField => "<clear>".into(),
            })
            .collect()
    }

    #[test]
    fn default_sequence_types_credentials() {
        let a = compile(DEFAULT_SEQUENCE, &ctx()).unwrap();
        assert_eq!(text_of(&a), "alice@example.com[VK09]S3cret!密码-🔑[VK0D]");
        assert_eq!(compile("", &ctx()).unwrap(), a);
    }

    #[test]
    fn url_placeholders_and_commands() {
        let a = compile(
            "{URL:SCM}://{URL:HOST}:{URL:PORT}{URL:PATH}?{URL:QUERY} u={URL:USERNAME}/{URL:PASSWORD} {URL:RMVSCM}",
            &ctx(),
        )
        .unwrap();
        assert_eq!(
            text_of(&a),
            "https://www.github.com:8443/login?next=1 u=user/pw user:pw@www.github.com:8443/login?next=1"
        );

        let a = compile("{TITLE}{ENTER}{DELAY 300}{PASSWORD}~{DELAY=50}{CLEARFIELD}", &ctx()).unwrap();
        assert_eq!(
            text_of(&a),
            "GitHub[VK0D]<delay 300>S3cret!密码-🔑[VK0D]<delay 50><clear>"
        );
    }

    #[test]
    fn fields_groups_custom_and_recursive() {
        let a = compile(
            "{S:PIN}|{S:host}|{UUID}|{GROUP}|{GROUP_PATH}|{GROUP_NOTES}|{DB_PATH}|{DB_DIR}|{DB_NAME}|{DB_EXT}|{NOTES}|{ENV_DIRSEP}",
            &ctx(),
        )
        .unwrap();
        let expected = format!(
            "1234|www.github.com|90E4DA50-87F6-41C2-9A7D-20F5DFE0159F|工作|工作/开发|组备注|D:\\Vault\\passwords.kdbx|D:\\Vault|passwords|kdbx|备注 alice@example.com|{}",
            std::path::MAIN_SEPARATOR
        );
        assert_eq!(text_of(&a), expected);

        // {TOTP} / {TIMEOTP} 输入当前验证码
        let c = ctx();
        let a = compile("{PASSWORD}{TAB}{TOTP}", &c).unwrap();
        assert_eq!(text_of(&a), format!("{}[VK09]123456", c.password));
        assert_eq!(text_of(&compile("{TIMEOTP}", &c).unwrap()), "123456");

        // 循环引用不会死循环
        let mut c = ctx();
        c.username = "{USERNAME}".into();
        let a = compile("{USERNAME}", &c).unwrap();
        assert_eq!(text_of(&a), "{USERNAME}");
    }

    #[test]
    fn braces_in_field_values_stay_literal() {
        let mut c = ctx();
        c.password = "a{TAB}b{USERNAME}c".into();
        let a = compile("{PASSWORD}", &c).unwrap();
        // 密码里的占位符会被展开（KeePass 递归语义），但 {TAB} 这种命令不会被当作按键
        assert_eq!(text_of(&a), "a{TAB}balice@example.comc");
    }

    #[test]
    fn modifiers_and_special_keys() {
        let a = compile("^v+{TAB}%{F4}^{HOME}~", &ctx()).unwrap();
        assert_eq!(
            text_of(&a),
            "[^VK56][+VK09][%VK73][^VK24][VK0D]"
        );
        assert!(compile("{PICKFIELD}", &ctx()).is_err());
        assert!(compile("{APPS}", &ctx()).is_ok()); // 未知命令按字面量
        assert_eq!(text_of(&compile("{UNKNOWN}", &ctx()).unwrap()), "{UNKNOWN}");
    }
}
