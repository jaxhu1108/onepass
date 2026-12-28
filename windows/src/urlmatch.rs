//! URL 识别与规范化（供 Auto-Type 的 URL / Host 匹配与序列占位符共用）。
//!
//! 对齐 KeePass / MacPass 的 URL 占位符语义（SCM / HOST / PORT / PATH / QUERY /
//! USERINFO / USERNAME / PASSWORD / RMVSCM），并在此基础上做浏览器标题匹配所需的
//! 归一化：方案缺省补全、主机名小写、`www.` 前缀、可注册域名（eTLD+1）、IP/端口处理。

use url::Url;

/// 常见多段公共后缀（用于推导可注册域名 eTLD+1）
const MULTI_SUFFIXES: &[&str] = &[
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "edu.hk", "gov.hk", "org.hk", "net.hk",
    "com.tw", "edu.tw", "gov.tw", "org.tw", "net.tw",
    "com.mo", "edu.mo", "gov.mo", "org.mo", "net.mo",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "ac.kr",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.sg", "com.my", "com.ph", "com.vn", "co.id", "co.th",
    "com.br", "com.mx", "com.ar", "com.co", "com.pe", "com.ve",
    "co.in", "net.in", "org.in", "co.nz", "co.za", "com.tr",
    "com.ua", "com.pl", "com.ru", "com.eg", "com.sa", "com.pk",
    "com.ng", "com.kh", "com.mm", "com.la", "com.bd",
];

/// 解析后的 URL 信息（host 统一小写；非法或非 URL 返回 None）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlInfo {
    /// 小写方案名，例如 `https`；输入无方案时为空
    pub scheme: String,
    /// URL 中的用户信息（`user:pass` 原样，未转义）
    pub userinfo: String,
    pub username: String,
    pub password: String,
    /// 主机名（小写；IPv6 不带方括号）
    pub host: String,
    /// 去掉前导 `www.` 的主机名
    pub host_no_www: String,
    /// 可注册域名（eTLD+1，如 login.github.com → github.com）
    pub registrable: String,
    pub port: Option<u16>,
    /// 路径，保留前导 `/`；无路径时为空
    pub path: String,
    /// 查询串（不含 `?`）
    pub query: String,
    /// 去掉 `scheme://` 的完整 URL（用于 `{URL:RMVSCM}` 与窗口标题匹配）
    pub without_scheme: String,
    /// 用户原始输入（trim 后）
    pub raw: String,
}

/// 判断主机名是否像真实主机（而不是一句普通文字）
fn looks_like_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host == "localhost" {
        return true;
    }
    // IPv4 / IPv6
    if host.parse::<std::net::IpAddr>().is_ok() || host.contains(':') {
        return true;
    }
    if !host.contains('.') {
        return false;
    }
    // 必须有点分隔的非空标签，顶级标签至少 2 个字符且是字母或 punycode
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return false;
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 {
        return false;
    }
    tld.chars().all(|c| c.is_ascii_alphabetic()) || tld.starts_with("xn--")
}

/// 推导可注册域名（eTLD+1）。IP / localhost 原样返回。
pub fn registrable_domain(host: &str) -> String {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.parse::<std::net::IpAddr>().is_ok() || h.contains(':') || !h.contains('.') {
        return h;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() <= 2 {
        return h;
    }
    let last2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let take = if MULTI_SUFFIXES.contains(&last2.as_str()) { 3 } else { 2 };
    if labels.len() <= take {
        return h;
    }
    labels[labels.len() - take..].join(".")
}

/// 解析用户输入的条目 URL。允许缺省方案（`www.example.com/login`）。
/// 对明显不是 URL 的文本（含空白、无有效主机、占位符未展开等）返回 None。
pub fn parse(input: &str) -> Option<UrlInfo> {
    let raw = input.trim().trim_matches('"').trim();
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    // 含未展开的占位符（如 {USERNAME}）时不当作可匹配 URL
    if raw.contains('{') || raw.contains('}') {
        return None;
    }

    let (parsed, had_scheme) = if raw.contains("://") {
        (Url::parse(raw).ok()?, true)
    } else {
        // 形如 "mailto:xxx" 的带方案但无 // 的输入直接尝试解析
        if let Some((head, _)) = raw.split_once(':') {
            let head_l = head.to_ascii_lowercase();
            // 明确无网络主机的方案直接拒绝，避免被当作 `user:pw@host` 回退解析
            const NON_NETWORK: &[&str] = &[
                "mailto", "javascript", "data", "tel", "sms", "callto", "about", "blob", "magnet",
                "skype", "steam", "irc", "geo", "bitcoin", "mms", "facetime", "file",
            ];
            if NON_NETWORK.contains(&head_l.as_str()) {
                return None;
            }
            if head.len() >= 2
                && head.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
            {
                match Url::parse(raw) {
                    // 仅当解析出真实主机时才认可为“带方案”（如 https://…）；
                    // 否则 `user:pw@host/path` 会被误判为 scheme "user" 的 opaque URL
                    Ok(u) if u.host_str().map(|h| !h.is_empty()).unwrap_or(false) => (u, true),
                    _ => (Url::parse(&format!("http://{raw}")).ok()?, false),
                }
            } else {
                (Url::parse(&format!("http://{raw}")).ok()?, false)
            }
        } else {
            (Url::parse(&format!("http://{raw}")).ok()?, false)
        }
    };

    let scheme = if had_scheme {
        parsed.scheme().to_ascii_lowercase()
    } else {
        String::new()
    };
    let host_raw = parsed.host_str().unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
    let host = host_raw.trim_start_matches('[').trim_end_matches(']').to_string();

    // 无主机的方案（mailto:、javascript: 等）不作为可匹配 URL
    if host.is_empty() || !looks_like_host(&host) {
        return None;
    }

    let host_no_www = host.strip_prefix("www.").unwrap_or(&host).to_string();
    let registrable = registrable_domain(&host_no_www);

    let username = parsed.username().to_string();
    let password = parsed.password().unwrap_or("").to_string();
    let userinfo = match (username.is_empty(), password.is_empty()) {
        (true, true) => String::new(),
        (false, true) => username.clone(),
        (true, false) => format!(":{password}"),
        (false, false) => format!("{username}:{password}"),
    };

    let path = parsed.path().to_string();
    let query = parsed.query().unwrap_or("").to_string();
    let without_scheme = match raw.split_once("://") {
        Some((_, rest)) => rest.to_string(),
        None => raw.to_string(),
    };

    Some(UrlInfo {
        scheme,
        userinfo,
        username,
        password,
        host,
        host_no_www,
        registrable,
        port: parsed.port(),
        path,
        query,
        without_scheme,
        raw: raw.to_string(),
    })
}

/// 在（已小写化的）窗口标题里查找域名，要求域名两侧不是域名字符，
/// 避免 `example.com` 误匹配 `myexample.com` 或 `example.com.evil.cn`。
pub fn contains_domain(haystack_lower: &str, domain_lower: &str) -> bool {
    if domain_lower.is_empty() || haystack_lower.len() < domain_lower.len() {
        return false;
    }
    let bytes = haystack_lower.as_bytes();
    let needle = domain_lower.as_bytes();
    let mut from = 0usize;
    while let Some(pos) = haystack_lower[from..].find(domain_lower) {
        let start = from + pos;
        let end = start + needle.len();
        let before_ok = start == 0 || {
            let b = bytes[start - 1];
            !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'@')
        };
        let after_ok = if end >= bytes.len() {
            true
        } else {
            let b = bytes[end];
            if b == b'.' {
                // 允许句末的点（"登录 github.com."），但拒绝更长的域名（github.com.evil）
                end + 1 >= bytes.len() || !(bytes[end + 1].is_ascii_alphanumeric() || bytes[end + 1] == b'-')
            } else {
                !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            }
        };
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
        if from >= haystack_lower.len() {
            break;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_url_forms() {
        let u = parse("https://user:p%40ss@www.Example.com:8443/login?next=1#frag").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.username, "user");
        assert_eq!(u.password, "p%40ss");
        assert_eq!(u.host, "www.example.com");
        assert_eq!(u.host_no_www, "example.com");
        assert_eq!(u.registrable, "example.com");
        assert_eq!(u.port, Some(8443));
        assert_eq!(u.path, "/login");
        assert_eq!(u.query, "next=1");
        assert_eq!(u.without_scheme, "user:p%40ss@www.Example.com:8443/login?next=1#frag");

        // 缺省方案
        let u = parse("www.pass.com").unwrap();
        assert_eq!(u.scheme, "");
        assert_eq!(u.host, "www.pass.com");
        assert_eq!(u.host_no_www, "pass.com");
        assert_eq!(u.registrable, "pass.com");
        assert_eq!(u.path, "/");

        // 子域名与多段公共后缀
        let u = parse("https://login.accounts.github.com/session").unwrap();
        assert_eq!(u.host, "login.accounts.github.com");
        assert_eq!(u.registrable, "github.com");
        let u = parse("https://mail.example.com.cn").unwrap();
        assert_eq!(u.host_no_www, "mail.example.com.cn");
        assert_eq!(u.registrable, "example.com.cn");

        // IPv4 / IPv6 / localhost
        let u = parse("http://192.168.1.1:8080/admin").unwrap();
        assert_eq!(u.host, "192.168.1.1");
        assert_eq!(u.registrable, "192.168.1.1");
        let u = parse("http://[::1]:8080/").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, Some(8080));
        assert!(parse("http://localhost:3000/").is_some());

        // 非 URL
        assert!(parse("").is_none());
        assert!(parse("内网 VPN").is_none());
        assert!(parse("hello world").is_none());
        assert!(parse("https://{USERNAME}.example.com").is_none());
        assert!(parse("mailto:alice@example.com").is_none());
    }

    #[test]
    fn domain_boundaries() {
        assert!(contains_domain("登录 - github.com - edge", "github.com"));
        assert!(contains_domain("github.com", "github.com"));
        assert!(contains_domain("打开 github.com. 完成", "github.com"));
        assert!(!contains_domain("mygithub.com 登录", "github.com"));
        assert!(!contains_domain("github.com.evil.cn 登录", "github.com"));
        assert!(!contains_domain("login.github.com.cn 登录", "github.com"));
        assert!(contains_domain("(example.com)", "example.com"));
        assert!(contains_domain("登录 | example.com", "example.com"));
    }
}
