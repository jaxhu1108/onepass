//! TOTP 两步验证码（RFC 6238 / RFC 4226），效果与 Google Authenticator 等验证器一致。
//!
//! 兼容几种常见的 KDBX 字段写法：
//! - KeePassXC / KeePass 2.x：`otp`（`otpauth://totp/...` 链接或纯 Base32 密钥）
//! - KeePass 插件 / KeePassDX：`TOTP Seed` + `TOTP Settings`（`周期;位数`）
//! - KeePassXC 旧版：`TimeOtp-Secret-Base32` + `TimeOtp-Period` / `TimeOtp-Length` / `TimeOtp-Algorithm`

use sha2::{Digest, Sha256, Sha512};

/// 默认周期（秒）
pub const DEFAULT_PERIOD: u64 = 30;
/// 默认位数
pub const DEFAULT_DIGITS: u32 = 6;

/// 保存 TOTP 配置使用的条目字段名（KeePassXC 标准字段）
pub const FIELD_OTP: &str = "otp";
const FIELD_SEED: &str = "TOTP Seed";
const FIELD_SETTINGS: &str = "TOTP Settings";

/// 哈希算法（HMAC 的底层哈希）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    pub fn label(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "SHA-1",
            Algorithm::Sha256 => "SHA-256",
            Algorithm::Sha512 => "SHA-512",
        }
    }

    /// 解析 `SHA1` / `HMAC-SHA-1` 等写法
    pub fn parse(s: &str) -> Option<Self> {
        let upper = s.trim().to_ascii_uppercase();
        let norm: String = upper
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        match norm.as_str() {
            "SHA1" | "HMACSHA1" => Some(Algorithm::Sha1),
            "SHA256" | "HMACSHA256" => Some(Algorithm::Sha256),
            "SHA512" | "HMACSHA512" => Some(Algorithm::Sha512),
            _ => None,
        }
    }
}

/// 解析后的 TOTP 配置
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub secret: Vec<u8>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: Algorithm,
    /// `otpauth://` 链接里的发行方（如 GitHub）
    pub issuer: String,
    /// `otpauth://` 链接里的账号名（如 user@example.com）
    pub label: String,
}

impl Config {
    /// 界面上显示的条目说明（发行方: 账号）
    pub fn display_name(&self) -> String {
        match (self.issuer.is_empty(), self.label.is_empty()) {
            (false, false) => {
                if self.label.starts_with(&format!("{}:", self.issuer)) {
                    self.label.clone()
                } else {
                    format!("{}: {}", self.issuer, self.label)
                }
            }
            (false, true) => self.issuer.clone(),
            (_, _) => self.label.clone(),
        }
    }

    /// 作为 `otpauth://` 链接输出（用于把旧字段迁移成标准 `otp` 字段）
    pub fn to_uri(&self) -> String {
        let secret: String = base32_encode(&self.secret);
        let alg = match self.algorithm {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        };
        let name = if self.label.is_empty() {
            "OnePass".to_string()
        } else if self.issuer.is_empty() || self.label.starts_with(&format!("{}:", self.issuer)) {
            self.label.clone()
        } else {
            format!("{}:{}", self.issuer, self.label)
        };
        let mut uri = format!(
            "otpauth://totp/{}?secret={}&digits={}&period={}&algorithm={}",
            pct_encode(&name),
            secret,
            self.digits,
            self.period,
            alg
        );
        if !self.issuer.is_empty() {
            uri.push_str(&format!("&issuer={}", pct_encode(&self.issuer)));
        }
        uri
    }
}

/// 当前 Unix 时间（秒）
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 当前时间步的验证码（补足前导零到 `digits` 位）
pub fn code(cfg: &Config, unix: u64) -> String {
    let counter = unix / cfg.period.max(1);
    let hash = hmac(&cfg.secret, &counter.to_be_bytes(), cfg.algorithm);
    let len = hash.len();
    let offset = (hash[len - 1] & 0x0f) as usize;
    let bin = ((hash[offset] as u64 & 0x7f) << 24)
        | ((hash[offset + 1] as u64) << 16)
        | ((hash[offset + 2] as u64) << 8)
        | hash[offset + 3] as u64;
    let modulus = 10u64.pow(cfg.digits.min(10));
    format!("{:0width$}", bin % modulus, width = cfg.digits as usize)
}

/// 当前验证码还剩多少秒失效
pub fn remaining(cfg: &Config, unix: u64) -> u64 {
    let period = cfg.period.max(1);
    period - unix % period
}

/// 解析 `otpauth://` 链接或纯 Base32 密钥
pub fn parse(input: &str) -> Result<Config, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("密钥为空".to_string());
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        parse_uri(trimmed)
    } else {
        parse_secret(trimmed, None, None, None)
    }
}

fn parse_uri(uri: &str) -> Result<Config, String> {
    let url = url::Url::parse(uri).map_err(|_| "不是有效的 otpauth:// 链接".to_string())?;
    let kind = url.host_str().unwrap_or("").to_ascii_lowercase();
    if kind == "hotp" {
        return Err("仅支持基于时间的 TOTP 链接".to_string());
    }
    if kind != "totp" {
        return Err("链接类型必须是 otpauth://totp/…".to_string());
    }
    let mut secret = String::new();
    let mut digits: Option<u32> = None;
    let mut period: Option<u64> = None;
    let mut algorithm: Option<Algorithm> = None;
    let mut issuer = String::new();
    for (k, v) in url.query_pairs() {
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = v.trim().to_string(),
            "digits" => digits = Some(parse_digits(&v)?),
            "period" => period = Some(parse_period(&v)?),
            "algorithm" => {
                algorithm = Some(
                    Algorithm::parse(&v)
                        .ok_or_else(|| format!("不支持的算法：{}", v.trim()))?,
                )
            }
            "issuer" => issuer = v.trim().to_string(),
            "encoder" => {
                if v.eq_ignore_ascii_case("steam") {
                    return Err("暂不支持 Steam 令牌格式".to_string());
                }
            }
            _ => {}
        }
    }
    if secret.is_empty() {
        return Err("链接缺少 secret 参数".to_string());
    }
    let mut cfg = parse_secret(&secret, period, digits, algorithm)?;
    let raw_label = url.path().trim_start_matches('/');
    let label = pct_decode(raw_label);
    if issuer.is_empty() {
        if let Some((pre, _)) = label.split_once(':') {
            if !pre.trim().is_empty() {
                cfg.issuer = pre.trim().to_string();
            }
        }
    } else {
        cfg.issuer = issuer;
    }
    cfg.label = label;
    Ok(cfg)
}

fn parse_digits(s: &str) -> Result<u32, String> {
    let d: u32 = s
        .trim()
        .parse()
        .map_err(|_| format!("位数无效：{s}"))?;
    if !(4..=10).contains(&d) {
        return Err("位数需在 4–10 之间".to_string());
    }
    Ok(d)
}

fn parse_period(s: &str) -> Result<u64, String> {
    let p: u64 = s
        .trim()
        .parse()
        .map_err(|_| format!("周期无效：{s}"))?;
    if p == 0 || p > 600 {
        return Err("周期需在 1–600 秒之间".to_string());
    }
    Ok(p)
}

/// 用 Base32 密钥 + 可选参数构造配置
pub fn parse_secret(
    secret: &str,
    period: Option<u64>,
    digits: Option<u32>,
    algorithm: Option<Algorithm>,
) -> Result<Config, String> {
    let bytes = base32_decode(secret)?;
    if bytes.is_empty() {
        return Err("密钥为空".to_string());
    }
    Ok(Config {
        secret: bytes,
        digits: digits.unwrap_or(DEFAULT_DIGITS),
        period: period.unwrap_or(DEFAULT_PERIOD),
        algorithm: algorithm.unwrap_or(Algorithm::Sha1),
        issuer: String::new(),
        label: String::new(),
    })
}

/// 解析 `TOTP Settings`（`周期;位数`），`S` 表示 Steam 格式
fn parse_settings(settings: &str) -> (Option<u64>, Option<u32>, Option<Algorithm>) {
    let mut period = None;
    let mut digits = None;
    let mut alg = None;
    for (idx, part) in settings.split(';').enumerate() {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        match idx {
            0 => period = p.parse::<u64>().ok().filter(|v| *v > 0 && *v <= 600),
            1 => {
                if p.eq_ignore_ascii_case("S") {
                    // Steam 令牌：5 位 + 自定义字母表，目前不支持，按默认位数显示
                } else {
                    digits = p.parse::<u32>().ok().filter(|v| (4..=10).contains(v));
                }
            }
            2 => alg = Algorithm::parse(p),
            _ => {}
        }
    }
    (period, digits, alg)
}

/// 从 KDBX 条目读取 TOTP 配置文本（编辑区显示用）。
///
/// 优先 `otp` 字段；没有时把旧字段合成为 `otpauth://` 链接，保存后即迁移为标准 `otp` 字段。
pub fn entry_text(e: &keepass::db::Entry) -> String {
    if let Some(v) = e.get(FIELD_OTP) {
        let t = v.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    let get = |k: &str| -> Option<String> {
        e.get(k)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let Some(seed) = get(FIELD_SEED).or_else(|| get("TimeOtp-Secret-Base32")) else {
        return String::new();
    };
    let (period, digits, alg) = if let Some(settings) = get(FIELD_SETTINGS) {
        parse_settings(&settings)
    } else {
        (
            get("TimeOtp-Period").and_then(|s| s.parse::<u64>().ok()),
            get("TimeOtp-Length").and_then(|s| s.parse::<u32>().ok()),
            get("TimeOtp-Algorithm").and_then(|s| Algorithm::parse(&s)),
        )
    };
    match parse_secret(&seed, period, digits, alg) {
        Ok(cfg) => cfg.to_uri(),
        Err(_) => seed,
    }
}

/// 从 KDBX 条目解析 TOTP 配置
pub fn from_entry(e: &keepass::db::Entry) -> Result<Config, String> {
    let text = entry_text(e);
    if text.is_empty() {
        return Err("该条目没有 TOTP 配置".to_string());
    }
    parse(&text)
}

/// 条目是否用了旧版 TOTP 字段（保存时清理并迁移到 `otp` 字段）
pub fn has_legacy_fields(e: &keepass::db::Entry) -> bool {
    e.fields
        .keys()
        .any(|k| k == FIELD_SEED || k == FIELD_SETTINGS || k.starts_with("TimeOtp-"))
}

/// 删除旧版 TOTP 字段
pub fn clear_legacy_fields(e: &mut keepass::db::Entry) {
    e.fields.retain(|k, _| {
        !(k == FIELD_SEED || k == FIELD_SETTINGS || k.starts_with("TimeOtp-"))
    });
}

// ================= 算法实现 =================

/// HMAC（SHA-1 / SHA-256 / SHA-512）
fn hmac(key: &[u8], msg: &[u8], alg: Algorithm) -> Vec<u8> {
    match alg {
        Algorithm::Sha1 => hmac_with::<Sha1Like>(key, msg, 64),
        Algorithm::Sha256 => hmac_with::<Sha256>(key, msg, 64),
        Algorithm::Sha512 => hmac_with::<Sha512>(key, msg, 128),
    }
}

/// 让自带的 SHA-1 也能当作 `Digest` 传入 HMAC
struct Sha1Like(sha1::Sha1);

trait DigestExt: Sized {
    fn new_state() -> Self;
    fn feed(self, data: &[u8]) -> Self;
    fn finish(self) -> Vec<u8>;
}

impl DigestExt for Sha1Like {
    fn new_state() -> Self {
        Sha1Like(sha1::Sha1::new())
    }
    fn feed(mut self, data: &[u8]) -> Self {
        self.0.update(data);
        self
    }
    fn finish(self) -> Vec<u8> {
        self.0.finalize().to_vec()
    }
}

impl DigestExt for Sha256 {
    fn new_state() -> Self {
        Sha256::new()
    }
    fn feed(mut self, data: &[u8]) -> Self {
        Digest::update(&mut self, data);
        self
    }
    fn finish(self) -> Vec<u8> {
        Digest::finalize(self).to_vec()
    }
}

impl DigestExt for Sha512 {
    fn new_state() -> Self {
        Sha512::new()
    }
    fn feed(mut self, data: &[u8]) -> Self {
        Digest::update(&mut self, data);
        self
    }
    fn finish(self) -> Vec<u8> {
        Digest::finalize(self).to_vec()
    }
}

fn hmac_with<D: DigestExt>(key: &[u8], msg: &[u8], block: usize) -> Vec<u8> {
    let mut k = vec![0u8; block];
    if key.len() > block {
        let h = D::new_state().feed(key).finish();
        k[..h.len()].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(block + msg.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let inner_hash = D::new_state().feed(&inner).finish();
    let mut outer = Vec::with_capacity(block + inner_hash.len());
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    D::new_state().feed(&outer).finish()
}

/// SHA-1（FIPS 180-4）；只用于 HMAC-SHA1 的 TOTP
mod sha1 {
    pub struct Sha1 {
        state: [u32; 5],
        buf: [u8; 64],
        buf_len: usize,
        total_len: u64,
    }

    impl Sha1 {
        pub fn new() -> Self {
            Self {
                state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
                buf: [0u8; 64],
                buf_len: 0,
                total_len: 0,
            }
        }

        pub fn update(&mut self, mut data: &[u8]) {
            self.total_len = self.total_len.wrapping_add(data.len() as u64);
            while !data.is_empty() {
                let take = (64 - self.buf_len).min(data.len());
                self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                self.buf_len += take;
                data = &data[take..];
                if self.buf_len == 64 {
                    let block = self.buf;
                    self.compress(&block);
                    self.buf_len = 0;
                }
            }
        }

        pub fn finalize(mut self) -> [u8; 20] {
            let bit_len = self.total_len.wrapping_mul(8);
            self.update(&[0x80]);
            if self.buf_len > 56 {
                let pad = [0u8; 64];
                self.update(&pad[..64 - self.buf_len + 0]);
                self.buf_len = 0;
            }
            let pad = [0u8; 56];
            self.update(&pad[..56 - self.buf_len]);
            self.update(&bit_len.to_be_bytes());
            let mut out = [0u8; 20];
            for (i, w) in self.state.iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            out
        }

        fn compress(&mut self, block: &[u8; 64]) {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    block[i * 4],
                    block[i * 4 + 1],
                    block[i * 4 + 2],
                    block[i * 4 + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = self.state;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                    _ => (b ^ c ^ d, 0xCA62C1D6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            self.state[0] = self.state[0].wrapping_add(a);
            self.state[1] = self.state[1].wrapping_add(b);
            self.state[2] = self.state[2].wrapping_add(c);
            self.state[3] = self.state[3].wrapping_add(d);
            self.state[4] = self.state[4].wrapping_add(e);
        }
    }
}

// ================= Base32 / 百分号编码 =================

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Base32 解码（RFC 4648，忽略空格、连字符与 `=` 填充）
pub fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let up = ch.to_ascii_uppercase();
        let v = match up {
            'A'..='Z' => up as u8 - b'A',
            '2'..='7' => up as u8 - b'2' + 26,
            _ => return Err(format!("密钥含有非法字符：{ch}")),
        };
        vals.push(v);
    }
    if vals.is_empty() {
        return Err("密钥为空".to_string());
    }
    if vals.len() % 8 == 1 || vals.len() % 8 == 3 || vals.len() % 8 == 6 {
        return Err("密钥长度不是有效的 Base32".to_string());
    }
    let mut out = Vec::with_capacity(vals.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for v in vals {
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

/// Base32 编码（不带填充）
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in data {
        acc = (acc << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 Appendix B（8 位）
        let c1 = parse_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", None, Some(8), Some(Algorithm::Sha1)).unwrap();
        assert_eq!(code(&c1, 59), "94287082");
        assert_eq!(code(&c1, 1111111109), "07081804");
        assert_eq!(code(&c1, 1111111111), "14050471");
        assert_eq!(code(&c1, 1234567890), "89005924");
        assert_eq!(code(&c1, 2000000000), "69279037");

        let c256 = parse_secret(
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
            None,
            Some(8),
            Some(Algorithm::Sha256),
        )
        .unwrap();
        assert_eq!(code(&c256, 59), "46119246");
        assert_eq!(code(&c256, 1111111109), "68084774");

        let secret512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let c512 = parse_secret(&base32_encode(secret512), None, Some(8), Some(Algorithm::Sha512)).unwrap();
        assert_eq!(code(&c512, 59), "90693936");
        assert_eq!(code(&c512, 1111111109), "25091201");
    }

    #[test]
    fn base32_roundtrip_and_invalid() {
        assert_eq!(base32_encode(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            base32_decode("jbsw y3dp-ehpk3pxp").unwrap(),
            base32_decode("JBSWY3DPEHPK3PXP").unwrap()
        );
        assert_eq!(base32_decode("JBSWY3DPEHPK3PXP").unwrap(), b"Hello!\xde\xad\xbe\xef".to_vec());
        assert!(base32_decode("ABC!").is_err());
        assert!(base32_decode("A").is_err());
    }

    #[test]
    fn parse_uri_and_plain_seed() {
        let uri = "otpauth://totp/GitHub:jax%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60";
        let c = parse(uri).unwrap();
        assert_eq!(c.digits, 8);
        assert_eq!(c.period, 60);
        assert_eq!(c.algorithm, Algorithm::Sha256);
        assert_eq!(c.issuer, "GitHub");
        assert_eq!(c.label, "GitHub:jax@example.com");
        assert_eq!(c.display_name(), "GitHub:jax@example.com");

        let plain = parse("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(plain.digits, 6);
        assert_eq!(plain.period, 30);
        assert_eq!(plain.algorithm, Algorithm::Sha1);

        assert!(parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam").is_err());
        assert!(parse("otpauth://totp/x?digits=6").is_err());
        assert!(parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=99").is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn remaining_counts_down() {
        let c = parse("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(remaining(&c, 1000), 20);
        assert_eq!(remaining(&c, 1021), 29);
        assert_eq!(remaining(&c, 1020), 30);
    }

    #[test]
    fn to_uri_roundtrip_preserves_params() {
        let cfg = Config {
            secret: b"12345678901234567890".to_vec(),
            digits: 8,
            period: 30,
            algorithm: Algorithm::Sha256,
            issuer: "ACME".into(),
            label: "ACME:alice".into(),
        };
        let uri = cfg.to_uri();
        let back = parse(&uri).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn parse_settings_period_digits_algorithm() {
        assert_eq!(parse_settings("60;8"), (Some(60), Some(8), None));
        assert_eq!(parse_settings("30;6;SHA256"), (Some(30), Some(6), Some(Algorithm::Sha256)));
        assert_eq!(parse_settings("30;S"), (Some(30), None, None));
        assert_eq!(parse_settings(""), (None, None, None));
    }

    #[test]
    fn legacy_seed_with_settings_becomes_uri() {
        // 与 entry_text 中旧字段合成路径一致：seed + 设置 → otpauth URI
        let (period, digits, alg) = parse_settings("60;8;SHA256");
        let cfg = parse_secret("GEZDGNBVGY3TQOJQ", period, digits, alg).unwrap();
        let uri = cfg.to_uri();
        assert!(uri.starts_with("otpauth://totp/"), "{uri}");
        let back = parse(&uri).unwrap();
        assert_eq!(back.secret, cfg.secret);
        assert_eq!(back.period, 60);
        assert_eq!(back.digits, 8);
        assert_eq!(back.algorithm, Algorithm::Sha256);
    }
}
