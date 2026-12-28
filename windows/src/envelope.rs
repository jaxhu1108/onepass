//! 密钥文件信封 `WPKF`（OnePass Key File Envelope）
//!
//! 对应 `docs/sync-api.md` 附录 A。用途：在把密钥文件上传到云端之前，
//! 用主密码（`scheme = master`）或用户单独设置的同步口令（`scheme = passphrase`）
//! 派生出的密钥，把原始密钥文件字节加密成一个自描述的信封。
//!
//! 服务端只按二进制存取信封，不解析、不解密。
//!
//! ## 字节布局（总头部 56 字节）
//!
//! | 偏移 | 长度 | 内容 |
//! | --- | --- | --- |
//! | 0 | 4 | 魔数 ASCII `WPKF` |
//! | 4 | 1 | 格式版本 = 1 |
//! | 5 | 1 | scheme：1 = 主密码派生；2 = 同步口令派生 |
//! | 6 | 1 | KDF：1 = Argon2id |
//! | 7 | 1 | 保留（0） |
//! | 8 | 16 | salt（随机） |
//! | 24 | 24 | XChaCha20-Poly1305 nonce（随机） |
//! | 48 | 4 | Argon2id m_cost（KiB，大端） |
//! | 52 | 2 | Argon2id t_cost（大端） |
//! | 54 | 1 | Argon2id p_cost |
//! | 55 | 1 | 保留（0） |
//! | 56 | n | 密文：原始密钥文件字节 + 16 字节认证标签 |
//!
//! AAD = 前 56 字节头部，因此头部中的 KDF 参数、scheme 等也被完整性保护。

use std::fmt;

use argon2::{Config, Variant, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngExt;
use zeroize::Zeroizing;

/// 魔数
pub const MAGIC: &[u8; 4] = b"WPKF";
/// 当前信封格式版本
pub const FORMAT_VERSION: u8 = 1;
/// 头部长度（也是 AAD 的长度）
pub const HEADER_LEN: usize = 56;
/// salt 长度
pub const SALT_LEN: usize = 16;
/// XChaCha20-Poly1305 nonce 长度
pub const NONCE_LEN: usize = 24;
/// 派生密钥长度（Argon2id 输出 32 字节 = AES-256 强度）
const KEY_LEN: usize = 32;

/// 信封总大小上限（与后端 `max_keyfile_bytes` 对齐）
pub const MAX_ENVELOPE_LEN: usize = 1024 * 1024;

/// 密钥派生方案
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// 主密码派生（用于有主密码的库）
    Master,
    /// 同步口令派生（用于纯密钥文件库）
    Passphrase,
}

impl Scheme {
    /// 信封头中的数值编码
    pub fn code(self) -> u8 {
        match self {
            Scheme::Master => 1,
            Scheme::Passphrase => 2,
        }
    }

    /// 从信封头解码
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Scheme::Master),
            2 => Some(Scheme::Passphrase),
            _ => None,
        }
    }

    /// 与后端 API 的字符串取值对应（`keyfile_scheme`）
    pub fn as_api_str(self) -> &'static str {
        match self {
            Scheme::Master => "master",
            Scheme::Passphrase => "passphrase",
        }
    }

    /// 从后端 API 的字符串取值解析
    pub fn from_api_str(s: &str) -> Option<Self> {
        match s {
            "master" => Some(Scheme::Master),
            "passphrase" => Some(Scheme::Passphrase),
            _ => None,
        }
    }
}

/// Argon2id 参数（写在信封头里，解密端按此执行）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// 内存开销（KiB）
    pub m_cost: u32,
    /// 迭代轮数
    pub t_cost: u16,
    /// 并行度
    pub p_cost: u8,
}

impl Default for KdfParams {
    /// 与规范附录 A 的默认值一致：64 MiB / 2 轮 / 1 并行
    fn default() -> Self {
        Self {
            m_cost: 65536,
            t_cost: 2,
            p_cost: 1,
        }
    }
}

/// 信封错误
#[derive(Debug)]
pub enum EnvelopeError {
    /// 信封 magic 不匹配，不是 WPKF
    BadMagic,
    /// 不支持的信封格式版本
    UnsupportedVersion(u8),
    /// 不支持的 scheme 编码
    UnsupportedScheme(u8),
    /// 不支持的 KDF 编码
    UnsupportedKdf(u8),
    /// 信封长度不足或格式非法
    Malformed(&'static str),
    /// 密码错误或数据被篡改（Poly1305 校验失败）
    DecryptFailed,
    /// 信封超过大小上限
    TooLarge,
    /// 内部加密错误
    Crypto(String),
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnvelopeError::BadMagic => write!(f, "不是有效的 WPKF 密钥文件信封"),
            EnvelopeError::UnsupportedVersion(v) => write!(f, "不支持的信封格式版本：{v}"),
            EnvelopeError::UnsupportedScheme(v) => write!(f, "不支持的信封 scheme：{v}"),
            EnvelopeError::UnsupportedKdf(v) => write!(f, "不支持的信封 KDF：{v}"),
            EnvelopeError::Malformed(why) => write!(f, "密钥文件信封已损坏：{why}"),
            EnvelopeError::DecryptFailed => write!(f, "解密失败：密码不正确，或信封已被篡改"),
            EnvelopeError::TooLarge => write!(f, "密钥文件信封超过 1 MiB 上限"),
            EnvelopeError::Crypto(e) => write!(f, "加密失败：{e}"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// 信封头部（不含密文部分），解析后可用于展示与校验
#[derive(Debug, Clone, Copy)]
pub struct EnvelopeHeader {
    /// 格式版本
    pub version: u8,
    /// 派生方案
    pub scheme: Scheme,
    /// Argon2id 参数
    pub kdf: KdfParams,
    /// salt
    pub salt: [u8; SALT_LEN],
    /// nonce
    pub nonce: [u8; NONCE_LEN],
}

/// 解析信封头部（不解密）
pub fn parse_header(data: &[u8]) -> Result<EnvelopeHeader, EnvelopeError> {
    if data.len() < HEADER_LEN {
        return Err(EnvelopeError::Malformed("长度不足 56 字节"));
    }
    if &data[0..4] != MAGIC {
        return Err(EnvelopeError::BadMagic);
    }
    let version = data[4];
    if version != FORMAT_VERSION {
        return Err(EnvelopeError::UnsupportedVersion(version));
    }
    let scheme =
        Scheme::from_code(data[5]).ok_or(EnvelopeError::UnsupportedScheme(data[5]))?;
    if data[6] != 1 {
        return Err(EnvelopeError::UnsupportedKdf(data[6]));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[8..24]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&data[24..48]);
    let kdf = KdfParams {
        m_cost: u32::from_be_bytes([data[48], data[49], data[50], data[51]]),
        t_cost: u16::from_be_bytes([data[52], data[53]]),
        p_cost: data[54],
    };
    Ok(EnvelopeHeader {
        version,
        scheme,
        kdf,
        salt,
        nonce,
    })
}

/// 用密码派生加密密钥
fn derive_key(password: &[u8], salt: &[u8], params: &KdfParams) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    let cfg = Config {
        hash_length: KEY_LEN as u32,
        lanes: params.p_cost.max(1) as u32,
        mem_cost: params.m_cost.max(8 * params.p_cost.max(1) as u32),
        secret: &[],
        ad: &[],
        time_cost: params.t_cost.max(1) as u32,
        thread_mode: argon2::ThreadMode::Sequential,
        variant: Variant::Argon2id,
        version: Version::Version13,
    };
    let key = argon2::hash_raw(password, salt, &cfg).map_err(|e| EnvelopeError::Crypto(e.to_string()))?;
    Ok(Zeroizing::new(key))
}

/// 组装信封头部
fn build_header(scheme: Scheme, kdf: &KdfParams, salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(FORMAT_VERSION);
    header.push(scheme.code());
    header.push(1); // KDF = Argon2id
    header.push(0); // 保留
    header.extend_from_slice(salt);
    header.extend_from_slice(nonce);
    header.extend_from_slice(&kdf.m_cost.to_be_bytes());
    header.extend_from_slice(&kdf.t_cost.to_be_bytes());
    header.push(kdf.p_cost);
    header.push(0); // 保留
    debug_assert_eq!(header.len(), HEADER_LEN);
    header
}

/// 把原始密钥文件字节封装成 WPKF 信封
///
/// - `password`：主密码或同步口令
/// - `scheme`：派生方案
/// - `params`：Argon2id 参数，默认 64 MiB / 2 轮 / 1 并行
pub fn seal(
    keyfile_bytes: &[u8],
    password: &str,
    scheme: Scheme,
    params: KdfParams,
) -> Result<Vec<u8>, EnvelopeError> {
    let mut rng = rand::rng();
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill(&mut salt[..]);
    rng.fill(&mut nonce[..]);

    let header = build_header(scheme, &params, &salt, &nonce);
    let key = derive_key(password.as_bytes(), &salt, &params)?;

    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: keyfile_bytes,
                aad: &header,
            },
        )
        .map_err(|e| EnvelopeError::Crypto(e.to_string()))?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    if out.len() > MAX_ENVELOPE_LEN {
        return Err(EnvelopeError::TooLarge);
    }
    Ok(out)
}

/// 拆开 WPKF 信封，还原原始密钥文件字节
///
/// 密码错误或数据被篡改时返回 [`EnvelopeError::DecryptFailed`]。
pub fn open(envelope: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    let header = parse_header(envelope)?;
    let key = derive_key(password.as_bytes(), &header.salt, &header.kdf)?;

    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&header.nonce),
            Payload {
                msg: &envelope[HEADER_LEN..],
                aad: &envelope[..HEADER_LEN],
            },
        )
        .map_err(|_| EnvelopeError::DecryptFailed)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_master() {
        let raw = b"<KeyFile><Meta><Version>1.00</Version></Meta><Data>abcdef</Data></KeyFile>";
        let env = seal(raw, "correct horse", Scheme::Master, KdfParams::default()).unwrap();
        assert_eq!(&env[0..4], MAGIC);
        assert_eq!(env[4], FORMAT_VERSION);
        assert_eq!(env[5], Scheme::Master.code());
        assert_eq!(env[6], 1);
        let back = open(&env, "correct horse").unwrap();
        assert_eq!(&*back, raw);
    }

    #[test]
    fn roundtrip_passphrase() {
        let raw = vec![7u8; 100];
        let env = seal(&raw, "sync-pass", Scheme::Passphrase, KdfParams::default()).unwrap();
        let h = parse_header(&env).unwrap();
        assert_eq!(h.scheme, Scheme::Passphrase);
        let back = open(&env, "sync-pass").unwrap();
        assert_eq!(&*back, &raw[..]);
    }

    #[test]
    fn wrong_password_fails() {
        let env = seal(b"secret", "right", Scheme::Master, KdfParams::default()).unwrap();
        assert!(matches!(
            open(&env, "wrong"),
            Err(EnvelopeError::DecryptFailed)
        ));
    }

    #[test]
    fn tampering_is_detected() {
        let mut env = seal(b"secret data", "pw", Scheme::Master, KdfParams::default()).unwrap();
        // 改一个密文字节
        let last = env.len() - 1;
        env[last] ^= 0x01;
        assert!(matches!(
            open(&env, "pw"),
            Err(EnvelopeError::DecryptFailed)
        ));
    }

    #[test]
    fn header_tampering_is_detected() {
        let mut env = seal(b"secret data", "pw", Scheme::Master, KdfParams::default()).unwrap();
        // 改 scheme 字节（AAD 覆盖头部）
        env[5] = Scheme::Passphrase.code();
        assert!(matches!(
            open(&env, "pw"),
            Err(EnvelopeError::DecryptFailed)
        ));
    }

    #[test]
    fn bad_magic_rejected() {
        let mut env = seal(b"x", "pw", Scheme::Master, KdfParams::default()).unwrap();
        env[0] = b'X';
        assert!(matches!(open(&env, "pw"), Err(EnvelopeError::BadMagic)));
    }

    #[test]
    fn truncated_rejected() {
        let env = seal(b"x", "pw", Scheme::Master, KdfParams::default()).unwrap();
        assert!(matches!(
            open(&env[..20], "pw"),
            Err(EnvelopeError::Malformed(_))
        ));
    }

    #[test]
    fn scheme_roundtrip_api() {
        assert_eq!(Scheme::from_api_str("master"), Some(Scheme::Master));
        assert_eq!(Scheme::from_api_str("passphrase"), Some(Scheme::Passphrase));
        assert_eq!(Scheme::from_api_str("nope"), None);
        assert_eq!(Scheme::Master.as_api_str(), "master");
    }
}
