//! 密码生成器：使用操作系统密码学安全随机源（rand thread_rng）。

use rand::RngExt;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GenOptions {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    /// 排除容易混淆的字符：I l 1 O 0 o | ` ' "
    pub no_ambiguous: bool,
}

impl Default for GenOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            no_ambiguous: true,
        }
    }
}

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?";
const AMBIGUOUS: &str = "Il1O0o|`'\"";

fn charset(base: &str, no_ambiguous: bool) -> Vec<char> {
    base.chars()
        .filter(|c| !(no_ambiguous && AMBIGUOUS.contains(*c)))
        .collect()
}

pub fn generate(opt: &GenOptions) -> String {
    let mut sets: Vec<Vec<char>> = Vec::new();
    if opt.lower {
        sets.push(charset(LOWER, opt.no_ambiguous));
    }
    if opt.upper {
        sets.push(charset(UPPER, opt.no_ambiguous));
    }
    if opt.digits {
        sets.push(charset(DIGITS, opt.no_ambiguous));
    }
    if opt.symbols {
        sets.push(charset(SYMBOLS, opt.no_ambiguous));
    }
    sets.retain(|s| !s.is_empty());
    if sets.is_empty() {
        return String::new();
    }

    let len = opt.length.clamp(4, 128);
    let all: Vec<char> = sets.iter().flatten().copied().collect();
    let mut rng = rand::rng();
    let mut out: Vec<char> = Vec::with_capacity(len);

    // 先保证每类字符至少出现一次（长度允许时）
    for set in &sets {
        if out.len() < len {
            out.push(set[rng.random_range(0..set.len())]);
        }
    }
    while out.len() < len {
        out.push(all[rng.random_range(0..all.len())]);
    }
    // Fisher-Yates 洗牌
    for i in (1..out.len()).rev() {
        let j = rng.random_range(0..=i);
        out.swap(i, j);
    }
    out.into_iter().collect()
}
