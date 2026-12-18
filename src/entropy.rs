//! 香农熵计算（std-only，零外部依赖）
//!
//! 语义对齐 Gitleaks `detect/utils.go:117-134`：对**命中捕获组后的 secret 整体**
//! 按 rune（Unicode 码点）频率计算 `H = -Σ p·log2(p)`（bit/字符）。
//! 语义理解层方案文档 §3.1 的两流派对照：本实现取流派 A（字符集不限），
//! 阈值语义为"严格大于才保留"。

/// 计算字符串的香农熵（bit/字符）。空串返回 0。
pub fn shannon_entropy(data: &str) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts: std::collections::HashMap<char, usize> = std::collections::HashMap::new();
    for ch in data.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    let len = data.chars().count() as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// 连续序列检测（Detect-Secrets `is_sequential_string` 的 std 移植）：
/// `abcdefg`/`0123456789` 类键盘/字母序串——熵高但非密钥。
pub fn is_sequential_string(data: &str) -> bool {
    const SEQUENCES: [&str; 5] = [
        "abcdefghijklmnopqrstuvwxyz",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "0123456789",
        "abcdefghijklmnopqrstuvwxyza", // 环绕容错
        "9876543210",
    ];
    let lower: String = data.chars().filter(|c| !c.is_whitespace()).collect();
    if lower.len() < 6 {
        return false;
    }
    // 数据是序列的子串（或序列在数据内）即判连续
    SEQUENCES.iter().any(|seq| seq.contains(lower.as_str()))
}

/// UUID 形态检测（Detect-Secrets `is_potential_uuid`）：熵 ~3.7 的经典误报族
pub fn looks_like_uuid(data: &str) -> bool {
    let parts: Vec<&str> = data.split('-').collect();
    parts.len() == 5
        && parts.iter().enumerate().all(|(i, p)| {
            let expect = [8, 4, 4, 4, 12][i];
            p.len() == expect && p.chars().all(|c| c.is_ascii_hexdigit())
        })
}

/// 纯十六进制摘要形态（TruffleHog `FalsePositiveSecretPat` 的 40 位 git hash 族）：
/// 40 位纯小写 hex——熵 ~3.8 的第二大误报族
pub fn looks_like_hex_digest(data: &str) -> bool {
    data.len() == 40 && data.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
