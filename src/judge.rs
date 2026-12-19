//! 上下文感知判定器（ContextAwarenessJudge，三层体系的语义理解核心）
//!
//! 设计溯源（决策稿 §3.5）：证据函数词表来自 Detect-Secrets filters（12 个确定性
//! 过滤器），降分/否决语义来自 Presidio `invalidate_result()` 钩子，量化框架参照
//! Microsoft Purview SIT（主证据+佐证+置信度档位+proximity）；证据维度分类学对齐
//! SecretBench 标注字段（label/is_template/has_words/entropy）。判定器本体为原创：
//! 五维证据 → 三态输出，纯规则、零神经模型、可解释。
//!
//! 三态语义：
//! - [`Verdict::Real`]：真实凭证/PII → 交动态掩码层；
//! - [`Verdict::Mock`]：Mock/测试数据 → 豁免；
//! - [`Verdict::Uncertain`]：证据不足 → 调用方默认按 Real 处理（fail-closed，保 KPI）。
//!
//! 默认策略差异（对齐《语义理解层-脱敏技术方案》§4.4）：
//! - 代码注释中的 GENERIC_SECRET/PII → Mock（示例代码不误伤）；但**强前缀凭证类
//!   注释不豁免**——注释是泄漏的真实载体（AWS EXAMPLE 尾缀另有值形态豁免）；
//! - 日志内容不豁免（ContentType 由调用方保证：本判定器仅用于 Code 场景）。

use super::finding::{Finding, CAT_CN_PII, CAT_GENERIC_SECRET, STRONG_PREFIX_CATEGORIES};

/// 判定三态
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// 真实敏感值 → 脱敏
    Real,
    /// Mock/测试数据 → 豁免
    Mock,
    /// 证据不足 → 调用方默认按 Real（fail-closed）
    Uncertain,
}

/// Mock 值形态词（值内含即弱证据；对齐 Detect-Secrets 测试词表 + SecretBench
/// is_template 字段的生成规则：MY_PASSWORD/Place_Your_Token_Here 类占位）。
/// 注意：不含 "example"——邮箱域（john@example.com）会子串误命中，
/// example 形态由 ends_with("example") 单独处理。
const MOCK_VALUE_WORDS: [&str; 11] = [
    "test", "mock", "dummy", "fake", "demo", "sample", "placeholder",
    "changeme", "change-me", "xxxx", "your_", // your_api_key_here 类模板
];

/// Mock 词的边界判定：词后紧跟结尾/数字/下划线/连字符才算
/// （"test123" ✓；"MyProstate99" ✗ 防子串误伤）
fn contains_mock_word(lower: &str) -> bool {
    // 双侧边界：词后须为结尾/数字/下划线/连字符，词前须为非字母（防
    // unittest123 / contest2024 中缀误命中——OCR 审计实证）
    MOCK_VALUE_WORDS.iter().any(|w| {
        let mut search_from = 0usize;
        while let Some(pos) = lower[search_from..].find(w) {
            let abs = search_from + pos;
            let before_ok = abs == 0
                || !lower[..abs]
                    .ends_with(|c: char| c.is_ascii_alphabetic());
            let after = &lower[abs + w.len()..];
            let after_ok = after.is_empty()
                || after
                    .starts_with(|c: char| c.is_ascii_digit() || c == '_' || c == '-');
            if before_ok && after_ok {
                return true;
            }
            search_from = abs + 1;
        }
        false
    })
}

/// E1：标识符弱词（span 前同行最近标识符段命中 mock 词）
fn identifier_hints_mock(content: &str, start: usize) -> bool {
    let line_start = content[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    // 先剥掉值前的空白与赋值符（`test_api_key = ` → `test_api_key`）——
    // 原实现直接 take_while，遇空格立即停止，标准空格赋值形态下 E1 恒 false
    //（矩阵补测发现，设计意图的 `test_key = ` 形态从未生效）
    // 循环裁剪尾部空白/引号/赋值符（`test_api_key = "` → `test_api_key`，
    // 引号字面量形态同样适用）
    let lhs = content[line_start..start]
        .trim_end_matches(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '=')
        .to_ascii_lowercase();
    let ident: String = lhs
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    const MOCK_IDENT_WORDS: [&str; 8] = [
        "test", "mock", "dummy", "example", "fake", "demo", "sample", "placeholder",
    ];
    MOCK_IDENT_WORDS.iter().any(|w| {
        // 词边界：标识符段内以 _/-/数字 分隔的完整词（OCR 审计：latest_version
        // 中缀 la-test-... 误命中）
        let mut from = 0usize;
        let mut hit = false;
        while let Some(pos) = ident[from..].find(w) {
            let abs = from + pos;
            let before_ok = abs == 0
                || ident[..abs]
                    .chars()
                    .next_back()
                    .map(|c| c == '_' || c == '-' || c.is_ascii_digit())
                    .unwrap_or(false);
            let after_ok = ident[abs + w.len()..]
                .chars()
                .next()
                .map(|c| c == '_' || c == '-' || c.is_ascii_digit())
                .unwrap_or(true);
            if before_ok && after_ok {
                hit = true;
                break;
            }
            from = abs + 1;
        }
        hit
    })
}

/// E2：值形态弱证据（弱值 = 低熵/纯数字/以 EXAMPLE 尾缀/AWS 文档样例）
fn value_is_weak(value: &str, finding: &Finding) -> bool {
    if finding.entropy < 3.0 {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    if lower.ends_with("example") || lower.contains("your_") || lower.contains("-here") {
        return true; // AWS 官方样例尾缀 / my-api-key-here 类模板
    }
    if !value.chars().any(|c| c.is_ascii_digit()) && value.len() < 10 {
        return true; // 纯字母短串
    }
    false
}

/// E3：间接引用（`secret = get_secret_key()` / `headers['apikey']`——值是引用
/// 而非字面量；Detect-Secrets `is_indirect_reference` 同语义）。
///
/// 三种形态：
/// ① 值本身呈调用/环境引用（get_/fetch_/request/os.environ 前缀，或含成对括号）；
/// ② **括号截断兜底**：generic 系规则捕获字符集不含 `(`，调用形态的括号进不了
///    值——非引号赋值 + 值为小写蛇形标识符 + 值后紧随 `(` → 函数调用
///    （`secret = load_config()` 类，此前被误判 Real 掩码）；
///    约束三重收紧防误豁免：非引号（引号内是字面量）、纯小写蛇形
///    （大写/特殊字符的真实密钥形态不命中）、紧随 `(`（普通赋值不命中）。
fn is_indirect_reference(content: &str, finding: &super::finding::Finding) -> bool {
    // **引号守卫（统一入口）**：值紧邻引号 = 字面量赋值，绝不做调用推断——
    // 对抗实证：`api_key = "get_secret999"` 引号内真值曾被 get_ 前缀子句误豁免
    let before = &content[..finding.start];
    if before.ends_with('"') || before.ends_with('\'') {
        return false;
    }
    let value = finding.slice(content);
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    // 注：不再含"值含括号即调用"子句——whole-match 捕获会把包裹密钥的括号带进值
    // （azure secret `(QtT8Q~...)` 被误豁免，v4 差分复核实证）；调用形态由前缀子句
    // + 括号截断兜底覆盖
    let call_shape = (trimmed.starts_with("get_")
        || trimmed.starts_with("fetch_")
        || trimmed.starts_with("request")
        || trimmed.starts_with("os.environ"))
        && !trimmed.contains(' '); // 函数调用形态，排除普通句子
    if call_shape {
        return true;
    }
    // 括号截断兜底（形态②，与引号守卫互斥——走到这里必是非引号赋值）
    let snake = trimmed.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit());
    snake && content[finding.end..].trim_start().starts_with('(')
}

/// 判定：单条 finding 的三态裁决
pub fn judge(content: &str, finding: &Finding) -> Verdict {
    let value = finding.slice(content);
    let strong = STRONG_PREFIX_CATEGORIES.contains(&finding.category.as_str());

    // E3：间接引用 → Mock（无论类别，引用不是泄漏）
    if is_indirect_reference(content, finding) {
        return Verdict::Mock;
    }

    // E2：AWS 官方样例尾缀 / 模板占位（强前缀类唯一的值形态豁免）
    let lower = value.to_ascii_lowercase();
    if lower.ends_with("example") && finding.category != CAT_CN_PII {
        return Verdict::Mock;
    }
    if lower.contains("your_") && lower.ends_with("here") {
        return Verdict::Mock;
    }

    if strong {
        // 强前缀类：注释不豁免（注释是泄漏真实载体），置信度 1.0
        return Verdict::Real;
    }

    // 弱类别（GENERIC_SECRET / CN_PII）：五维证据综合
    let e1 = identifier_hints_mock(content, finding.start);
    let e2 = value_is_weak(value, finding);
    let e3_comment = finding.in_comment;

    // 值内含显式 Mock 词（边界判定）→ 直接判 Mock
    //（《技术项目说明》例：password = "test123" 的判定依据在值形态）
    if contains_mock_word(&lower) {
        return Verdict::Mock;
    }
    if e3_comment {
        // 注释中的弱类别值：示例代码形态 → 豁免（§4.4 路径 A 语义）
        return Verdict::Mock;
    }
    if e1 && e2 {
        // 标识符弱词 + 值形态弱 → 判 Mock
        return Verdict::Mock;
    }
    if e1 || e2 {
        // 单一弱证据 → 证据不足
        return Verdict::Uncertain;
    }
    // P@ssw0rd!Real 类：人类可读但熵足、无弱词 → Real
    Verdict::Real
}

/// 判定 + 统计辅助：按调用方策略过滤（Mock 丢弃；Uncertain 默认按 Real）
pub fn is_maskable(v: Verdict) -> bool {
    matches!(v, Verdict::Real | Verdict::Uncertain)
}

/// 判定器对类别特别豁免的对齐检查：CN_PII 注释豁免与 GENERIC 一致
pub fn comment_exempt_category(category: &str) -> bool {
    category == CAT_GENERIC_SECRET || category == CAT_CN_PII
}
