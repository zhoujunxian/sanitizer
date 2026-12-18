//! 检测结果契约：Finding 与敏感类别 slug
//!
//! 基础特征层与语义理解层的统一产出物，供判定器（judge）与动态掩码层
//! （siteclaw_infra::mask_vault）消费。span 为**字节偏移**且落在字符边界上
//! （regex crate 保证），掩码层按 span 原位替换。

/// 敏感类别 slug：占位符命名直接使用（`<REDACTED_{CATEGORY}_{N}>`），
/// 规则 JSON 与 sidecar 实体类型映射到同一套 slug。
pub const CAT_PRIVATE_KEY: &str = "PRIVATE_KEY";
pub const CAT_CLOUD_CRED: &str = "CLOUD_CRED";
pub const CAT_SCM_TOKEN: &str = "SCM_TOKEN";
pub const CAT_SAAS_KEY: &str = "SAAS_KEY";
pub const CAT_AUTH_TOKEN: &str = "AUTH_TOKEN";
pub const CAT_DB_URL: &str = "DB_URL";
pub const CAT_GENERIC_SECRET: &str = "GENERIC_SECRET";
pub const CAT_CN_PII: &str = "CN_PII";

/// 强前缀类别：规则正则自带厂商前缀/固定结构，置信度接近 1.0。
/// 判定器对这类 finding 不做注释豁免（注释是泄漏的真实载体）。
pub const STRONG_PREFIX_CATEGORIES: &[&str] = &[
    CAT_PRIVATE_KEY,
    CAT_CLOUD_CRED,
    CAT_SCM_TOKEN,
    CAT_SAAS_KEY,
    CAT_AUTH_TOKEN,
    CAT_DB_URL,
];

/// 检测结果
#[derive(Debug, Clone)]
pub struct Finding {
    /// 规则 id（如 `aws-access-token`）或语义层实体类型（如 `PERSON`）
    pub rule_id: String,
    /// 类别 slug（占位符命名直接使用）
    pub category: String,
    /// 命中起始字节偏移（含）（字符边界）
    pub start: usize,
    /// 命中结束字节偏移（不含）
    pub end: usize,
    /// 命中内容的香农熵（bit/字符）
    pub entropy: f32,
    /// 置信度 [0,1]：强前缀=1.0；宽泛模式按熵/规则基分
    pub score: f32,
    /// 命中是否位于行级注释内（`//`/`#`/`/*`/`--` 前缀）
    pub in_comment: bool,
}

impl Finding {
    /// 命中内容切片（`content[start..end]`）
    pub fn slice<'a>(&self, content: &'a str) -> &'a str {
        &content[self.start..self.end]
    }
}

/// sanitizer 子系统错误（挂载点按 fail-closed/fail-open 策略消费）
#[derive(Debug)]
pub enum SanitizerError {
    /// 规则库损坏（JSON 解析失败/正则全量编译失败）
    RulesCorrupted(String),
    /// 语义层 sidecar 调用失败（降级链消费：warn + 跳过，不阻断主流程）
    SemanticUnavailable(String),
    /// 掩码重写失败（UTF-8 边界异常等，fail-closed 入口消费）
    MaskRewrite(String),
}

impl std::fmt::Display for SanitizerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SanitizerError::RulesCorrupted(m) => write!(f, "sanitizer rules corrupted: {m}"),
            SanitizerError::SemanticUnavailable(m) => {
                write!(f, "semantic analyzer unavailable: {m}")
            }
            SanitizerError::MaskRewrite(m) => {
                write!(f, "sanitize mask rewrite failed: {m}")
            }
        }
    }
}
