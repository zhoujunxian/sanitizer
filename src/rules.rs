//! 规则定义与装载（rules_builtin.json → 编译期规则集）
//!
//! 规则是**数据**而非代码：`rules_builtin.json` 由 `scripts/gen_sanitizer_rules.py`
//! 从 gitleaks 规则库（MIT）离线转换 + SiteClaw 自有规则（中国场景/DB 连接串/
//! 通用赋值）合并生成，经 `include_str!` 内嵌二进制（对齐 gitleaks `//go:embed`）。
//! 解析用 ylong_json 手工展开（字段固定，不引 serde derive）。
//!
//! 正则方言：gitleaks 默认引擎（Go stdlib regexp）与 Rust `regex` 同为 RE2 系，
//! 规则近乎无损移植；`secretGroup` 语义对齐 gitleaks（熵与 Finding span 都取
//! 捕获组，而非整段 match）。

use crate::finding::SanitizerError;
use ylong_json::JsonValue;

/// gitleaks allowlist 豁免目标（regexTarget）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowTarget {
    Secret,
    Match,
    Line,
}

/// 单条 allowlist 豁免项
pub struct AllowEntry {
    pub regexes: Vec<regex::Regex>,
    pub target: AllowTarget,
    pub stopwords: Vec<String>,
    /// AND = 全部条件满足才豁免；false = 任一条件满足即豁免（gitleaks 默认）
    pub match_all: bool,
}

/// 单条编译后规则
pub struct RuleDef {
    pub id: String,
    pub category: String,
    pub regex: regex::Regex,
    /// 熵与 Finding span 取该捕获组（1 基）；None = 整段 match
    pub secret_group: Option<usize>,
    /// 熵门槛（0 = 不检查；语义"严格大于才保留"，对齐 gitleaks detect.go:543-554）
    pub entropy: f64,
    /// 关键词预过滤（大小写不敏感；空 = 无条件执行）
    pub keywords: Vec<String>,
    /// per-rule allowlist 豁免项（gitleaks [[rules.allowlists]]；1446 条
    /// generic-api-key stopwords 是其精确率承重墙）
    pub allowlists: Vec<AllowEntry>,
}

/// 编译期规则集
pub struct Rules {
    pub defs: Vec<RuleDef>,
    /// 全部关键词合成的 Aho-Corasick 预过滤 trie（Gitleaks detect.go:129 /
    /// TruffleHog ahocorasickcore.go:220 同型：一次多模式匹配，零命中跳过全部
    /// 带 keywords 的规则）
    pub prefilter: aho_corasick::AhoCorasick,
    /// 带 keywords 的规则数（prefilter 命中时才需要逐一检查）
    pub keyword_rule_count: usize,
    /// 预过滤关键词表（与 prefilter 的 PatternID 对齐：aho-corasick 1.x
    /// 不提供 pattern→原文访问，引擎经此映射命中关键词）
    pub prefilter_keywords: Vec<String>,
}

/// 解析并编译规则库。单条规则编译失败跳过并记录（规则库演进容错），
/// 全部失败才返回错误。
pub fn from_json(json: &str) -> Result<Rules, SanitizerError> {
    let root: JsonValue = ylong_json::from_str(json)
        .map_err(|e| SanitizerError::RulesCorrupted(format!("rules JSON parse error: {e}")))?;
    let arr = root
        .get("rules")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            SanitizerError::RulesCorrupted("rules JSON missing 'rules' array".into())
        })?;

    let mut defs = Vec::new();
    let mut keywords: Vec<String> = Vec::new();
    let mut skipped = 0usize;
    for item in arr {
        let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let category = item
            .get("category")
            .and_then(|v| v.as_str())
            .unwrap_or("GENERIC_SECRET")
            .to_string();
        let pattern = match item.get("regex").and_then(|v| v.as_str()) {
            Some(p) => p,
            None => {
                skipped += 1;
                continue;
            }
        };
        let regex = match regex::Regex::new(pattern) {
            Ok(r) => r,
            Err(e) => {
                crate::warn!(
                    "[sanitizer] 规则 {id} 正则编译失败跳过: {e}"
                );
                skipped += 1;
                continue;
            }
        };
        let secret_group = item
            .get("secretGroup")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);
        let entropy = item
            .get("entropy")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let kws = item
            .get("keywords")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|k| k.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if !kws.is_empty() {
            keywords.extend(kws.iter().cloned());
        }
        // per-rule allowlist 解析（regexes 编译失败的单条跳过；stopwords/condition 透传）
        let mut allowlists: Vec<AllowEntry> = Vec::new();
        if let Some(als) = item.get("allowlists").and_then(|v| v.as_array()) {
            for al in als {
                let mut regexes = Vec::new();
                if let Some(rx) = al.get("regexes").and_then(|v| v.as_array()) {
                    for pat in rx.iter().filter_map(|p| p.as_str()) {
                        match regex::Regex::new(pat) {
                            Ok(r) => regexes.push(r),
                            Err(e) => crate::warn!(
                                "[sanitizer] 规则 {id} allowlist 正则编译失败跳过: {e}"
                            ),
                        }
                    }
                }
                let stopwords = al
                    .get("stopwords")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|s| s.as_str().map(|x| x.to_lowercase()))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                if regexes.is_empty() && stopwords.is_empty() {
                    continue;
                }
                let target = match al.get("regexTarget").and_then(|v| v.as_str()) {
                    Some("match") => AllowTarget::Match,
                    Some("line") => AllowTarget::Line,
                    _ => AllowTarget::Secret,
                };
                allowlists.push(AllowEntry {
                    regexes,
                    target,
                    stopwords,
                    match_all: al.get("condition").and_then(|v| v.as_str()) == Some("AND"),
                });
            }
        }
        defs.push(RuleDef {
            id,
            category,
            regex,
            secret_group,
            entropy,
            keywords: kws,
            allowlists,
        });
    }
    if defs.is_empty() {
        return Err(SanitizerError::RulesCorrupted(format!("no usable rules (skipped {skipped})")));
    }
    let prefilter = aho_corasick::AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(&keywords)
        .map_err(|e| {
            SanitizerError::RulesCorrupted(format!("prefilter build error: {e}"))
        })?;
    let keyword_rule_count = defs.iter().filter(|d| !d.keywords.is_empty()).count();
    crate::info!(
        "[sanitizer] 规则库装载完成: {} 条（{} 条带 keywords 预过滤，跳过 {} 条）",
        defs.len(),
        keyword_rule_count,
        skipped
    );
    Ok(Rules {
        defs,
        prefilter,
        keyword_rule_count,
        prefilter_keywords: keywords,
    })
}
