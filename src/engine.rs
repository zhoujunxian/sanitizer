//! 漏斗检测引擎（方案四：组合漏斗，Gitleaks/TruffleHog 执行模型的 Rust 定稿）
//!
//! 流程：keywords 预过滤 → 片段正则（捕获组提取）→ 熵阈值 → 误报剪枝
//! → 交集让位 → Vec<Finding>。引擎无共享可变状态（规则编译期固定），
//! 线程安全：全局实例经 OnceLock 惰性构建。

use super::entropy::{looks_like_hex_digest, looks_like_uuid, is_sequential_string, shannon_entropy};
use super::finding::{Finding, SanitizerError, CAT_GENERIC_SECRET, STRONG_PREFIX_CATEGORIES};
use super::rules::Rules;

/// 内嵌内置规则库（scripts/gen_sanitizer_rules.py 生成）
const BUILTIN_RULES_JSON: &str = include_str!("rules_builtin.json");

/// 漏斗检测引擎
pub struct Sanitizer {
    pub(crate) rules: Rules,
}

impl Sanitizer {
    /// 从规则库 JSON 构建（失败返回错误，挂载点 fail-closed 消费）
    pub fn from_json(json: &str) -> Result<Self, SanitizerError> {
        Ok(Self {
            rules: super::rules::from_json(json)?,
        })
    }

    /// 内置规则库实例（进程级单例，编译一次）
    pub fn builtin() -> &'static Sanitizer {
        static ENGINE: std::sync::OnceLock<Sanitizer> = std::sync::OnceLock::new();
        ENGINE.get_or_init(|| {
            Sanitizer::from_json(BUILTIN_RULES_JSON).unwrap_or_else(|e| {
                crate::error_log!("[sanitizer] 内置规则库损坏: {e}");
                panic!("sanitizer builtin rules corrupted: {e}");
            })
        })
    }

    /// 检测：返回全部 finding（未判定、未掩码——判定在 judge，掩码在 orchestrator）
    pub fn detect(&self, content: &str) -> Vec<Finding> {
        // ① keywords 预过滤：无 keywords 的规则总是执行；有 keywords 的规则
        //    须命中至少一个关键词（ASCII 大小写不敏感，TruffleHog appendASCIILower 语义）
        let mut active: Vec<bool> = vec![false; self.rules.defs.len()];
        let mut any_kws = false;
        for m in self.rules.prefilter.find_overlapping_iter(content) {
            any_kws = true;
            let kw = &self.rules.prefilter_keywords[m.pattern().as_usize()];
            for (idx, def) in self.rules.defs.iter().enumerate() {
                if def.keywords.iter().any(|k| k.eq_ignore_ascii_case(kw)) {
                    active[idx] = true;
                }
            }
        }

        let mut findings: Vec<Finding> = Vec::new();
        for (idx, def) in self.rules.defs.iter().enumerate() {
            // ① 带关键词的规则须命中预过滤
            if !def.keywords.is_empty() && !(any_kws && active[idx]) {
                continue;
            }
            // ② 片段正则 + 捕获组提取
            for caps in def.regex.captures_iter(content) {
                let (s, mut e) = match def.secret_group {
                    Some(g) => match caps.get(g) {
                        Some(m) => (m.start(), m.end()),
                        None => continue,
                    },
                    None => match caps.get(0) {
                        Some(m) => (m.start(), m.end()),
                        None => continue,
                    },
                };
                // 引号裁边：whole-match 类规则的贪婪尾段会把字符串闭合引号
                // 卷进 span（如 db-conn-string 的 [^\s] 尾段），掩码后破坏代码
                // 语法——引号是分隔符不是密钥组成，统一从尾部裁除
                while e > s {
                    match content.as_bytes()[e - 1] {
                        b'"' | b'\'' => e -= 1,
                        _ => break,
                    }
                }
                if e - s < 4 {
                    continue; // 过短命中无意义
                }
                let value = &content[s..e];
                // ③ 熵阈值（对捕获组内容，严格大于才保留；0 = 不检查）
                let ent = shannon_entropy(value) as f32;
                if def.entropy > 0.0 && (ent as f64) <= def.entropy {
                    continue;
                }
                // ③.5 per-rule allowlist 豁免（gitleaks 精确率承重墙）
                let (match_start, match_end) = caps
                    .get(0)
                    .map(|m| (m.start(), m.end()))
                    .unwrap_or((s, e));
                if allowlisted(def, content, match_start, match_end, value) {
                    continue;
                }
                // ④ 误报剪枝（确定性函数，SecretBench 误报族：UUID/序列/摘要）
                if looks_like_uuid(value)
                    || is_sequential_string(value)
                    || looks_like_hex_digest(value)
                {
                    continue;
                }
                findings.push(Finding {
                    rule_id: def.id.clone(),
                    category: def.category.clone(),
                    start: s,
                    end: e,
                    entropy: ent,
                    score: if STRONG_PREFIX_CATEGORIES.contains(&def.category.as_str()) {
                        1.0
                    } else {
                        0.6
                    },
                    in_comment: line_is_comment(content, s),
                });
            }
        }

        // ⑤ 交集让位（gitleaks detect/utils.go:137-166 同型）：
        //    同 span 区域被强前缀类别覆盖时，GENERIC_SECRET 让位；
        //    同类别重叠保留先出现的（更长优先排序后自然覆盖）。
        findings.sort_by_key(|f| std::cmp::Reverse(f.end - f.start));
        let mut kept: Vec<Finding> = Vec::new();
        'outer: for f in findings {
            for k in &kept {
                if f.start < k.end && k.start < f.end {
                    // 相交：generic 让位；同类别重复丢弃
                    if f.category == CAT_GENERIC_SECRET
                        || (f.category == k.category && f.rule_id == k.rule_id)
                    {
                        continue 'outer;
                    }
                }
            }
            kept.push(f);
        }
        kept.sort_by_key(|f| f.start);
        kept
    }
}

/// allowlist 豁免判定（gitleaks 语义：OR 模式任一条件命中即豁免；
/// AND 模式全部命中才豁免）。regexTarget 决定正则作用对象。
fn allowlisted(
    def: &super::rules::RuleDef,
    content: &str,
    match_start: usize,
    match_end: usize,
    value: &str,
) -> bool {
    if def.allowlists.is_empty() {
        return false;
    }
    // 行提取以**匹配起始位置**为准——原实现误用 match 字节长度当偏移，
    // 非 0 起始的匹配全部取错行（regexTarget=line 的 allowlist 静默失效，OCR 审计）
    let full_match = &content[match_start.min(content.len())..match_end.min(content.len())];
    let line = {
        let ls = content[..match_start.min(content.len())]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let le = content[match_start.min(content.len())..]
            .find('\n')
            .map(|i| match_start.min(content.len()) + i)
            .unwrap_or(content.len());
        content[ls..le].to_string()
    };
    for entry in &def.allowlists {
        let mut hits = 0usize;
        let mut conds = 0usize;
        if !entry.regexes.is_empty() {
            conds += 1;
            let target_text = match entry.target {
                super::rules::AllowTarget::Secret => value,
                super::rules::AllowTarget::Match => full_match,
                super::rules::AllowTarget::Line => &line,
            };
            if entry.regexes.iter().any(|r| r.is_match(target_text)) {
                hits += 1;
            }
        }
        if !entry.stopwords.is_empty() {
            conds += 1;
            let lv = value.to_lowercase();
            if entry.stopwords.iter().any(|w| lv.contains(w)) {
                hits += 1;
            }
        }
        let exempt = if entry.match_all {
            conds > 0 && hits == conds
        } else {
            hits > 0
        };
        if exempt {
            return true;
        }
    }
    false
}

/// 行级注释判定：span 起点所在行内，span 之前的内容（截断到最后一个换行后）
/// 以注释前缀开头。注意仅作 D1 行级近似——D2 可升级 tree-sitter AST 区间。
fn line_is_comment(content: &str, span_start: usize) -> bool {
    let line_start = content[..span_start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let before = content[line_start..span_start].trim_start();
    before.starts_with("//")
        || before.starts_with('#')
        || before.starts_with("/*")
        || before.starts_with("--")
        || before.starts_with("<!--")
}
