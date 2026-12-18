//! 编排主链（自 SiteClaw tool/src/sanitizer/mod.rs 移植）：detect（基础层+语义层）
//! → judge（Mock 豁免）→ mask（vault）→ 原位重写。
//!
//! 宿主侧挂载点（write 落盘参数回写 / 工具输出进上下文 / 会话清理）在 SiteClaw
//! 内经 FFI 消费 [`sanitize_content`] / [`analyze_content`] / vault 入口完成，
//! 编排本体收敛在本仓库，保证基准口径与生产行为同源。

use crate::finding::{Finding, SanitizerError};
use crate::mask_vault::global_mask_vault;
use crate::secret::SecretString;
use crate::semantic;

/// 编排结果
#[derive(Debug, Clone)]
pub struct SanitizeOutcome {
    /// 处理后的文本（无命中时与输入相同）
    pub masked: String,
    /// 基础层检出数
    pub detected: usize,
    /// 判定为 Mock 豁免数
    pub mocked: usize,
    /// 实际掩码数（Real/Uncertain）
    pub masked_count: usize,
}

/// 语义层 findings 合并：语义层失败 → warn + 跳过（PII fail-open 降级链），
/// 与基础层 findings 做跨 span 去重（基础层优先）。
pub(crate) fn merge_semantic(content: &str, base: Vec<Finding>) -> Vec<Finding> {
    let Some(analyzer) = semantic::semantic_analyzer() else {
        return base;
    };
    match analyzer.analyze(content) {
        Ok(extra) => {
            let mut all = base;
            for f in extra {
                // 基础层已覆盖的 span 不重复纳入
                if all.iter().any(|b| f.start < b.end && b.start < f.end) {
                    continue;
                }
                all.push(f);
            }
            all.sort_by_key(|f| f.start);
            all
        }
        Err(e) => {
            crate::warn!("[sanitizer] 语义层不可用，降级为基础层兜底: {e}");
            base
        }
    }
}

/// 分析主链（不掩码）：detect（基础层+语义层合并）→ judge → **可掩码 findings**。
/// 与 sanitize_content 共用——保证基准口径与生产编排完全一致。
pub fn analyze_content(
    session_id: &str,
    content: &str,
) -> Result<(Vec<Finding>, usize), SanitizerError> {
    let _ = session_id; // 判定阶段不消费 session；占位符分配在掩码阶段
    let base = crate::engine::Sanitizer::builtin().detect(content);
    let merged = merge_semantic(content, base);
    let mut maskable = Vec::new();
    let mut kept_spans: Vec<(usize, usize)> = Vec::new();
    let mut mocked = 0usize;
    for f in &merged {
        match crate::judge::judge(content, f) {
            crate::judge::Verdict::Mock => {
                mocked += 1;
                continue;
            }
            _ => {}
        }
        if kept_spans.iter().any(|(s, e)| f.start < *e && *s < f.end) {
            continue;
        }
        kept_spans.push((f.start, f.end));
        maskable.push(f.clone());
    }
    Ok((maskable, mocked))
}

/// 编排主链：detect（基础层+语义层）→ judge（Mock 豁免）→ mask（vault）→ 重写。
/// span 从后往前替换避免偏移失效；重叠区间已由引擎与 merge 去重。
pub fn sanitize_content(session_id: &str, content: &str) -> Result<SanitizeOutcome, SanitizerError> {
    let (maskable, mocked_count) = analyze_content(session_id, content)?;
    let detected = maskable.len(); // 兼容语义：对外暴露的是判定后可掩码集合

    let mut masked_count = 0usize;
    // Real/Uncertain 且互不重叠的 finding（从后往前替换）
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    for f in &maskable {
        let token = global_mask_vault().mask(
            session_id,
            &f.category,
            SecretString::new(f.slice(content).to_string()),
        );
        replacements.push((f.start, f.end, token));
        masked_count += 1;
    }

    let mut bytes = content.as_bytes().to_vec();
    for (s, e, token) in replacements.iter().rev() {
        bytes.splice(s..e, token.as_bytes().iter().copied());
    }
    let masked = String::from_utf8(bytes)
        .map_err(|e| SanitizerError::MaskRewrite(format!("mask rewrite: {e}")))?;
    Ok(SanitizeOutcome {
        masked,
        detected,
        mocked: mocked_count,
        masked_count,
    })
}
