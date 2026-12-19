//! 语义理解层适配：SemanticPiiAnalyzer trait + ONNX 进程内 NER（方案二落地）
//!
//! 决策演进：sidecar 先行（presidio）→ **自训模型 ONNX 进程内推理**（本文件现状，
//! presidio 依赖已移除）。换装边界 = [`SemanticPiiAnalyzer`] trait：
//! - [`NoopAnalyzer`]：零输出（模型未部署/嵌入式形态）；
//! - [`OnnxAnalyzer`]：自训中文 NER（tract 推理 + tokenizers 字节偏移，
//!   模型目录经 SITECLAW_NER_ONNX_DIR 配置或标准位置自动发现）；
//! - 降级链（语义理解层 §8.3）：模型不可用 → None → orchestrator 跳过
//!   （PII fail-open，凭证类由基础层兜底 fail-closed）。

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use super::finding::{Finding, SanitizerError};

/// 语义 PII 识别器抽象（换装边界：ONNX 自训模型 ↔ Noop；sidecar 已下线）
pub trait SemanticPiiAnalyzer: Send + Sync {
    /// 分析文本，返回字节偏移的 Finding 列表
    fn analyze(&self, text: &str) -> Result<Vec<Finding>, SanitizerError>;
    /// 传感器名称（审计/日志用）
    fn name(&self) -> &str;
}

/// 默认实现：零输出（模型未部署/嵌入式形态）
pub struct NoopAnalyzer;

impl SemanticPiiAnalyzer for NoopAnalyzer {
    fn analyze(&self, _text: &str) -> Result<Vec<Finding>, SanitizerError> {
        Ok(Vec::new())
    }
    fn name(&self) -> &str {
        "noop"
    }
}

/// 方案二：ONNX 进程内 NER（自训模型，tract 推理，tokenizers 字节偏移）
pub struct OnnxAnalyzer {
    inner: super::onnx_ner::OnnxNer,
}

impl OnnxAnalyzer {
    pub fn from_dir(model_dir: &Path) -> Result<Self, SanitizerError> {
        Ok(Self { inner: super::onnx_ner::OnnxNer::from_dir(model_dir)? })
    }
}

impl SemanticPiiAnalyzer for OnnxAnalyzer {
    fn analyze(&self, text: &str) -> Result<Vec<Finding>, SanitizerError> {
        let mut out = Vec::new();
        for (cat, s, e, score) in self.inner.detect(text) {
            // UTF-8 字符边界防御：偏移落在多字节字符中间会 panic（OCR 审计），
            // 钳位到最近边界；仍非法则跳过
            if e > text.len() || s >= e {
                continue;
            }
            // 非字符边界（byte/char 混算残留）→ 跳过该 finding（text.get 无 panic）
            if text.get(s..e).is_none() {
                continue;
            }
            out.push(Finding {
                rule_id: format!("ner-onnx:{cat}"),
                category: cat,
                start: s,
                end: e,
                entropy: super::entropy::shannon_entropy(&text[s..e]) as f32,
                score,
                in_comment: false,
            });
        }
        Ok(out)
    }
    fn name(&self) -> &str {
        "onnx-zh-ner"
    }
}

/// 进程级语义分析器槽位（默认 None = Noop 语义；测试可注入 mock）
static SEMANTIC: RwLock<Option<Arc<dyn SemanticPiiAnalyzer>>> = RwLock::new(None);

/// ONNX 模型目录解析：环境变量优先，缺省尝试标准位置
const NER_ONNX_DIR_CANDIDATES: [&str; 3] = [
    "ner-training/models/zh-ner-finetuned-onnx",
    "/root/Workspace/Output_Guard_Technology_Project/ner-training/models/zh-ner-finetuned-onnx",
    "../../ner-training/models/zh-ner-finetuned-onnx",
];

fn resolve_onnx_dir() -> Option<PathBuf> {
    let env_dir = std::env::var("SANITIZER_NER_ONNX_DIR")
        .or_else(|_| std::env::var("SITECLAW_NER_ONNX_DIR"));
    if let Ok(p) = env_dir {
        if !p.is_empty() {
            return if Path::new(&p).join("model.onnx").exists() {
                Some(PathBuf::from(p))
            } else {
                None
            };
        }
        return None;
    }
    NER_ONNX_DIR_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| p.join("model.onnx").exists())
}

/// 注入语义分析器（gateway 初始化/测试调用；None 恢复自动解析）
pub fn set_semantic_analyzer(analyzer: Option<Arc<dyn SemanticPiiAnalyzer>>) {
    *SEMANTIC.write().unwrap_or_else(|p| p.into_inner()) = analyzer;
}

/// 取当前语义分析器：未显式注入时按 ONNX 模型目录惰性构建（方案二形态），
/// 不可用则 None（无语义层——orchestrator 跳过该步骤，fail-open 语义不变）
pub fn semantic_analyzer() -> Option<Arc<dyn SemanticPiiAnalyzer>> {
    let guard = SEMANTIC.read().unwrap_or_else(|p| p.into_inner());
    if let Some(a) = guard.as_ref() {
        return Some(Arc::clone(a));
    }
    drop(guard);
    if let Some(dir) = resolve_onnx_dir() {
        match OnnxAnalyzer::from_dir(&dir) {
            Ok(a) => {
                let arc: Arc<dyn SemanticPiiAnalyzer> = Arc::new(a);
                *SEMANTIC.write().unwrap_or_else(|p| p.into_inner()) = Some(Arc::clone(&arc));
                return Some(arc);
            }
            Err(e) => {
                crate::warn!(
                    "[sanitizer] ONNX NER 加载失败（{}），降级 Noop: {e}", dir.display()
                );
            }
        }
    }
    None
}
