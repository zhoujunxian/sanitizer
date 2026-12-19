//! ONNX 进程内 NER 推理（方案二：自训模型，零 Python/零原生二进制）
//!
//! 组件：`tokenizers`（HF 官方 Rust crate，加载 tokenizer.json，字节偏移原生）
//! + `tract-onnx`（纯 Rust ONNX 推理）。模型：ner-training/ 自训
//! chinese-roberta-wwm-ext 微调（7 类 BIO：PERSON/ADDRESS/ORGANIZATION）。
//!
//! 形状策略：训练 max_len=256 → 推理固定 [1,256]（免 SymbolTable）；
//! 长文本按 CHUNK_CHARS 窗口 + OVERLAP 重叠分块，跨块 span 去重。
//! 语义（对齐 train.py 评估逻辑）：token argmax → 同类型连续 token 合并为 span
//! （字节区间 = 首 token offset.start ..= 末 token offset.end）。

use std::path::Path;

use tokenizers::Tokenizer;
use tract_onnx::prelude::*;

use super::finding::SanitizerError;

/// 固定序列长度（对齐训练 max_len=256）
const FIXED_SEQ: usize = 256;
/// 长文本分块窗口（字符）——中英混排保守取值，防 wordpiece 展开超预算
const CHUNK_CHARS: usize = 180;
/// 块间重叠（字符），防跨块边界截断实体
const CHUNK_OVERLAP: usize = 30;

/// ONNX NER 分析器
pub struct OnnxNer {
    tokenizer: Tokenizer,
    plan: RunnableModel<TypedFact, Box<dyn TypedOp>, TypedModel>,
    /// argmax 索引 → 类别 slug（None = O）
    id2category: Vec<Option<String>>,
}

impl OnnxNer {
    /// 从模型目录加载（需 model.onnx + tokenizer.json + config.json）
    pub fn from_dir(model_dir: &Path) -> Result<Self, SanitizerError> {
        let tokenizer = Tokenizer::from_file(model_dir.join("tokenizer.json"))
            .map_err(|e| SanitizerError::RulesCorrupted(format!("tokenizer load: {e}")))?;
        let model = tract_onnx::onnx()
            .model_for_path(model_dir.join("model.onnx"))
            .and_then(|m| m.into_optimized())
            .and_then(|m| m.into_runnable())
            .map_err(|e| SanitizerError::RulesCorrupted(format!("onnx model load: {e}")))?;
        let id2category = load_id2category(model_dir)?;
        Ok(Self { tokenizer, plan: model, id2category })
    }

    /// 检测：返回 (类别 slug, 字节起止, 置信度) 列表（跨块去重）
    pub fn detect(&self, text: &str) -> Vec<(String, usize, usize, f32)> {
        let chars: Vec<char> = text.chars().collect();
        let mut raw: Vec<(String, usize, usize, f32)> = Vec::new();
        let n = chars.len();
        // 字节偏移累计（tokenizers 的 offsets 是相对 chunk 的**字节**偏移，
        // CJK 多字节下若用字符索引会把两类偏移混用——OCR 审计实证，多块中文必错位）
        let mut start = 0usize;
        let mut byte_start = 0usize;
        while start < n {
            let end = (start + CHUNK_CHARS).min(n);
            let chunk: String = chars[start..end].iter().collect();
            self.detect_chunk(&chunk, byte_start, &mut raw);
            if end == n {
                break;
            }
            byte_start += chunk.as_bytes().len()
                - text
                    .chars()
                    .skip(end - CHUNK_OVERLAP)
                    .take(CHUNK_OVERLAP)
                    .map(|c| c.len_utf8())
                    .sum::<usize>(); // 重叠区字节不重复累计
            start = end.saturating_sub(CHUNK_OVERLAP);
        }
        // 跨块去重：同类别且字节区间重叠保留最早/最长者
        raw.sort_by_key(|(_c, s, e, _)| (*s, std::cmp::Reverse(e - s)));
        let mut out: Vec<(String, usize, usize, f32)> = Vec::new();
        for (cat, s, e, score) in raw {
            if out.iter().any(|(c2, s2, e2, _)| c2 == &cat && s < *e2 && *s2 < e) {
                continue;
            }
            out.push((cat, s, e, score));
        }
        out
    }

    fn detect_chunk(
        &self,
        chunk: &str,
        char_offset: usize,
        out: &mut Vec<(String, usize, usize, f32)>,
    ) {
        // add_special_tokens=false：特殊 token 由下方手动构造——避免 encode(true)
        // 自带 [CLS]/[SEP] 与手动 push 叠加成双重特殊 token（偏离训练分布，OCR 审计实证）
        let enc = match self.tokenizer.encode(chunk, false) {
            Ok(e) => e,
            Err(_) => return,
        };
        let ids: Vec<i64> = enc
            .get_ids()
            .iter()
            .take(FIXED_SEQ - 2) // [CLS]/[SEP] 预留
            .map(|&v| v as i64)
            .collect();
        let n_real = ids.len();
        let mut ids_full = vec![101i64; 1]; // [CLS]
        ids_full.extend(&ids);
        ids_full.push(102i64); // [SEP]
        while ids_full.len() < FIXED_SEQ {
            ids_full.push(0i64); // [PAD]
        }
        let mut attn = vec![1i64; n_real + 2];
        attn.resize(FIXED_SEQ, 0);

        let (Ok(input_ids), Ok(attn_t), Ok(type_t)) = (
            Tensor::from_shape(&[1, FIXED_SEQ], &ids_full),
            Tensor::from_shape(&[1, FIXED_SEQ], &attn),
            Tensor::from_shape(&[1, FIXED_SEQ], &vec![0i64; FIXED_SEQ]),
        ) else {
            return;
        };

        let outputs = match self.plan.run(tvec![
            input_ids.into_tvalue(),
            attn_t.into_tvalue(),
            type_t.into_tvalue(),
        ]) {
            Ok(o) => o,
            Err(_) => return,
        };
        let logits_t = match outputs.into_iter().next() {
            Some(t) => t.into_tensor(),
            None => return,
        };
        let flat: &[f32] = match logits_t.as_slice::<f32>() {
            Ok(s) => s,
            Err(_) => return,
        }; // [1, seq, 7] 连续布局：元素 (i, k) = flat[i * 7 + k]

        // token 级 argmax + softmax 置信度，BIO 状态机合并
        // span 字节位置 = char_offset（块在全文本中的起点）+ 块内字节偏移
        let abs = |byte: usize| char_offset + byte;
        let flush = |cur: &Option<(String, usize, usize, f32)>,
                     out: &mut Vec<(String, usize, usize, f32)>| {
            if let Some((c, s, e, sc)) = cur {
                out.push((c.clone(), *s, *e, *sc));
            }
        };
        let mut cur: Option<(String, usize, usize, f32)> = None;
        let mut prev_type: Option<String> = None;
        // offsets 与 ids_full 的对齐：ids_full = [CLS] + enc_ids + [SEP] + pad，
        // enc 的 offsets（encode(false) 无特殊 token）索引 j 对应 ids_full 的 i = j+1。
        // logits[i] 属于 ids_full[i]，故 offsets 取 i-1（i==0 为手动 CLS 无 offset，
        // i>n_real 为 [SEP]/pad 无 offset——此前两种形态都存在错位：encode(true)
        // 的 CLS 行 + offsets[i] 直接索引，正是中文 span"吞邻字"的根因）
        let n_off = enc.get_offsets().len();
        for i in 0..FIXED_SEQ {
            if i == 0 {
                continue; // [CLS]（手动构造，无对应 enc offset）
            }
            if i > n_real {
                flush(&cur, out);
                cur = None;
                prev_type = None;
                break; // [SEP] / pad 之后结束
            }
            if i - 1 >= n_off {
                continue; // 防御：offsets 不足（截断场景）
            }
            let (byte_start, byte_end) = enc.get_offsets()[i - 1];
            if byte_start == byte_end {
                flush(&cur, out);
                cur = None;
                prev_type = None;
                continue;
            }
            let row: Vec<f32> = (0..7).map(|k| flat[i * 7 + k]).collect();
            let (max_idx, max_logit) = row
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(k, v)| (k, *v))
                .unwrap_or((0, 0.0));
            let exp_sum: f32 = row.iter().map(|v| v.exp()).sum();
            let prob = if exp_sum > 0.0 { max_logit.exp() / exp_sum } else { 0.0 };
            let cat = match self.id2category.get(max_idx) {
                Some(Some(c)) => c.clone(),
                _ => {
                    flush(&cur, out);
                    cur = None;
                    prev_type = None;
                    continue;
                }
            };
            let cont = prev_type.as_deref() == Some(cat.as_str());
            match cur.take() {
                Some((_c, s, _e, sc)) if cont => {
                    cur = Some((cat.clone(), s, abs(byte_end), sc.max(prob)));
                    prev_type = Some(cat);
                }
                Some((c, s, e, sc)) => {
                    out.push((c, s, e, sc));
                    cur = Some((cat.clone(), abs(byte_start), abs(byte_end), prob));
                    prev_type = Some(cat);
                }
                None => {
                    cur = Some((cat.clone(), abs(byte_start), abs(byte_end), prob));
                    prev_type = Some(cat);
                }
            }
        }
        if let Some((c, s, e, sc)) = cur.take() {
            out.push((c, s, e, sc));
        }
    }
}

/// 读取 model dir 的 config.json id2label → per-id 类别 slug（None = O）
fn load_id2category(model_dir: &Path) -> Result<Vec<Option<String>>, SanitizerError> {
    let text = std::fs::read_to_string(model_dir.join("config.json"))
        .map_err(|e| SanitizerError::RulesCorrupted(format!("config load: {e}")))?;
    let re = regex::Regex::new(r#""(\d+)":\s*"([^"]+)""#).expect("static regex");
    let mut out: Vec<Option<String>> = Vec::new();
    for cap in re.captures_iter(&text) {
        let id: usize = cap[1].parse().unwrap_or(usize::MAX);
        let label = cap[2].to_string();
        let cat = if label == "O" || label == "[PAD]" {
            None
        } else {
            let base = label
                .strip_prefix("B-")
                .or_else(|| label.strip_prefix("I-"))
                .or_else(|| label.strip_prefix("S-"))
                .or_else(|| label.strip_prefix("E-"))
                .unwrap_or(&label);
            Some(base.to_string())
        };
        if id >= out.len() {
            out.resize(id + 1, None);
        }
        out[id] = cat;
    }
    Ok(out)
}
