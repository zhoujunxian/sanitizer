//! sanitizer —— 三层敏感信息脱敏组件（独立仓库，cdylib .so 形态）
//!
//! 职责矩阵（《SiteClaw-脱敏整体方案-实施决策稿》§3.1）：
//! - ①基础特征层：正则/熵/keywords 漏斗（`engine`，228 条规则内嵌）；
//! - ②语义理解层：自训中文 NER，ONNX 进程内推理（`semantic`+`onnx_ner`，零 Python）；
//! - ③上下文判定：ContextAwarenessJudge 五维证据三态（`judge`）；
//! - 动态掩码：MaskVault 会话级占位符映射（`mask_vault`，SecretString 清零）。
//!
//! 宿主集成形态：本 crate 编译为 `libsanitizer.so`，宿主（SiteClaw）经 C ABI
//! FFI（本文件下半部分）加载调用——检测/判定/掩码全部在 .so 内完成，宿主只
//! 传入文本与会话 id，拿回 findings / 掩码后文本 / 占位符。FFI 约定：
//! - 全部字符串为 UTF-8 指针 + 长度对（非 NUL 结尾）；
//! - 返回结构由本 crate 分配，宿主用对应 `sanitizer_free_*` 归还；
//!   `sanitizer_unmask` 返回的明文缓冲在 free 时 volatile 清零；
//! - 所有入口 `catch_unwind` 包裹（panic 跨 FFI 是 UB），错误以空/哨兵返回；
//! - 线程安全：引擎全局单例（OnceLock）与 vault（RwLock）均为 Send+Sync，
//!   FFI 入口可多线程并发调用。
//!
//! 纯 Rust 使用（本仓库测试/示例）：直接用 rlib API（`engine::Sanitizer`、
//! `orchestrate::sanitize_content` 等），与 SiteClaw 迁移前代码同构。

pub mod engine;
pub mod entropy;
pub mod finding;
pub mod judge;
pub mod mask_vault;
pub mod onnx_ner;
pub mod orchestrate;
pub mod rules;
pub mod secret;
pub mod semantic;

#[cfg(test)]
mod llt_test;

pub use finding::{Finding, SanitizerError};
pub use judge::Verdict;
pub use semantic::{NoopAnalyzer, OnnxAnalyzer, SemanticPiiAnalyzer};

/// 组件内日志（stderr 直出；.so 形态无宿主日志框架可用，保持零依赖）
#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { eprintln!("[sanitizer] {}", format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => { eprintln!("[sanitizer][warn] {}", format_args!($($arg)*)) };
}

// ═════════════════════════════ FFI（C ABI，宿主集成面） ═════════════════════════════

use std::os::raw::c_int;

/// UTF-8 缓冲（指针 + 长度）。由本 crate 分配，宿主不得 free，须交还
/// [`sanitizer_free_buf`]；`sanitizer_unmask` 的缓冲在 free 时清零。
#[derive(Clone, Copy)]
#[repr(C)]
pub struct BufC {
    ptr: *mut u8,
    len: usize,
}

/// 单条检测发现（与 Rust 侧 [`Finding`] 同构）
#[repr(C)]
pub struct FindingC {
    pub category: BufC,
    pub rule_id: BufC,
    pub start: usize,
    pub end: usize,
    pub entropy: f32,
    pub score: f32,
    /// 0/1
    pub in_comment: u8,
}

/// 发现集合（`sanitizer_detect`/`sanitizer_analyze` 返回）
#[repr(C)]
pub struct FindingsC {
    pub items: *mut FindingC,
    pub len: usize,
    /// 仅 analyze：判定为 Mock 豁免的条数
    pub mocked: u32,
}

/// 编排结果（`sanitizer_sanitize` 返回）
#[repr(C)]
pub struct OutcomeC {
    pub masked: BufC,
    pub detected: u32,
    pub mocked: u32,
    pub masked_count: u32,
}

// ── 内部辅助 ────────────────────────────────────────────────────────────────

/// 安全切片：指针+长度 → &str（空/越界/非法 UTF-8 一律空串，FFI 入口不 panic）
///
/// # Safety
/// 调用方保证 `[ptr, ptr+len)` 可读；本函数内部已做 null/len 防御。
unsafe fn str_from_raw<'a>(ptr: *const u8, len: usize) -> &'a str {
    if ptr.is_null() || len == 0 {
        return "";
    }
    match std::str::from_utf8(std::slice::from_raw_parts(ptr, len)) {
        Ok(s) => s,
        Err(_) => "",
    }
}

/// 组件内 error 级日志
#[macro_export]
macro_rules! error_log {
    ($($arg:tt)*) => { eprintln!("[sanitizer][error] {}", format_args!($($arg)*)) };
}

/// String → 堆缓冲（供 BufC 返回）
fn into_buf(s: String) -> BufC {
    let mut v = s.into_bytes();
    // 精确容量：free_buf 按 len 重建 Vec 释放，shrink 防止 capacity > len
    // 的分配尾部永不归还（OCR 审计：缓慢泄漏）
    v.shrink_to_fit();
    let ptr = v.as_mut_ptr();
    let len = v.len();
    std::mem::forget(v);
    BufC { ptr, len }
}

fn free_buf_impl(buf: BufC, zero: bool) {
    if buf.ptr.is_null() || buf.len == 0 {
        return;
    }
    unsafe {
        if zero {
            for i in 0..buf.len {
                std::ptr::write_volatile(buf.ptr.add(i), 0);
            }
        }
        let v = Vec::from_raw_parts(buf.ptr, buf.len, buf.len);
        drop(v);
    }
}

/// Finding 列表 → FindingC 数组（FFI 结构 + 字符串缓冲）
fn findings_to_ffi(findings: &[Finding]) -> FindingsC {
    let items: Vec<FindingC> = findings
        .iter()
        .map(|f| FindingC {
            category: into_buf(f.category.clone()),
            rule_id: into_buf(f.rule_id.clone()),
            start: f.start,
            end: f.end,
            entropy: f.entropy,
            score: f.score,
            in_comment: f.in_comment as u8,
        })
        .collect();
    let mut items = items.into_boxed_slice();
    let ptr = items.as_mut_ptr();
    let len = items.len();
    std::mem::forget(items);
    FindingsC { items: ptr, len, mocked: 0 }
}

/// 归还 [`findings_to_ffi`] 的全部内存
fn free_findings_impl(f: FindingsC) {
    if f.items.is_null() {
        return;
    }
    unsafe {
        let slice = std::slice::from_raw_parts_mut(f.items, f.len);
        for item in slice.iter() {
            free_buf_impl(item.category, false);
            free_buf_impl(item.rule_id, false);
        }
        drop(Box::from_raw(slice as *mut [FindingC]));
    }
}

/// 空结果哨兵（panic/非法入参时的返回值，宿主侧 len==0 即无发现）
fn empty_findings() -> *mut FindingsC {
    Box::into_raw(Box::new(FindingsC { items: std::ptr::null_mut(), len: 0, mocked: 0 }))
}

// ── FFI 入口 ────────────────────────────────────────────────────────────────

/// 初始化：装载内置规则库 + 可选语义层模型。
///
/// - `model_dir` 为空（null/len=0）：按环境变量 `SANITIZER_NER_ONNX_DIR`（兼容
///   `SITECLAW_NER_ONNX_DIR`）与标准位置自动发现 ONNX 模型，缺失则语义层静默
///   降级（fail-open），返回 0；
/// - `model_dir` 非空：显式加载，失败返回 3（宿主降级链入口），规则库仍已就绪；
/// - 规则库装载失败（内嵌 JSON 损坏）返回 2；
/// - 非法入参返回 1。重复调用幂等（规则库为进程级单例）。
#[no_mangle]
pub extern "C" fn sanitizer_init(model_dir: *const u8, model_dir_len: usize) -> c_int {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine::Sanitizer::builtin(); // 内嵌规则库（损坏 panic 在内并被这里捕获不了——builtin 内部 panic）
        if model_dir.is_null() || model_dir_len == 0 {
            // 自动发现：加载失败静默降级（语义层缺席）
            let _ = semantic::semantic_analyzer();
            return 0;
        }
        let dir = unsafe { str_from_raw(model_dir, model_dir_len) };
        match semantic::OnnxAnalyzer::from_dir(std::path::Path::new(dir)) {
            Ok(analyzer) => {
                // 显式初始化必须接线语义槽位（否则模型加载后被丢弃，语义层仍走
                // 自动发现——无候选路径环境会静默缺席）
                semantic::set_semantic_analyzer(Some(std::sync::Arc::new(analyzer)));
                0
            }
            Err(_) => 3,
        }
    }));
    result.unwrap_or(2)
}

/// 基础特征层检测（判定前，无副作用）。返回发现集合（宿主用完须 free）。
#[no_mangle]
pub extern "C" fn sanitizer_detect(text: *const u8, text_len: usize) -> *mut FindingsC {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let text = unsafe { str_from_raw(text, text_len) };
        let findings = engine::Sanitizer::builtin().detect(text);
        Box::into_raw(Box::new(findings_to_ffi(&findings)))
    }))
    .unwrap_or_else(|_| empty_findings())
}

/// 完整分析（detect → 语义合并 → judge 三态），无掩码副作用。
/// 返回可掩码 findings + Mock 豁免数（宿主用完须 free）。
#[no_mangle]
pub extern "C" fn sanitizer_analyze(
    session: *const u8,
    session_len: usize,
    text: *const u8,
    text_len: usize,
) -> *mut FindingsC {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { str_from_raw(session, session_len) };
        let text = unsafe { str_from_raw(text, text_len) };
        match orchestrate::analyze_content(session, text) {
            Ok((findings, mocked)) => {
                let mut ffi = findings_to_ffi(&findings);
                ffi.mocked = mocked as u32;
                Box::into_raw(Box::new(ffi))
            }
            Err(_) => empty_findings(),
        }
    }))
    .unwrap_or_else(|_| empty_findings())
}

/// 编排主链：detect → judge → mask → 原位重写。返回掩码后文本与计数。
#[no_mangle]
pub extern "C" fn sanitizer_sanitize(
    session: *const u8,
    session_len: usize,
    text: *const u8,
    text_len: usize,
) -> *mut OutcomeC {
    let empty = || {
        Box::into_raw(Box::new(OutcomeC {
            masked: into_buf(String::new()),
            detected: 0,
            mocked: 0,
            masked_count: 0,
        }))
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { str_from_raw(session, session_len) };
        let text = unsafe { str_from_raw(text, text_len) };
        match orchestrate::sanitize_content(session, text) {
            Ok(out) => Box::into_raw(Box::new(OutcomeC {
                masked: into_buf(out.masked),
                detected: out.detected as u32,
                mocked: out.mocked as u32,
                masked_count: out.masked_count as u32,
            })),
            Err(_) => empty(),
        }
    }))
    .unwrap_or_else(|_| empty())
}

/// 掩码：值 → 占位符（幂等：同 (会话,类别,值) 同占位符）。返回占位符字符串。
#[no_mangle]
pub extern "C" fn sanitizer_mask(
    session: *const u8,
    session_len: usize,
    category: *const u8,
    category_len: usize,
    value: *const u8,
    value_len: usize,
) -> *mut BufC {
    let empty = || Box::into_raw(Box::new(into_buf(String::new())));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { str_from_raw(session, session_len) };
        let category = unsafe { str_from_raw(category, category_len) };
        let value = unsafe { str_from_raw(value, value_len) };
        let token = mask_vault::global_mask_vault()
            .mask(session, category, secret::SecretString::new(value.to_string()));
        Box::into_raw(Box::new(into_buf(token)))
    }))
    .unwrap_or_else(|_| empty())
}

/// 还原：占位符 → 原值（宿主必须已完成用户审批）。未命中/异常返回空缓冲。
/// **返回缓冲含明文**，宿主用完（拷入 SecretString 后）必须交还
/// [`sanitizer_free_buf`]——free 时 volatile 清零。
#[no_mangle]
pub extern "C" fn sanitizer_unmask(
    session: *const u8,
    session_len: usize,
    token: *const u8,
    token_len: usize,
) -> *mut BufC {
    let empty = || Box::into_raw(Box::new(into_buf(String::new())));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { str_from_raw(session, session_len) };
        let token = unsafe { str_from_raw(token, token_len) };
        let plain = mask_vault::global_mask_vault()
            .unmask(session, token)
            .map(|s| s.expose_str().to_string())
            .unwrap_or_default();
        Box::into_raw(Box::new(into_buf(plain)))
    }))
    .unwrap_or_else(|_| empty())
}

/// 审计计数：vault 当前持有的占位符总数（只暴露数量，不含明文/对应关系）。
#[no_mangle]
pub extern "C" fn sanitizer_stats() -> usize {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        mask_vault::global_mask_vault().stats().tokens
    }))
    .unwrap_or(0)
}

/// 清理会话掩码映射（挂宿主 on_session_end 生命周期钩子）。
#[no_mangle]
pub extern "C" fn sanitizer_clear_session(session: *const u8, session_len: usize) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { str_from_raw(session, session_len) };
        mask_vault::global_mask_vault().clear_session(session);
    }));
}

/// 归还 [`BufC`]（`sanitizer_unmask` 的缓冲 free 时 volatile 清零）。
///
/// # Safety
/// `buf` 必须是本 crate FFI 返回且未归还过的指针。
#[no_mangle]
pub unsafe extern "C" fn sanitizer_free_buf(buf: BufC) {
    // unmask 的明文缓冲清零后释放；其余缓冲 zero 无害
    free_buf_impl(buf, true);
}

/// 归还 [`FindingsC`]。
///
/// # Safety
/// `f` 必须是本 crate FFI 返回且未归还过的指针。
#[no_mangle]
pub unsafe extern "C" fn sanitizer_free_findings(f: FindingsC) {
    free_findings_impl(f);
}

/// 归还 [`OutcomeC`]。
///
/// # Safety
/// `o` 必须是本 crate FFI 返回且未归还过的指针。
#[no_mangle]
pub unsafe extern "C" fn sanitizer_free_outcome(o: OutcomeC) {
    free_buf_impl(o.masked, true);
}
