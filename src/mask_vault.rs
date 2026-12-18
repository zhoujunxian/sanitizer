//! MaskVault —— 动态掩码层的会话级占位符映射表
//!
//! 设计出处：《SiteClaw-脱敏整体方案-实施决策稿》§6（设计溯源：LLM Guard
//! Vault+Deanonymize 闭环形态 / OpenClaw Sentinel 出口还原语义 / Skyflow
//! ENTITY_UNIQUE_COUNTER 一致性编号与还原降级）。
//!
//! 职责：把检测层（sanitizer）产出的敏感值替换为 `<REDACTED_{CATEGORY}_{N}>`
//! 占位符，并在会话内维护"占位符 → 原值"的双向映射，支持：
//! - 幂等掩码：同 (会话, 类别, 原值) 多次出现返回同一占位符；
//! - 审批还原：`unmask` 供 SecApproval 批准后的还原通道（调用方负责鉴权）；
//! - 会话清理：`clear_session` 挂 runtime 的 on_session_end 生命周期钩子，
//!   清理时映射值经 [`SecretString`] Drop 逐字节 volatile 清零；
//! - 审计计数：`stats` 只暴露数量，不暴露明文。
//!
//! 内存安全：映射表 value 一律以 [`SecretString`] 持有（Drop 清零，含 spare
//! capacity）；forward 表只存 64 位去重哈希，不重复持有明文。
//!
//! 局限（与 secret.rs 同边界）：进程 core dump 场景不在防护范围；清理链
//! 不得因锁毒化 panic（参照 api_key.rs 的毒化容忍策略）。

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{OnceLock, RwLock};

use crate::secret::SecretString;

/// 占位符前缀，对齐 OpenClaw `<redacted>`/GCP surrogate 的"可解析类型标签"共识
const TOKEN_PREFIX: &str = "<REDACTED_";
const TOKEN_SUFFIX: char = '>';

/// 单 vault 的内部状态
#[derive(Default)]
struct Inner {
    /// 全局单调序号（占位符尾号），跨会话不复用
    seq: u64,
    /// forward：(会话, 类别, 值哈希) → 占位符。只存哈希不存明文。
    forward: HashMap<VaultKey, String>,
    /// backward：(会话, 占位符) → 原值（SecretString 持有，Drop 清零）
    backward: HashMap<(String, String), SecretString>,
}

/// forward 表键：会话 + 类别 + 值哈希（哈希仅为内部去重键，非安全边界）
#[derive(Hash, PartialEq, Eq)]
struct VaultKey {
    session: String,
    category: String,
    value_hash: u64,
}

/// 会话级占位符映射表（线程安全）
pub struct MaskVault {
    inner: RwLock<Inner>,
}

impl MaskVault {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(Inner::default()),
        }
    }

    /// 掩码：命中既有映射返回原占位符（幂等），否则分配新序号。
    ///
    /// `category` 为类别 slug（如 `AWS_KEY`/`CN_PII`），由检测层映射，vault 不感知
    /// 检测分类学。`plain` 被 move 接管：命中缓存时旧 SecretString 立即 Drop 清零。
    pub fn mask(&self, session_id: &str, category: &str, plain: SecretString) -> String {
        let mut hasher = DefaultHasher::new();
        plain.expose_str().hash(&mut hasher);
        let value_hash = hasher.finish();

        let mut inner = self.write_lock();
        // 幂等命中：返回既有占位符
        let key = VaultKey {
            session: session_id.to_string(),
            category: category.to_string(),
            value_hash,
        };
        if let Some(existing) = inner.forward.get(&key) {
            return existing.clone();
        }
        inner.seq += 1;
        let seq = inner.seq;
        let token = format!("{TOKEN_PREFIX}{category}_{seq}{TOKEN_SUFFIX}");
        inner.forward.insert(key, token.clone());
        inner.backward.insert(
            (session_id.to_string(), token.clone()),
            plain,
        );
        token
    }

    /// 还原：占位符 → 原值。**调用方必须已完成用户审批**（SecApproval 通道），
    /// vault 不做鉴权；未命中返回 None。
    pub fn unmask(&self, session_id: &str, token: &str) -> Option<SecretString> {
        let inner = self.read_lock();
        inner
            .backward
            .get(&(session_id.to_string(), token.to_string()))
            .map(|secret| SecretString::new(secret.expose_str().to_string()))
    }

    /// 清理单个会话（挂 on_session_end）。锁毒化时容忍——清理链不得 panic，
    /// 条目随毒化锁一并丢弃（参照 api_key.rs::clear_dynamic_keys 策略）。
    pub fn clear_session(&self, session_id: &str) {
        let mut inner = self.write_lock();
        inner.forward.retain(|k, _| k.session != session_id);
        inner
            .backward
            .retain(|(session, _), _| session != session_id);
    }

    /// 清空全部会话（deinit 清理链）
    pub fn clear_all(&self) {
        let mut inner = self.write_lock();
        *inner = Inner::default();
    }

    /// 审计计数（不含任何明文/占位符内容）
    pub fn stats(&self) -> VaultStats {
        let inner = self.read_lock();
        VaultStats {
            tokens: inner.backward.len(),
        }
    }

    fn read_lock(&self) -> std::sync::RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_lock(&self) -> std::sync::RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// 审计计数快照
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultStats {
    pub tokens: usize,
}

/// 进程级全局 vault 单例（供 tool/runtime/生命周期钩子跨 crate 使用）。
/// MaskVault 内部自带 RwLock，单例本身无外部可变状态。
pub fn global_mask_vault() -> &'static MaskVault {
    static GLOBAL: OnceLock<MaskVault> = OnceLock::new();
    GLOBAL.get_or_init(MaskVault::new)
}
