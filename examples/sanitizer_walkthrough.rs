//! sanitizer_walkthrough —— 三层脱敏技术细节走查（文档配套实例，独立仓库版）
//!
//! 用六组典型输入驱动真实管道（detect → judge → mask → vault），打印每一层的
//! 中间产物与最终输出；《三层脱敏-技术细节与实例走查》文档的数字全部来自本程序。
//! 本仓库版与 SiteClaw 集成版输出完全一致（同一套 rlib API）。
//!
//! 运行：cargo run -p sanitizer --example sanitizer_walkthrough
//! （语义层自动发现 ONNX 模型目录；缺模型时语义层静默降级，基础层示例不受影响）

use sanitizer::engine::Sanitizer;
use sanitizer::mask_vault::global_mask_vault;
use sanitizer::orchestrate::{sanitize_content, SanitizeOutcome};
use sanitizer::secret::SecretString;

const SESSION: &str = "walkthrough";

fn show(title: &str, content: &str) {
    println!("\n=== 案例：{title} ===");
    println!("--- 输入 ---");
    println!("{content}");
    // ① 检测层原始发现（判定前，判定器未消费）
    let findings = Sanitizer::builtin().detect(content);
    println!("--- detect() 原始发现（判定前）: {} 条 ---", findings.len());
    for f in &findings {
        println!(
            "  [{:>18}] category={:<14} value={:?} score={:.1} entropy={:.2} in_comment={}",
            f.rule_id,
            f.category,
            f.slice(content),
            f.score,
            f.entropy,
            f.in_comment
        );
    }
    // ② 完整编排（detect → merge_semantic → judge → mask）
    let outcome = sanitize_content(SESSION, content).expect("sanitize");
    print_outcome(&outcome);
}

fn print_outcome(outcome: &SanitizeOutcome) {
    println!("--- sanitize_content() 输出（判定+掩码后）---");
    println!("{}", outcome.masked);
    println!(
        "  统计: 可掩码检出 {} / 实际掩码 {} / Mock 豁免 {}",
        outcome.detected, outcome.masked_count, outcome.mocked
    );
}

fn main() {
    // ── 案例 1：真实凭证落盘（挂载点 A 语义，fail-closed 主防线）──────────
    show(
        "真实凭证代码段（基础层强前缀类）",
        r#"# aws_credentials.py
aws_access_key_id = "AKIAIOSFODNN7REALXRQ"
aws_secret_key = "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"
github_token = "ghp_4tC9x8WqLbN2mKvR7yJdXeFhUgTaZsPwQr9X""#,
    );

    // ── 案例 2：Mock/模板豁免（判定器三态输出之一）──────────────────────
    show(
        "Mock 与模板占位（判定器豁免）",
        r#"password = "test123"
api_key = "your_api_key_here"
db_url = "postgres://user:password@localhost/db""#,
    );

    // ── 案例 3：注释豁免的边界（强前缀类注释不豁免）─────────────────────
    show(
        "注释中的敏感值：弱类别豁免 vs 强前缀不豁免",
        r#"# password = "test123" ← 弱类别+注释：示例代码，豁免
# GITHUB_TOKEN=ghp_4tC9x8WqLbN2mKvR7yJdXeFhUgTaZsPwQr9X ← 强前缀：真实泄漏载体，掩码"#,
    );

    // ── 案例 4：中文 PII（基础层正则 + 语义层 ONNX NER 协同）────────────
    show(
        "中文 PII（语义层 + CN 正则）",
        "客户张主任的电话是13812345678，住在广东省深圳市南山区科技园路88号A座1201室，就职于星河科技有限公司。",
    );

    // ── 案例 5：误报剪枝（四大误报族中的三类）───────────────────────────
    show(
        "误报族剪枝（UUID / 连续序列 / git 摘要）",
        r#"request_id = "550e8400-e29b-41d4-a716-446655440000"
alphabet = "abcdefghijklmnopqrstuvwxyz"
last_commit = "3f2a9c1b7d4e8f6a5b0c9d8e7f6a5b4c3d2e1f0a""#,
    );

    // ── 案例 6：MaskVault 幂等 / 审批还原 / 会话清理 ─────────────────────
    println!("\n=== 案例：MaskVault 幂等/还原/清理 ===");
    let value = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYQr9XuT2LmN"; // 与案例 1 的 aws_secret_key 同值
    let token_a = global_mask_vault().mask(
        SESSION, "CLOUD_CRED", SecretString::new(value.to_string()),
    );
    let token_b = global_mask_vault().mask(
        SESSION, "CLOUD_CRED", SecretString::new(value.to_string()),
    );
    println!("文件1 掩码 → {token_a}");
    println!("文件2 同值掩码 → {token_b}   ← 幂等：同 (会话,类别,值) 同占位符");
    println!("vault stats: {} tokens", global_mask_vault().stats().tokens);
    let restored = global_mask_vault()
        .unmask(SESSION, &token_a)
        .map(|s| s.expose_str().to_string());
    println!("审批还原 unmask → {restored:?}   ← 仅 SecApproval 批准后调用");
    global_mask_vault().clear_session(SESSION);
    let after = global_mask_vault().unmask(SESSION, &token_a);
    println!(
        "clear_session 后 unmask → {:?}，stats: {} tokens   ← 会话结束钩子清理，SecretString Drop 清零",
        after.is_none(),
        global_mask_vault().stats().tokens
    );
}
