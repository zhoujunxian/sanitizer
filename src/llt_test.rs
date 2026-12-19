//! sanitizer 行为测试（LLT，命名遵循 TestSpec：llt_tl_sanitizer_*）
//!
//! 自 SiteClaw tool/src/sanitizer/sanitizer_test.rs 迁移：覆盖熵计算 / 漏斗检出
//! / 误报剪枝 / 判定三态 / 编排全链路 / 降级链 / ONNX live。宿主侧（SiteClaw）
//! 另有 FFI 集成测试与挂载点端到端用例（012/013），不在本仓库范围。

use crate::engine::Sanitizer;
use crate::entropy::{is_sequential_string, looks_like_uuid, shannon_entropy};
use crate::finding::CAT_CN_PII;
use crate::finding::CAT_GENERIC_SECRET;
use crate::judge::{judge, Verdict};
use crate::orchestrate::sanitize_content;
use crate::semantic::{OnnxAnalyzer, SemanticPiiAnalyzer};

/// 用例号：llt_tl_sanitizer_entropy_001_functional_p1
/// 测试点：香农熵基线——空串 0；单字符重复 0；均匀分布逼近 log2(n)
#[test]
fn llt_tl_sanitizer_entropy_001_functional_p1() {
    assert_eq!(shannon_entropy(""), 0.0);
    assert_eq!(shannon_entropy("aaaaaaaa"), 0.0);
    // 4 字符各 1/4：H = 2.0
    assert!((shannon_entropy("abcd") - 2.0).abs() < 1e-9);
    // 高熵随机串
    assert!(shannon_entropy("wJalrXUtnFEMI/K7MDENG") > 4.0);
}

/// 用例号：llt_tl_sanitizer_fp_prune_002_functional_p1
/// 测试点：误报族剪枝函数——UUID/连续序列识别
#[test]
fn llt_tl_sanitizer_fp_prune_002_functional_p1() {
    assert!(looks_like_uuid("550e8400-e29b-41d4-a716-446655440000"));
    assert!(!looks_like_uuid("not-a-uuid"));
    assert!(is_sequential_string("abcdefgh"));
    assert!(is_sequential_string("0123456789"));
    assert!(!is_sequential_string("AKIAIOSFODNN"));
}

/// 用例号：llt_tl_sanitizer_detect_aws_003_functional_p1
/// 测试点：强前缀规则——AWS Access Key 检出，类别/分数/熵正确；
/// EXAMPLE 尾缀由规则自带 allowlist 在检测层豁免（gitleaks 上游语义）
#[test]
fn llt_tl_sanitizer_detect_aws_003_functional_p1() {
    // ① 非 EXAMPLE 尾缀的真实形态 key：检出
    let content = "aws_key = AKIASXF7T3V7NCQD2GOB";
    let findings = Sanitizer::builtin().detect(content);
    let aws: Vec<_> = findings.iter().filter(|f| f.rule_id.contains("aws")).collect();
    assert!(!aws.is_empty(), "AWS key 应检出: {:?}", findings.iter().map(|f| f.rule_id.clone()).collect::<Vec<_>>());
    let f = aws[0];
    assert_eq!(f.category, "CLOUD_CRED");
    assert_eq!(&content[f.start..f.end], "AKIASXF7T3V7NCQD2GOB");
    // ② EXAMPLE 尾缀（官方文档样例）：规则 allowlist 在检测层豁免
    let content2 = "aws_key = AKIAIOSFODNN7EXAMPLE";
    assert!(
        Sanitizer::builtin().detect(content2).is_empty(),
        "EXAMPLE 尾缀应被规则 allowlist 豁免"
    );
}

/// 用例号：llt_tl_sanitizer_detect_cn_004_functional_p1
/// 测试点：中国场景规则——手机号/身份证检出
#[test]
fn llt_tl_sanitizer_detect_cn_004_functional_p1() {
    let content = "手机号13812345678，身份证11010119900307857X";
    let findings = Sanitizer::builtin().detect(content);
    let cn: Vec<_> = findings.iter().filter(|f| f.category == CAT_CN_PII).collect();
    assert!(cn.iter().any(|f| &content[f.start..f.end] == "13812345678"), "手机号应检出");
    assert!(cn.iter().any(|f| &content[f.start..f.end] == "11010119900307857X"), "身份证应检出");
}

/// 用例号：llt_tl_sanitizer_detect_dburl_jwt_005_functional_p1
/// 测试点：DB 连接串与 JWT 检出
#[test]
fn llt_tl_sanitizer_detect_dburl_jwt_005_functional_p1() {
    let content = "db=postgres://admin:S3cretPass@10.0.0.7:5432/prod";
    let findings = Sanitizer::builtin().detect(content);
    assert!(findings.iter().any(|f| f.category == "DB_URL"), "连接串应检出");
    let jwt_text = "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let findings2 = Sanitizer::builtin().detect(jwt_text);
    assert!(findings2.iter().any(|f| f.category == "AUTH_TOKEN"), "JWT 应检出");
}

/// 用例号：llt_tl_sanitizer_judge_mock_006_functional_p1
/// 测试点：判定三态——test123 值判 Mock；P@ssw0rd!Real 判 Real（决策稿例）
#[test]
fn llt_tl_sanitizer_judge_mock_006_functional_p1() {
    let content = "password = \"test123\"";
    let findings = Sanitizer::builtin().detect(content);
    let kv: Vec<_> = findings.iter().filter(|f| f.category == CAT_GENERIC_SECRET).collect();
    assert!(!kv.is_empty(), "赋值模式应检出");
    assert_eq!(judge(content, kv[0]), Verdict::Mock, "test123 应判 Mock");

    let content2 = "password = \"P@ssw0rd!Real\"";
    let findings2 = Sanitizer::builtin().detect(content2);
    let kv2: Vec<_> = findings2.iter().filter(|f| f.category == CAT_GENERIC_SECRET).collect();
    assert!(!kv2.is_empty(), "真实密码赋值应检出");
    assert_eq!(judge(content2, kv2[0]), Verdict::Real, "强密码应判 Real");
}

/// 用例号：llt_tl_sanitizer_judge_comment_007_functional_p1
/// 测试点：注释豁免——注释中的 generic 值 Mock；注释中的强前缀凭证 Real
#[test]
fn llt_tl_sanitizer_judge_comment_007_functional_p1() {
    let code = "// 示例: password = \"MyS3cretPassw0rd\"\nlet db_password = \"P@ssw0rd!Real123\";";
    let findings = Sanitizer::builtin().detect(code);
    let comment_hit = findings.iter().find(|f| f.in_comment);
    assert!(comment_hit.is_some(), "注释内命中应标记 in_comment");
    if let Some(f) = comment_hit {
        assert_eq!(judge(code, f), Verdict::Mock, "注释内弱类别应豁免");
    }
    let real_hit = findings.iter().find(|f| !f.in_comment);
    assert!(real_hit.is_some(), "正文命中应存在");
}

/// 用例号：llt_tl_sanitizer_judge_indirect_008_functional_p1
/// 测试点：间接引用豁免——secret = get_secret_key() 不是字面量泄漏
#[test]
fn llt_tl_sanitizer_judge_indirect_008_functional_p1() {
    let code = "api_key = get_secret_key()";
    let findings = Sanitizer::builtin().detect(code);
    let kv: Vec<_> = findings.iter().filter(|f| f.category == CAT_GENERIC_SECRET).collect();
    for f in kv {
        assert_eq!(judge(code, f), Verdict::Mock, "间接引用应豁免");
    }
}

/// 用例号：llt_tl_sanitizer_flow_009_functional_p1
/// 测试点：编排全链路——detect→judge→mask→落盘文本无明文→vault 还原一致
#[test]
fn llt_tl_sanitizer_flow_009_functional_p1() {
    let content = "配置生成：aws_key=AKIAIOSFODNN7EXAMPLE，phone=13812345678";
    let outcome = sanitize_content("sess-flow-009", content).expect("编排应成功");
    // AWS key（EXAMPLE 尾缀=官方样例）由规则 allowlist 在检测层豁免；手机号掩码
    assert_eq!(outcome.detected, 1, "仅手机号进判定器: {:?}", outcome);
    assert_eq!(outcome.masked_count, 1, "手机号应掩码: {:?}", outcome);
    assert!(!outcome.masked.contains("13812345678"), "手机号明文不得残留");
    assert!(outcome.masked.contains("<REDACTED_"), "应含占位符");
    // 掩码后文本长度变化说明发生了原位替换
    assert_ne!(outcome.masked, content);
}

/// 用例号：llt_tl_sanitizer_flow_clean_010_functional_p1
/// 测试点：无敏感内容 → 原样返回（零命中零开销路径）
#[test]
fn llt_tl_sanitizer_flow_clean_010_functional_p1() {
    let content = "普通文本，无任何敏感信息。只是描述业务逻辑的段落。";
    let outcome = sanitize_content("sess-010", content).expect("编排应成功");
    assert_eq!(outcome.masked, content);
    assert_eq!(outcome.masked_count, 0);
}

/// 用例号：llt_tl_sanitizer_degrade_011_error_p2
/// 测试点：降级链——Noop 语义永不失败；不存在模型目录的 OnnxAnalyzer 构造报错
/// （fail-open 语义由宿主侧 sanitize_for_context 兜底：warn+原文透传）
#[test]
fn llt_tl_sanitizer_degrade_011_error_p2() {
    use crate::semantic::{NoopAnalyzer, SemanticPiiAnalyzer};
    let noop = NoopAnalyzer;
    assert!(noop.analyze("任意文本").is_ok(), "Noop 永不失败");
    let missing = OnnxAnalyzer::from_dir(std::path::Path::new("/no/such/dir"));
    assert!(missing.is_err(), "模型目录不存在应返回 Err（降级链入口）");
}

/// 用例号：llt_tl_sanitizer_onnx_live_014_functional_p2
/// 测试点：语义层真实联调——自训 ONNX NER 检出 + 全链路掩码（方案二形态）
/// 运行条件：本机存在 ner-training ONNX 模型（候选路径自动发现）
#[test]
fn llt_tl_sanitizer_onnx_live_014_functional_p2() {
    let ner = OnnxAnalyzer::from_dir(std::path::Path::new(
        "/root/Workspace/Output_Guard_Technology_Project/ner-training/models/zh-ner-finetuned-onnx",
    ))
    .expect("ONNX 模型应可用");
    // ① 自训模型直连：中文 NER 检出
    let findings = ner
        .analyze("客户张伟在腾讯公司工作，email john@example.com")
        .expect("推理应成功");
    assert!(findings.iter().any(|f| f.category == "PERSON"), "中文人名应检出");
    assert!(findings.iter().any(|f| f.category == "ORGANIZATION"), "组织应检出");

    // ② 全链路：注入全局槽位后，sanitize_content 消费 NER findings 掩码
    crate::semantic::set_semantic_analyzer(Some(std::sync::Arc::new(
        OnnxAnalyzer::from_dir(std::path::Path::new(
            "/root/Workspace/Output_Guard_Technology_Project/ner-training/models/zh-ner-finetuned-onnx",
        ))
        .expect("ONNX 模型应可用"),
    )));
    let masked = sanitize_content(
        "sess-live-014",
        "客户张伟在腾讯公司工作，email john@example.com",
    )
    .expect("编排应成功");
    crate::semantic::set_semantic_analyzer(None); // 还原全局槽位
    assert!(masked.masked.contains("<REDACTED_"), "PII 应被掩码: {}", masked.masked);
    assert!(!masked.masked.contains("john@example.com"), "邮箱明文不得残留: {}", masked.masked);
}

/// 用例号：llt_tl_sanitizer_judge_indirect_016_functional_p1
/// 测试点：E3 括号截断兜底——非引号蛇形标识符 + 紧随 `(` → Mock（load_config 类）；
/// 对照：引号内字面量 + 括号注释不豁免（Real）；大写密钥形态 + 括号注释不豁免
#[test]
fn llt_tl_sanitizer_judge_indirect_016_functional_p1() {
    // ① 括号截断兜底：捕获值 `load_config`（`(` 被字符集截断）→ 兜底判 Mock
    let code = "secret = load_config()";
    let findings = Sanitizer::builtin().detect(code);
    let kv: Vec<_> = findings.iter().filter(|f| f.category == CAT_GENERIC_SECRET).collect();
    assert!(!kv.is_empty(), "赋值模式应检出");
    for f in kv {
        assert_eq!(judge(code, f), Verdict::Mock, "函数调用引用应豁免（括号截断兜底）");
    }
    // ② 对照：引号字面量 + 括号注释 → Real（引号内是字面量，不做调用推断）
    let code2 = "token = \"eyJhbGciOiJIUzI1NiJ9\" (JWT used by service)";
    let findings2 = Sanitizer::builtin().detect(code2);
    let kv2: Vec<_> = findings2.iter().filter(|f| f.category == CAT_GENERIC_SECRET).collect();
    assert!(!kv2.is_empty(), "JWT 字面量应检出");
    for f in kv2 {
        assert_eq!(judge(code2, f), Verdict::Real, "引号字面量不得被调用推断豁免");
    }
    // ③ 对照：大写密钥形态（INI 无引号）+ 括号注释 → Real（蛇形约束不命中）
    let code3 = "aws_key = AKIASXF7T3V7NCQD2GOB (production)";
    let findings3 = Sanitizer::builtin().detect(code3);
    assert!(
        findings3.iter().any(|f| f.category == "CLOUD_CRED"),
        "INI 无引号密钥应检出: {:?}",
        findings3.iter().map(|f| f.rule_id.clone()).collect::<Vec<_>>()
    );
}

/// 用例号：llt_tl_sanitizer_judge_indirect_017_functional_p1
/// 测试点：E3 引号守卫——引号内 get_ 前缀真值不得被调用推断豁免（对抗实证修复）；
/// 无引号变量引用照常豁免
#[test]
fn llt_tl_sanitizer_judge_indirect_017_functional_p1() {
    // ① 引号内真值：get_ 前缀不豁免 → Real 掩码
    let code = "api_key = \"get_secret999\"";
    let findings = Sanitizer::builtin().detect(code);
    let kv: Vec<_> = findings.iter().filter(|f| f.category == CAT_GENERIC_SECRET).collect();
    assert!(!kv.is_empty(), "引号字面量应检出");
    for f in kv {
        // 引号守卫生效：不再被 E3 误豁免。值熵 ~2.8 < 3.0 → E2 弱 → 单弱 →
        // Uncertain（fail-closed 仍掩码，安全结果与 Real 等价）
        let v = judge(code, f);
        assert!(matches!(v, Verdict::Real | Verdict::Uncertain), "引号内 get_ 真值不得豁免（引号守卫），实际 {:?}", v);
        assert_ne!(v, Verdict::Mock, "引号内 get_ 真值绝不得豁免");
    }
    // ② 无引号变量引用：照常豁免
    let code2 = "api_key = get_secret999";
    let findings2 = Sanitizer::builtin().detect(code2);
    let kv2: Vec<_> = findings2.iter().filter(|f| f.category == CAT_GENERIC_SECRET).collect();
    for f in kv2 {
        assert_eq!(judge(code2, f), Verdict::Mock, "无引号引用应豁免");
    }
}

/// 用例号：llt_tl_sanitizer_judge_matrix_018_functional_p1
/// 测试点：判定阶梯组合矩阵——弱类别（GENERIC_SECRET/CN_PII）在
/// 注释×mock词×E1×E2 关键组合下的裁决真值表（审计补测）
#[test]
fn llt_tl_sanitizer_judge_matrix_018_functional_p1() {
    // (输入, 预期) —— 每行注释标注命中的分支
    let cases: Vec<(&str, Verdict)> = vec![
        // 分支 e：全强证据 → Real（值 ≥7 字符过 {7,128} 下限，熵 3.3 > 3.0）
        ("api_key = \"Zk9mP2qR7v\"", Verdict::Real),          // E1✗ E2✗
        ("api_key = \"P@ssw0rd!2024\"", Verdict::Real),        // 特殊字符高熵
        // 分支 d：E2 单弱（熵 2.81 < 3.0）→ Uncertain
        ("api_key = \"abc1234\"", Verdict::Uncertain),
        // 分支 d：E1 单弱（标识符含 test）→ Uncertain
        ("test_api_key = \"Zk9mP2qR7v\"", Verdict::Uncertain),
        // 分支 c：E1+E2 双弱 → Mock
        ("test_api_key = \"abc1234\"", Verdict::Mock),
        // 分支 a：值内显式 mock 词（优先于 E1/E2）→ Mock
        ("api_key = \"test1234\"", Verdict::Mock),
        // 分支 b：注释上下文 → Mock（弱类别）
        ("# api_key = \"Zk9mP2qR7v\"", Verdict::Mock),
        // 分支 a 优先于 b：注释 + mock 词 → Mock
        ("# api_key = \"test1234\"", Verdict::Mock),
        // CN_PII 同阶梯：注释中手机号 → Mock
        ("# phone 13812345678", Verdict::Mock),
        // CN_PII 非注释 → Uncertain（11 位重复数字熵 2.91 < 3.0 → E2 弱 →
        // 单弱证据；fail-closed 仍掩码，安全结果不变）
        ("phone 13812345678", Verdict::Uncertain),
        // 强前缀：注释不豁免 → Real（阶梯分支 3 在 b 之前）
        ("# ghp_4tC9x8WqLbN2mKvR7yJdXeFhUgTaZsPwQr9X", Verdict::Real),
    ];
    for (code, expect) in cases {
        let findings = Sanitizer::builtin().detect(code);
        assert!(!findings.is_empty(), "应检出: {code}");
        let v = judge(code, &findings[0]);
        assert_eq!(v, expect, "组合矩阵失配: {code}");
    }
}
