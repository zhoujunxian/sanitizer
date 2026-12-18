# sanitizer —— SiteClaw 三层敏感信息脱敏组件

从 SiteClaw 仓库迁出的敏感信息脱敏技术代码（基础特征层 / 语义理解层 / 上下文判定 / 动态掩码），
独立仓库维护，编译为 `libsanitizer.so`（cdylib），宿主经 C ABI FFI 集成。

## 模块

| 模块 | 职责 |
|---|---|
| `engine` | 漏斗检测：关键词预过滤(Aho-Corasick) → 正则捕获 → 熵 → allowlist → FP 剪枝 → 交集让位（228 条规则内嵌） |
| `judge` | 上下文判定器：五维证据 → Real/Mock/Uncertain 三态 |
| `semantic` + `onnx_ner` | 语义层：自训中文 NER，ONNX 进程内推理（tokenizers + tract，零 Python） |
| `mask_vault` | 动态掩码：会话级占位符 `<REDACTED_{CATEGORY}_{N}>`，幂等/审批还原/SecretString 清零 |
| `orchestrate` | 编排：detect → merge → judge → mask → 原位重写 |
| `lib.rs` 下半 | FFI（C ABI）：`sanitizer_init/detect/analyze/sanitize/mask/unmask/clear_session/free_*` |

## 构建

```bash
cargo build --release          # 产物 target/release/libsanitizer.so
cargo test                     # 行为测试（llt_tl_sanitizer_*，含 ONNX live 用例）
cargo run -p sanitizer --example sanitizer_walkthrough   # 技术细节走查示例
```

## 宿主集成（SiteClaw 为参考实现）

- 链接：`build.rs` `cargo:rustc-link-lib=dylib=sanitizer` + `-L` 指向本仓库 `target/release`
  （可用环境变量 `SANITIZER_SO_DIR` 覆盖）；
- 语义层模型目录：环境变量 `SANITIZER_NER_ONNX_DIR`（兼容 `SITECLAW_NER_ONNX_DIR`），
  缺省自动发现，缺失时语义层静默降级（fail-open），基础层凭证检测不受影响；
- FFI 约定见 `src/lib.rs` 头注释：UTF-8 指针+长度对、返回结构用 `sanitizer_free_*` 归还、
  `unmask` 明文缓冲 free 时 volatile 清零、全部入口 catch_unwind、可多线程并发。

## 设计溯源

《SiteClaw-脱敏整体方案-实施决策稿》§3/§5/§6；《三层脱敏-技术细节与实例走查》（示例输出全部来自
本仓库 walkthrough 实例）；评测口径 `benchmark/results/comparison.md`（v4 2315 样本三形态横向）。
