# Evidence-Driven Program Analysis

当前交付覆盖 A1 审计、E1 四组局部模型对照，以及 E2/E3/CWE 的独立离线原型。详细边界、失败和决策见阶段报告。

- [阶段报告](FINAL_REPORT.md)
- [A1 基线审计](01_baseline_audit.md)
- [E1 真实结果与费用](02_evidence_diagnosis.md)
- [E2 按需检索](03_on_demand_retrieval.md)
- [E3 缓存与 Token](04_token_optimization.md)
- [CWE 语义诊断](05_cwe_semantics.md)

E1 新增 4 次请求，成功实报 56,227 Token。D 首次超时另有 20,119 Token 预留待核账，实报加预留为 76,346。C/D 各一条条件候选通过原 A1 源码与协议校验。每臂只有一次成功响应，完整样本检测收益未测。

455 条离线查询的受控重复实验在缓存开关下输出完全一致，执行次数 910→455。Active Package 的本地尺寸差尚未进行模型质量验证。框架/模板真实消费绑定仍未实现。

实验目录为 `/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/a1-evidence-driven-20261110.xbWYWZ`。服务商原始响应、账本、完整查询缓存和源码/依赖探针都保留在该环境。本地保留请求、响应、账本和查询结果的可核对副本，缓存文件留在实验室。

本地当前交付使用 `delivery-final.sha256`，实验室全部产物使用 `research-final.sha256`。旧 `delivery.sha256` 记录的是最初审计与待审批报告阶段的清单，报告更新后以最终清单为准。原 A1 的历史清单另行只读核验。
