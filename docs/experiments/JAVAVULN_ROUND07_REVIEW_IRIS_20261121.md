# JavaVuln Round07：补丁复审、分层验收与原始 IRIS

日期：2026-11-21。模型：OpenLux `gpt-6-luna`，`medium`。

## 结果与有效范围

**本轮双项目验收未通过。** 706 项无模型回归和 HTTP 正负例验收通过，随后真实重跑 Curekit 与 Perfecto。两例均因预算预留停止，冻结状态为 `CLOSED_BOUNDED_PARTIAL`。以下 IRIS 仅是冻结产物的诊断评分，不能作为完整主实验的准确率，也不能据此推断源码安全。

| 项目 | 物理请求 | Prompt Token | Completion Token | 总 Token | 正式候选/原始复核 | 未完成任务 | 停止原因 |
|---|---:|---:|---:|---:|---:|---:|---|
| Curekit | 12 | 233,560 | 32,621 | 266,181 | 0 / 0 | 2 | VERIFICATION_RESERVE |
| Perfecto | 4 | 234,365 | 12,815 | 247,180 | 0 / 0 | 7 | VERIFICATION_RESERVE |
| 合计 | 16 | 467,925 | 45,436 | 513,361 | 0 / 0 | 9 | — |

两例当前未结算请求均为 0，`RUN_RESULT.error` 均为 null；工具级无效请求/截断另见后文。数据库核心哈希未改变。`VERIFICATION_RESERVE` 是剩余预算与下一请求估计/预留不匹配导致的停止，不代表已完成全部源码调查；没有增加预算或强制继续调用。

| 原始 IRIS（全部保留输出） | 路径 | TP 路径 | 方法命中 | F1 |
|---|---:|---:|---:|---:|
| Curekit | 0 | 0 | 0 | 0 |
| Perfecto | 0 | 0 | 0 | 0 |

- 诊断 AvgF1：**0**；方法命中：**0/2**；CWE 一致命中：**0/2**。
- AvgFDR：**N/A**。没有输出路径，不能把零分母写成 FDR=0 的性能结论。
- 原始 R2、Candidate Adapter、Verification 和 IRIS 均未放宽。两例都没有候选进入原始复核，不能说“Verification 拒绝了漏洞”。
- 两例都是此前用于诊断的开发项目，不是新的独立留出集。独立留出、小规模跨 CWE 和全量主实验尚未执行。

## 三项用户约束的实际核对

### Unknown 与 Curekit

未将所有 Unknown 移到适用条件。未分类的旧 Unknown 和未解决的结构化 CRITICAL gap 仍阻止准入；标记 RESOLVED 必须有说明和已交付的证据引用。条件转移必须逐项给出范围理由及引用，并保留在条件/不确定性中。

窄范围项目契约与外部版本契约分开处理；契约和实现必须绑定同一方法。契约线索不伪造攻击者、调用者或下游文件操作，也不绕过原始 Adapter。

**本轮 Curekit 的 9 条 Draft 记录全部是 `OBSERVATION_ONLY` / `OTHER`，没有 original_candidate 提案，也没有建立 CONTRACT_DEFECT_LEAD。** 不能将它们说成 9 条漏洞候选，或声称这次模型已恢复了契约缺陷检测能力。当前结果证明的是准入没有被放宽，而非检测能力已达标。

### Perfecto 的 Shell 执行链

真实 Discovery 明确提出 Shell 构造调查，随后三次 Reasoning 实际审查了 Unix 分支，而非只研究进程生命周期：

- `PerfectoBuildWrapper.java:129-149`：data-bound 构造参数及 `this.pcParameters = pcParameters`。
- `PerfectoBuildWrapper.java:310-312`：`setPcParameters` 赋值。
- `PerfectoBuildWrapper.java:166-167`：`pcParameters.trim()` 拼入 `bash -c` 命令，再调用 `Runtime.exec(cmdArgs)`。
- 模型区分了日志中的 API key 掩码与命令字符串保护，未把日志脱敏当成防注入。

可核验原始引用：`bsrc-66084154077d2c5c6578b34a`、`bsrc-b3899f57d47681aca4320127`、`bsrc-8b09ddc6434203f1fab89708`。具体响应及哈希在 `POST_FREEZE_DIAGNOSTICS.json`。

实际保留的关键缺口是配置权限/攻击者影响、上游约束及相关运行环境。它们没有被当成已证明事实。三条 Shell 调查槽中一条记录了语义审查响应，两条仍排队；Windows 分支和其余调查不能算完成。三个配置入口槽还记录了 `DEFERRED_NO_BRIDGED_OWNER`，该映射缺口未被伪造为成功。

Perfecto 的 3 条 Draft 记录同样都是观察，未形成正式候选。其三次 Reasoning 的实际 Prompt Token 分别为 **33,202、70,438、102,956**，上下文增长是本轮预算停止的重要诊断线索。

### 程序关系遍历及查询口径

完整修复副本继承并验证了 Round06 的显式语义关系遍历：AST 仅定位语义锚点，传播必须沿带来源的 DATA_DEPENDENCY、CALL、FIELD 等关系；按方向、深度、节点和边数限额记录截断及未映射端点。不能把 AST 邻接当成数据流证明。

但**不能宣称本轮真实模型已经验证了跨过程数据流能力**：

| 项目 | 运行时程序工具请求 | 组成 |
|---|---:|---|
| Curekit | 22 | 全为 dependency_contract：21 非空成功、1 无效请求 |
| Perfecto | 21 | 16 次 dependency_contract；5 次冻结关系/语义查找 |

Perfecto 五次查找为 PROCESS_EXECUTION_SEMANTICS、CONFIGURATION_FACTS、FIELD_READ_WRITE、ANNOTATION_AND_FRAMEWORK_FACTS、CONTROL_DEPENDENCY；其中两次为空、一次 PARTIAL。没有执行 INTERPROCEDURAL_DATAFLOW 请求，也没有新执行的运行时 CodeQL 查询。空结果和 PARTIAL 不作“关系不存在”的证明。

每例在模型启动前完成了 **48 个生产文件级原生通用查询**；这是静态准备成本，不能算作模型动态查询。分别核验 569 / 765 条 CodeQL 关系的逐文件来源绑定。跨方法遍历能力的证据来自无模型回归及原生静态收据，不冒充本轮模型的实际利用结果。

## 补丁复审与完成的检查

本地修改独立修复副本，再部署不可变快照；根目录原有 18 个已修改跟踪文件保持原状。

本轮较 Round06 的改动：

- `gap_queue.py`、`fact_guidance.py`、`phase2_plugin.py`：修复补查队列饥饿、请求覆盖和重复调度；将 Shell 效果详情传入实际 Reasoning/Investigator。
- `candidate_readiness.py`、`evidence_gap.py`：结构化关键缺口不能通过清空旧 Unknown 绕过。
- `contract_draft.py`、`candidate_draft.py`：同方法契约/实现绑定；无效防护字段失败关闭。
- `provider.py`：原生查询接收实际指定的源码窗口及深度。
- `reasoning_policy.py`：增强上下文在发送前一致设置，修复 SDK 发送前审计断言。
- `source_contracts.py`：列明原始 Verification 实际允许的源码 ID，补充文档不扩大引用集合。
- `investigation_contract.py`：显式支持 question/action 包装，保存原始结构，拒绝非字符串动作/操作名；不从自由文本猜查询、不消除 Unknown。
- 三个相应测试文件，以及独立运行入口、网络保护和实验脚本。

**最终无模型回归：706 passed，0 skipped，1 条既有 jsonschema 弃用警告。** 收据：`revisions/scheduler-review-706/tests/full-01.xml`。第 015 次真实响应的调度错误在旧版精确重现，在修复版零模型重放通过，Unknown 未改变。

原生 CodeQL 使用实验固定工具链执行查询并核对导出；两个完整源码快照都保留 build metadata/resources/tests。CPG/统一关系范围明确限定各 3 个生产 Java 文件，分别有 6 / 1 个测试 Java 仅作为上下文，不冒称全部 Java 已解析。

## 分层验收与全部成本

| 轮次 | 请求账本数 | 实报 Token | 结果 |
|---|---:|---:|---|
| HTTP reviewed-701 | 19 | 252,112 | 发送前上下文断言；失败保留 |
| HTTP transport-702 | 14 | 168,226 | 补充文档引用被原始复核拒收；失败保留 |
| HTTP citation-703 | 24 | 341,967 | 复核通过后遇到动作包装调度错误；失败保留 |
| HTTP scheduler-706 | 22 | 339,226 | 正、负例均通过 |
| 本轮双项目 | 16 | 513,361 | 双例部分运行，配对验收未通过 |
| 合计 | 95 | 1,614,892 | 包含历史失败，不隐藏成本 |

首轮 19 条账本启动中包含 1 条被本地发送前断言阻止的预留。该历史未结算项保留原状，另存证据审查；不假造响应、Token 或账单结论。货币费用未由 Provider 报告。

706 版 HTTP 正例为 15 次/242,542 Token，提交、保留、原始复核各 1；负例为 7 次/96,684 Token，保留 0。两例 CLOSED、未结算 0，并通过冻结后 Java 行为检查和独立源码防护检查。这些是合成 HTTP 校准，不是项目 IRIS 成绩。

双项目第一次准备在离线完整构建时因运行清单缺少授权标记停止，**真实请求 0**。依据本次明确授权修复绑定，在新目录 `pair-scheduler706-binding01` 启动；模型、预算、冻结代码、证据门槛未改，前后配置在 `MODEL_BINDING_REPAIR.json`。

每例上限始终为 28 请求、300,000 Token、128 工具、1,200 秒、8,192 输出 Token；未增加预算或切换模型/Provider。

## 网络事件与冻结审查

历史测试曾观察到 `57.150.192.193:443` 出站并停止测试。可能关联 tokenizer 下载，但没有足够证据追认具体归因。早期含完整 pom 的原生构建也曾尝试解析依赖；旧失败/不匹配数据库保留，不作为有效缓存复用。不能报告“整个历史过程零出站”。

当前运行：

- 启动前校验现有 tokenizer 缓存哈希并禁止下载回退。
- 离线 Python 禁网；真实模型进程仅允许固定 OpenLux API。
- 原生 CodeQL/Joern 构建或执行置于无外部路由的独立网络命名空间。
- 当前模型进程的保护日志无非允许目标/拒绝事件；最终审查验证全部模型返回身份为 gpt-6-luna。

先冻结两个检测器输出并校验哈希，再由独立进程读取评分标签。评分后没有重入检测器。原始 IRIS 文件 SHA256：

`9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404`

最终审查：`POST_FREEZE_ACCOUNTING_AND_HASH_AUDIT_PASS`，这是账本/哈希审查通过，不是双项目检测验收通过。

## 交付与接续

服务器根目录：
`/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/round07-reviewed-20261121`

实际双项目：`pair-scheduler706-binding01`；代码：`revisions/scheduler-review-706/repair`。

本地目录：`F:/ForGithub/java-vuln-research/.codex-transfer/round07-reviewed-20261121`。

- 完整修复代码：`scheduler-review-706.zip`，SHA256 `7d135047f89d2861cefcb6a660eedf9854f0a835ede7774bfcd8e71d13ca0cd8`。
- 复核证据：`ROUND07_REVIEW_EVIDENCE.zip`，4,400 个文件全部逐项校验通过；SHA256 `1d0f460c9e83a0fd069801c62a02754ec003f8597c46563d90dc011248294cc7`。
- 便于查看的结果：`evidence/pair-scheduler706-binding01/PAIR_RESULTS.json`、`POST_FREEZE_DIAGNOSTICS.json`、`evidence/FINAL_EXPERIMENT_AUDIT.json`。
- 原始数据库、完整历史和凭据留在实验环境；导出不包含 `.env` 和 private sampler。

**未完成操作：** Curekit 2 项、Perfecto 7 项调查；配置权限/保护证据和部分 Shell 槽；完整双例检测验收；独立留出与全量实验。

**下一项允许的有界工程任务：** 对冻结 payload 做无模型的上下文增长与重复证据投递重放，评估无损压缩和检索去重；保留关键 Unknown、原始候选/复核规则及预算。当前不扩大付费主实验，也不把本轮诊断分数写成完整性能数据。
