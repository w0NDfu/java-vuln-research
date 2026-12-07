# FastTrack A1 基线审计

审计对象是实验室冻结的十二例 A1，而非当前 Git 工作树里的实验开关。十二例是预选的 CodeQL 漏检开发样本。原 IRIS 参考评分结果为 10/12 检出、8/12 CWE 一致命中、AvgF1 0.552994、AvgFDR 0.565972。当前样本选择和规模不支持与 vEcho 的 120 例结果直接比较。

## 实际执行链

| 阶段 | 实际入口和职责 |
| --- | --- |
| 样本准备 | `validate.detect_locked` 校验源码，准备 CodeQL 图和原生报告，启动 `run_dag --benchmark-first --fasttrack A1`。`check_database` 检查数据库就绪状态及源码绑定。十二例 K 使用既有图和实际运行的 27 条安全查询，原生告警为 0。 [validate.py](../../reproduction/agentic_detection/validate.py#L352) |
| 运行入口 | `run_dag.main` 固定请求配置、工作区绑定和账本，A1 的提示词和 Benchmark 限额来自哈希固定的 r12 文件。`FastRun` 保留 r12 调度，构建独立 AST 符号视图，旧 ID 与 AST ID 通过声明位置绑定。 [run_dag.py](../../src/java_vuln_research/work1_agent/run_dag.py#L320) · [fasttrack.py](../../src/java_vuln_research/work1_agent/fasttrack.py#L74) |
| Discovery | r12 `record` 为各 CWE 计算 API、边界、输入和静态提示分，`inventory` 按四个 CWE 轮转选取最多 360 条供模型选择。`static-candidates.json` 另外保存完整方法集合和补充 AST 声明。模型 lead 与每 CWE 的静态保底 lead 共同进入队列。 [冻结 r12 实现](../../.tmp/fasttrack-r12-benchmark.py#L120) |
| Retrieval | r12 优先读主方法和至多两个图邻居，支持 `inspect_entity`、`follow_graph`、`search_code`、`search_symbols`。A1 首先保留成功的 r12 读取，失败或空命中才回退 AST。读窗按方法 ID 与行范围缓存，最长 160 行。 [冻结 r12 实现](../../.tmp/fasttrack-r12-benchmark.py#L165) · [fasttrack.py](../../src/java_vuln_research/work1_agent/fasttrack.py#L159) |
| Reasoning 与状态 | `explore` 将源码窗口、相关方法、上轮检索结果、最近 48 条证据索引、已有候选和最近 6 条观察交给 Reasoning。每轮接收至多 3 个候选、3 个 lead 和 4 个检索动作。默认两轮，必要时第三轮闭合。checkpoint 保存证据、候选、复核、队列、已探索方法和计数。 [冻结 r12 实现](../../.tmp/fasttrack-r12-benchmark.py#L310) |
| 候选及复核 | `candidate` 校验证据 ID、方法 ID、行号、原文子串、节点角色与预算。按 CWE 和首尾方法/行去重，单例最多 12 条，每 CWE 最多 4 条。候选为有源码依据的 `UNCONFIRMED` 假设。独立轻量复核可拒绝有源码反证的路径。 [冻结 r12 实现](../../.tmp/fasttrack-r12-benchmark.py#L234) |
| 评分 | 冻结后由独立流程将候选转换成 SARIF，使用哈希固定的原 IRIS `evaluation_pipeline.py` 计算 Benchmark 指标。原评分器首尾消息过滤由后来兼容器补齐，历史 48/48 组差分通过。 [原评分驱动](../../reproduction/agentic_detection/cohort12_original_score.py) · [兼容评分器](../../reproduction/vecho_experiment/evaluation.py#L19) |

## 可复用接口和边界

- `RepositoryTools`、`JavaSymbols.at/resolve` 提供生产源码、符号及精确范围。重载与同位置歧义需要保持显式。候选校验使用的证据 ID、读窗和源码行可直接作为 E1 状态的锚点。 [JavaSymbols](../../src/java_vuln_research/work1_agent/repository/java_symbols.py#L126)
- `RepositorySiteGraph.ql` 导出直接调用、可能派发、字段写读、局部流、CFG、返回位置、声明类型和常量实参。`CodeQLGraphIndex` 保留坐标及导出哈希，按类型提供索引。A1 的 `neighbors` 走 `by_entity` 的调用、派发和字段子集。局部流和调用边各有独立语义，不能自动拼成跨方法污点路径。CSV 中的目标类型也不等于精确重载。 [CodeQL 查询](../../codeql/work1_agent/RepositorySiteGraph.ql) · [图索引](../../src/java_vuln_research/work1_agent/graph_rag.py#L19)
- `canonical_sarif` 保留规则、位置、路径和报告出处。`StructuralRetrieval._load_static` 将静态报告位置接入源码实体和导航。三份超大图在历史 A1 中复用过经导航等价检查的窄视图。需要局部值边时应查同源完整图，记录输入哈希和两种视图差异。 [SARIF 适配](../../src/java_vuln_research/work1_agent/native_discovery.py) · [静态报告入口](../../src/java_vuln_research/work1_agent/dag_retrieval.py#L436)
- `RequestJournal` 记录开始、预留和实报用量，按模型、端点、输出上限、系统提示和上下文生成请求键。`ExactPrefixReuse` 只有完整请求相等才复用，并扣除逻辑预算。源读窗缓存和请求账本都可作为新缓存的输入，项目级语义结论仍需按值槽、上下文和版本区分。 [账本](../../src/java_vuln_research/work1_agent/experiment_policy.py#L74) · [精确前缀复用](../../src/java_vuln_research/work1_agent/fasttrack.py#L230)
- B1 在当前树中通过 `safe_read_repair=False` 独立控制。显式开启才缩限非法窗口、处理不存在或歧义的 callable，并记录修复事件。A1 冻结运行和本轮 E1 都没有开启 B1。其单次真实探针 12,590 Token，尚未观察到新导航或候选。A2 压缩、B2/B3 和 A1-Risk 影子机制属于已停用实验。 [B1 实现](../../src/java_vuln_research/work1_agent/read_repair.py) · [真实探针](../../reports/b1-real-probe-20261110/B1_REAL_PROBE_REPORT.md)

改变清单截断、CWE 队列顺序、旧方法 ID、读窗序列、证据目录或提示序列化都会改变实际模型输入。直接把图邻接升级成值传播会制造误边。过滤 `unknown` 候选则会改变历史 Benchmark 口径。后续实现应在独立入口产出侧车，并通过冻结 trace、候选与评分差分验证默认行为。

## Token 与重复开销

| 角色 | 历史实付请求 | Prompt Token | Completion Token | 实付 Token |
| --- | ---: | ---: | ---: | ---: |
| Discovery | 10 | 478,283 | 9,919 | 488,202 |
| Reasoning | 234 | 2,639,854 | 149,368 | 2,789,222 |
| Verification | 4 | 36,801 | 1,844 | 38,645 |
| 合计 | 248 | 3,154,938 | 161,131 | 3,316,069 |

Reasoning 占历史实付 Token 的 84.11%。C/D 的五次冻结前缀复用只计逻辑消耗，十二例逻辑总量是 253 请求、3,408,945 Token。K 无历史前缀复用，实付 28 请求、276,557 Token、60 次工具调用。其中 Discovery 18,799，Reasoning 249,518，Verification 8,240。分角色实付来自冻结请求账本。 [十二例角色用量](a1-role-usage.json)

K 的 26 次 Reasoning 输入按已送达内容重计。以下是 o200k 组件估算，另列实报异常 completion，未将它们拼成服务商用量。

| K 的 Reasoning 组件 | 新增估算 | 重复估算 |
| --- | ---: | ---: |
| 源码正文，含直接检索结果里的源码 | 3,934 | 8,404 |
| 静态导航与证据索引 | 6,324 | 31,837 |
| 历史候选摘要与观察 | 4,215 | 20,815 |

另有候选草稿估算 2,951 Token，工具错误结果 2,482 Token，提示中的错误反馈与恢复 42 Token，无法解析的 Reasoning 响应实报 completion 529 Token。35 个送达的检索结果中，3 个请求动作与先前完全相同。轨迹有 4 次检索失败、24 个 focus turn 中 21 个没有新增源码窗。同一读窗可免重新读磁盘却在多个请求中重发。后者和反复传输的索引、历史观察是可测的重复开销。零新窗口回合不等价于重复推理，轨迹也不足以确认所有语义等价查询。 [逐组件及前缀收据](e1-factorial-01/evidence-cost.json)

## 冻结标识

| 项目 | SHA-256 |
| --- | --- |
| A1 全产物 31,021 文件清单 | `2eaaa877ebe9972bd99a3ca10129819a5e36570b854d9a1898dc5de912820bac` |
| A1 实验代码 248 文件清单 | `f0d2a4e8ecd7fab3ad579ad16d0b775f15b9fc594d089d241013cb54909c2b4a` |
| r12 冻结入口及提示词 | `f4bb22a4457742b99ae08ade40c079165ecc75aed8fb0cb483d1a529b7890034` |
| 原始 IRIS 评分参考 | `9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404` |
| 十二例历史指标文件 | `f74a4366b46f5d5dd3bb89d2f7e05425ef6ce862c37898a83801d8a14a43ab43` |

实验室已核对 A1 全量清单、代码清单、C/D 与 E/F 的历史冻结，以及 K 的源码、图、查询、CodeQL 数据库和 SARIF 绑定。原样复用的轨迹、候选和原始账本留在实验室。 [K 校验收据](e1-factorial-01/receipt.json)
