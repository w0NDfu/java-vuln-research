# AntiSamy：历史 A1 漏检项目的 Guided Focus 单例诊断

## 选例与运行边界

项目为 **nahsra/antisamy 1.6.5**，内部 ID `pool_0081`。按原冻结十二例顺序，排除已经运行的 J 后，选取第一个历史 A1 未命中的项目。A1、Full-Facts、Selective-CEG 均有该项目的封存结果。本次依据历史漏检选例，属于定向诊断；不能作为盲测成绩或随机对照。

唯一新增运行：`a1-codeql-guided-focus-20261112/antisamy-01/runs/pool_0081`。在实验室服务器执行，未重跑任何历史方法、其他项目或连接探针。沿用已冻结 Guided Focus 实现、提示、选择策略和预算，运行中未改代码。正式基线仍为冻结 FastTrack A1。

## 实际结果

| 方法 | 原 IRIS #Detected | FDR | F1 | 原 IRIS 计分路径 | 位置命中 | CWE 一致命中 | 语义确认 |
|---|---:|---:|---:|---:|---:|---:|---:|
| A1（历史） | 0 | 1.0 | 0 | 4 | 0 | 0 | 0 |
| Full-Facts（历史） | 0 | 1.0 | 0 | 2 | 0 | 0 | 0 |
| Selective-CEG（历史） | 0 | 1.0 | 0 | 7 | 0 | 0 | 0 |
| Guided Focus（本次） | 0 | 1.0 | 0 | 5 | 0 | 0 | 0 |

原始 `num_results` 与计分路径分别为 A1 5/4、Full-Facts 2/2、Selective-CEG 8/7、本次 5/5，未将结果数代替路径数。历史结果直接读取原封存评分，未重算或改写。

本次提出并接纳 5 条候选，原 Verification 用两次请求处理全部 5 条，完成率 **5/5**。最终全部为 `RETAIN_UNCONFIRMED`，不是语义确认。相对历史 A1，新增命中 0、丢失命中 0、F1/FDR 变化均为 0。

检测状态为 `COMPLETE`，产物完整；探索关闭事件为 `PROTECT_VERIFICATION_OR_RESOURCE_BUDGET`，随后保留预算用于原 Verification。底层原 A1 汇总的 `GRAPH_COMPLETE` 不是全项目覆盖证明：记录中仍有 **7 个排队未探索焦点**，本次不能解释为充分覆盖后的阴性结果。

## 请求、成本与证据使用

| 阶段 | 实际模型请求 | 已报告 Token |
|---|---:|---:|
| Discovery | 1 | 39,704 |
| Reasoning | 18 | 225,225 |
| Verification | 2 | 12,650 |
| 合计 | **21** | **277,579** |

Prompt 254,065、Completion 23,514；工具操作 42；运行耗时 193.35 秒。失败请求 0，未知 usage 预留 0，重试 0，Verification 未完成候选 0。提供方未返回货币费用字段，不能报告为零元。CEG 归因 Token 的本地估计为 74,598，属于输入份额归因估算，不是独立账单或因果成本增量。

每臂冻结上限保持 300,000 Token、28 请求、128 工具操作、1,200 秒、每请求 completion 4,096；模型 `gpt-6-luna`，read/connect/write/pool 为 180/15/30/15 秒，自动重试 0。未追加额度；未使用额度不解释为效率收益。

18 次实际 Reasoning 均收到焦点事实。共送达 **45 次事实出现、24 条唯一事实**，分别为直接调用 5、普通调用 7、局部值流 9、字段关系候选 3。Native Path 送达 0；该冻结项目没有 Native Path 结果，未伪造路径。

模型在 `disposition` 中明确讨论了 **23 个不同 fact_id**。完整 fact/path 按需展开请求为 0，候选结构化 `fact_refs` 为 0。日志记录事实提供后的源码工具请求 29 项，其中 6 项精确关联到事实端点；这些是请求/关联记录，不能当成 29 个新增方法或检测改善的因果证明。A1 汇总记录源码窗口 25、源码方法 25，未用工具操作数替代方法数。

一个可复核例子是 `messages/reasoning-001.request.json` 及其响应：模型讨论了 `ceg-be4b8cdf4eec3f46d77161d6e2732a818a97c0a79233e2d281970de3400b18cf` 和 `ceg-6a885beec6f570efa2407fcaf144e9647a5424e2567cfa7d51857a4a0d7a9e89`。前者来自 `RepositorySiteGraph.ql` 的 `graph.csv` 第 24027 条记录，关联 `Policy.java:276:16` 到 `Policy.java:301:26`；后者为第 29319 条局部值流记录，关联 `Policy.java:274:38` 到 `Policy.java:275:30`。模型区分了静态调用目标、局部流与尚未证明的端到端传播，随后请求 File/URL 重载和调用约束。完整输入、响应和按请求 usage 保存在原始消息及事实使用轨迹中。

因此，这次确实实现了事实主动送达及可观察讨论；没有观测到新增基准命中，不能把讨论 fact_id、保留候选或位置表示直接升级为机制证明。

## 完整性与来源

源码树 SHA-256：`97ed27f9c3f2d22cc0ec87a7bda1740905f762c6691d0e3871c1a26c126aa814`。

CodeQL 关系产物 SHA-256：`43866e52b7fbd1869e79047badd4d7eb38dd2286583909a653749a11a9a47fa7`；Native report SHA-256：`166956cab53cab275153832d7b2a4c0055399618fa9494febf594cdf9b5fd9cb`。原 A1 SHA-256：`f4bb22a4457742b99ae08ade40c079165ecc75aed8fb0cb483d1a529b7890034`；原 IRIS 代码 SHA-256：`9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404`。

实际使用的运行时文件哈希和静态来源见 `runtime-files.json`、`codeql-evidence-manifest.json`。实验室端及下载副本均验证根配置 8 项、批次 2 项、检测产物 53 项、独立评分 6 项封存哈希通过。标签只在检测产物封存后由独立评分过程读取；未反馈给模型。

原始数据：`runs/pool_0081/requests.jsonl`、`messages/*`、`trace.jsonl`、`reviews.jsonl`、`finished.json`。评分及逐请求事实追踪：`offline-scoring/summary.json`、`fact-use-trace.json`、`pool_0081/original.json`。历史评分来源与其哈希保存在新评分 summary 的 `history_receipt`，未覆盖旧实验。

这是历史结果比较，缺少同时运行的同配置 BASE，无法据单例推断整体优劣。按本次选例授权完成这一例后停止，不扩至其余项目。
