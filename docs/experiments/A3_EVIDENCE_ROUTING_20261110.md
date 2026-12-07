# A3-Evidence-Routing：零模型停止，保留 A1

2026-11-10。本轮只完成冻结 A1 的证据审计、只读索引原型、API 效果路由、Top-30 影子排序和保守去重。没有接入在线 Harness，没有恢复 A2，没有调用模型，也没有晋级 A3。影子排序在 C 上有离线覆盖改善，但没有新增可支持 CWE-78 的执行证据，未通过定向模型实验准入。

独立实验目录：
`/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/a3-evidence-routing-20261110`。
冻结对照：`../fasttrack-20261109/comparison-02/A1`；早期 r12/r13/FastTrack 全部原样保留。

## A1 失配发生在哪里

D 的 `ReadTrustedStep.Execution.run` 完整窗口为 `ReadTrustedStep.java:89–216`，证据 ID 为 `bsrc-bfcbae7b8b26332e0c05491c`。窗口先由 CWE-22 焦点读取，在 trace 16、20 两个已收到响应的 Reasoning 输入中出现全文；轻量 Verification 的 trace 113 也收到全文。CWE-78 的三个已送达输入（trace 25、29、102）只收到该窗口的目录项，没有全文。审计只统计输入与响应成对的请求，不将孤立的预算拒绝输入当作模型已看到的证据。

A1 使用一个项目级 `self.evidence` 缓存；焦点相关窗口进入 `source_evidence`，全局最近 48 个条目进入 `evidence_catalog`，近期观察也共享。每个 Reasoning 输入允许提出全部四类 CWE。因此确有全文投影差异，但“CWE 分支有相互隔离的源码缓存”假设不成立，不能据此再建一套共享 Agent 或 RAG。

已读代码可定位的操作为：

| 位置 | 实际表达式/目标 | 能支持的判断 |
| --- | --- | --- |
| 135 | `hudson.FilePath.child(step.path)` | 路径到文件对象；尚非命令参数 |
| 136–138 | 绝对路径字符串边界检查 | 候选中已有 guard，未自动判定无效 |
| 148、195、204 | `delegate.checkout(build, dir, listener, node.createLauncher(listener))` | SCM 委托；外部实现未在窗口中 |
| 同上三行内层调用 | `hudson.model.Node.createLauncher(listener)` | 建立执行能力，不是已观察到进程启动 |
| 152、199、208 | `hudson.FilePath.readToString()` | 文件读取，无显式命令字符串 |

[FilePath 文档](https://javadoc.jenkins.io/hudson/FilePath.html)、[Node 文档](https://javadoc.jenkins.io/hudson/model/Node.html) 和 [SCMStep 文档](https://javadoc.jenkins.io/plugin/workflow-scm-step/org/jenkinsci/plugins/workflow/steps/scm/SCMStep.html)仅辅助解释 API 效果；不是被冻结依赖实现的替代证据。现有 CodeQL 调用目标导出只有 declaring type，没有完整方法签名。审计结合 AST 调用名、参数个数和精确坐标；遇到多目标或同一起点的链式调用，保留歧义，不猜重载参数类型。`checkout` 的真实外部目标和内部命令构造仍未解析。

D Discovery 提出 3 条 CWE-22、1 条 CWE-94 lead，没有 CWE-78 lead；静态兜底仍执行了两个 CWE-78 焦点。全部 D 模型响应可解析，Reasoning 草稿、正式提交均无 CWE-78，正式保留 4 条 CWE-22。因此失配在候选提交前已存在，未发现排序器把一条已形成的 CWE-78 候选丢弃的证据。

Benchmark 命中的 CWE-22 路径是 `step.path -> dir.child -> lexical guard -> checkout -> file.readToString`。它与 SCM 调用共用方法，但没有可见的输入到命令参数关联。方法交集命中不能证明它与真实命令风险链等价。外部 SCM 可能执行进程是证据缺口，不能据此直接把文件读取候选改标为 CWE-78，也不能反推数据集标注错误。

## 最小离线实现与验收

新增 `evidence_routing.py` 提供项目内只读视图、`SinkSemanticRouter`、固定影子排序和精确去重。只读视图保留窗口/文件哈希、规范化 AST ID、原发现焦点、源码位置、实际表达式和静态关系；潜在关系始终不升级为已确认传播。它是既有缓存的离线视图，没有在线证据注入。

Router 必须匹配唯一 CodeQL owner 与 AST 调用名/arity，通用 `run/execute/resolve/launch` 和 `createLauncher/checkout` 不产生 CWE-78。它只提出 `UNRESOLVED_HYPOTHESIS`，不输出漏洞、不重标 A1。C/D 已读窗口识别到的敏感效果分别为 9/3 个文件或资源访问调用；新增进程 Sink、输入到命令关联、新候选均为零。该白名单只是本轮有界原型，不声称覆盖全部框架 Sink。

影子排序只处理 A1 静态候选前 30 个方法，按已解析敏感调用、可靠的关联特征、方法可解析性和窗口完整性稳定排序。实参与形参、字段和生命周期关系没有足够证明时给零分，未用同名或内外类关系填补。窗口完整度来自冻结 A1 的实际读取，故结果属于回顾性影子诊断，不能当作首次探索排序收益。排序配置先固定并封存，之后独立进程才读取标签；没有按标签调权。

| 样本 | A1 Recall@10 | 影子 @10 | A1 @30 | 影子 @30 | A1 实际目标读取 |
| --- | --- | --- | --- | --- | --- |
| C | 1/3 | 2/3 | 3/3 | 3/3 | 3/3 |
| D | 0/3 | 0/3 | 2/3 | 2/3 | 2/3，含执行方法 |

C `findScript` 为 11→1、`resolveServletInternal` 为 10→5、`isPathAllowed` 为 28→11。D `getFilePathSuffix` 为 12→18、`getPath` 为 29→12；执行方法不在原 Top-30，不能被影子排序插入。Top-K 集合覆盖没有损失，但不是所有目标排名均改善。没有检出收益实测，影子排序保持禁用。

精确去重要求同 CWE、同已解析 Sink、同输入/机制说明、同完整规范化锚点路径。C 2→2、D 4→4，合并数为零。D 共享脚本加载 Sink 的三条候选具有不同源节点、路径或条件，不能证明等价，全部保留。没有依据严格 Verification 失败删除条目。原始候选和映射均完整保存。

实验室 Python 3.11.12：初版 333 项、最终快照 **335 项**工程回归通过，包括符号/读码、方法边界、路由与误合并回归。原始 IRIS 评分代码差分 **12/12** 一致；范围仅限冻结有限产物，不宣称等同完整 vEcho 可执行系统。A1 248 个公共代码文件逐项一致；60 个冻结检测产物在审计前后均通过校验，51 个已读窗口的文本与哈希均一致。

本地完整测试曾因 pytest 无法创建临时目录出现 198 个 setup error（134 passed、1 skipped），随后 `-x` 复查同一权限错误。单独路由测试 23 passed，存在缓存写入权限警告。已改用实验室固定环境验证；这些尝试及 C 一个带自然语言前缀的历史响应均记录在 `audit-limitations.json`，原始响应未删除。D 响应均为 JSON，不影响上述 D 阶段审计。

## 指标、成本和停止决定

以下为复用的 A1 冻结成绩，未产生新的 A3 模型成绩：

| 对照/模块 | #Detected | AvgF1 | AvgFDR | CWE 一致命中 | 本轮新增请求/Token |
| --- | --- | --- | --- | --- | --- |
| A1 原始输出 | 2/2 | 0.533333 | 0.625000 | 1/2 | 0 / 0，历史复用 |
| 证据路由 | 未运行 | 未测 | 未测 | 未测 | 0 / 0，准入停止 |
| 影子排序 | 未运行模型 | 未测 | 未测 | 未测 | 0 / 0，仅离线排名 |
| 精确去重 | 2/2 | 0.533333 | 0.625000 | 1/2 | 0 / 0，与原始候选完全相同 |

A1 C/D 的逻辑预算分别为 19 请求/290,780 Token、27 请求/270,005 Token；Discovery 输入分别为 47,968/20,282 Token。历史新增付费调用为 C 17/232,364、D 24/235,545，精确前缀复用为 C 2/58,416、D 3/34,460。历史读码失败 C 3、D 4，均保留在轨迹。加上两个历史 HTTP 对照后，A1 逻辑总量为 58/631,460，历史新增为 41/467,909。**本轮 A3 新增模型请求、Token、失败模型请求均为零**，未把历史费用计成本轮重跑。

`a3-offline-gate.json` 的 `allow_directed_model=false`、`allow_full_comparison=false`、`promote_A3=false`。没有新进程 Sink 和输入关联，重复全文注入不能建立 CWE-78 候选依据，故停止在线 A3，继续保留 A1。没有进行四配置完整模型比较，不把同一份历史输出冒充输入已改变后的模型重放。

## 四项目开发小集

策划侧只按缺少的 CWE 品类分层，限制生产 Java 文件 5–250、行数 500–30,000；按文件数、行数、样本 ID 固定排序，排除已发现历史 selection 清单使用的样本并保持仓库不同。没有读取补丁位置或以检测成败挑样本。历史清单排除不保证覆盖每一次旧的人工运行，因此不称为独立盲测集。

| 代号 | 仓库 | CWE | 生产 Java 文件/行 | 状态 |
| --- | --- | --- | --- | --- |
| C | apache/sling-org-apache-sling-servlets-resolver | 22 | 33 / 7,167 | 冻结 A1 |
| D | jenkinsci/workflow-multibranch-plugin | 78 | 13 / 2,003 | 冻结 A1 |
| E | nahsra/antisamy，样本 69 | 79 | 26 / 6,333 | 源码已固定，未调用模型 |
| F | jmrozanec/cron-utils，样本 102 | 94 | 84 / 8,906 | 源码已固定，未调用模型 |

E revision `1369d4c904e1f021d3616580daf9e1d8e43e0ddb`；F revision `34493c66edb490396202edad66c5f8cc5717d494`。四个源码树 SHA-256 已核验。E/F 使用独立源码目录，CodeQL 数据库尚未构建，不能称为已经完成检测的四项目集。未运行 E/F 模型，四项目成绩为未测；C/D 的 2/2 不外推为四项目成绩。检测清单仅含 project/revision/source_path/codeql_db_path，真实 CWE 和修复信息留在策划/评分侧。

## 可复核交付与接续摘要

本地 [根因](../../reports/a3-evidence-routing-20261110/a3-root-cause.json)、[准入](../../reports/a3-evidence-routing-20261110/a3-offline-gate.json)、[影子结果](../../reports/a3-evidence-routing-20261110/shadow-evaluation.json)、[小集清单](../../reports/a3-evidence-routing-20261110/cohort-summary.json) 和 [冻结收据](../../reports/a3-evidence-routing-20261110/final-receipt.json)。完整源码窗口、调用、关系、模型上下文、原始候选、去重映射和工程日志留在服务器独立目录，`collection.sha256` 先于标签诊断生成；两个代码快照与最终产物另有 SHA-256 清单。

此前聊天的研究结论已压缩为：r12 取消严格证明硬门禁后 C/D 1/2；r13 工程回归增加但主指标没有改善；FastTrack A1 恢复 2/2，A2 退化，停止 A2。本轮 A3 查明 D 的 CWE 失配并非已提交的命令候选被排序删除，缺少可核验命令效果仍是当前证据边界。下一开发基线继续是 A1；四项目开发小集已经固定，后续如单独授权评测，应先准备 E/F 的合法静态产物并冻结 A1 配置，不能自动延续本轮 A3 调参。
