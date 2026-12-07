# A1-Wide1：J / 0077 单次宽预算覆盖实验

**本次真实运行已完成并正常封存，未检出 J。** run_id 为 `j0077-wide1-01`。初始阶段及 6 个补入批次均完成，因已报告 Token 达到软停止线而结束，最终队列为空。没有连接探针、BASE、其他样本、重启或补跑。

更多方法确实获得了分析机会：初始阶段之后新增 **39 个方法的源码正文曝光**，其中 **22 个有显式证据引用**；但后续 **27 条提议全部受原候选容量限制**，没有新增保留路径。最终原 IRIS 为 **11 条计分路径、#Detected=0、FDR=1、F1=0**；位置命中、CWE 一致命中、语义确认均为 0，目标源码覆盖仍为 **0/2**。因此，这个单例没有证明宽预算覆盖转化为有效检出。

## 执行、冻结与实际成本

实验室目录：

`/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/fasttrack-a1-wide1-20261111/j0077-wide1-01/`

| 项目 | 冻结配置 | 实际结果 |
| --- | ---: | ---: |
| 完整运行 | 仅 J / 0077，一次 | 1 |
| 模型请求 | 最多 128 | **115**，全部返回 |
| 已报告 Token | 2,000,000 软停止线 | **2,143,226** |
| 未结算 usage 预留 / 请求 | 单独记账 | **0 / 0** |
| 原工具预算计数 | 最多 1,024 | **202** |
| 运行时限 | 7,200 秒 | **4,031.743 秒** |
| completion 上限 | 4,096 / 请求 | 保持 |
| read/connect/write/pool | 180/15/30/15 秒 | 共享客户端保持；等待受总截止约束 |
| 传输重试 / 连接探针 | 0 / 0 | **0 / 0** |

实际角色请求为 Discovery 1、Reasoning 111、Verification 3。初始阶段 **54 请求、922,169 Token、99 工具计数**；后续合计 **61 请求、1,221,057 Token、103 工具计数**。早先进度更新中的“初始 55 请求、938,713 Token”包含首批已返回的一条响应，最终按逐阶段收据更正为上述数字。

第 109 请求后已报告量首次达到 2,012,771；之后 6 次请求、130,455 Token 全部属于已启动的第六批收束，包括本批预取方法和原 A1 产生的后续上下文工作。没有第七批。最终超过软线 143,226 Token，符合冻结的“停止新批次、当前阶段收束”规则，未追加请求或时间额度。核对见 [stop-check.json](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/stop-check.json)。

所有请求共用一个 RequestJournal，没有阶段 Token 池，也没有免费历史种子或旧响应复用。新入口不经过旧 run_dag 的 300K/28/1,200 配置或一次补读的两请求入口；实际轨迹已经越过这些旧额度。Token 软线按提供方已报告 usage 判断，本地估算只记录预留和差异，不作为提供方严格上界。

本次 50 个请求的实际 usage 高于预留，差值区间为 -3,810 至 +8,890，实际总量比预留合计高 65,303。没有据此设置通用倍率。美元账单未提供；审计中的费用估计不冒充实际账单，也不把剩余请求数或时间解释为效率收益。

## 改动及保持不变的边界

从冻结 FastTrack A1 加已有独立窗口/传输修复的快照派生，**没有从 V2-R1 派生**。新增检测代码仅为 [fasttrack_wide1.py](../../src/java_vuln_research/work1_agent/fasttrack_wide1.py)，配套一个调度测试；完整新增差异见 [wide1.diff](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/delivery/wide1.diff)。

保留原 Discovery 初始库存、模型提示、排序及通用回退队列构造；队列随后排空，不再由旧 focus 数截停整次运行。单方法结束不清空其他工作。初始阶段和每批使用原 `explore()` 的推理、工具与收束机制。补入方法先通过原安全读取器确定性预取，源码直接进入原 Reasoning，不要求模型先请求该源码。

后续选择池来自完整冻结索引，沿用四个 CWE 分数组的排名轮转及稳定文件/行号/ID 顺序，分数不变；AST 附加记录不增加风险分。按冻结 AST 和已知别名去重，排除本次实际请求已曝光源码的方法，默认每批 4 个；不使用目标、真实 CWE、补丁或评分反馈。原有工具仍可补充必要上下文，不新增查询能力。

候选生成、总上限 12、每 CWE 上限 4、端点去重、保留规则及 Verification 判定均未修改。每阶段只把未审或关联引用证据改变的候选交给原 `review()`，仍每请求最多 4 条；已经审过且引用证据未变的不重复送审。没有自动过滤、重标旧候选或新增证明门禁。

精确窗口修复只对 A1 生效，保留非法身份和参数拒绝；本次实际裁剪 7 次，另有 1 次读取失败。原申请、交集、排除范围和实际返回行窗均有日志。原单次 160 行安全限制不变，证据记录截断及未知行范围。未做上下文压缩、费用优化，未增加 Agent、Worker、动作 wrapper、索引或漏洞规则。

原 A1 实现 SHA-256 仍为 `f4bb22a4457742b99ae08ade40c079165ecc75aed8fb0cb483d1a529b7890034`；原 IRIS 为 `9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404`。源码、native report、图、SARIF、查询与数据库收据在发送前校验，CodeQL CLI 为 **2.26.4**。检测封存并复核输入哈希后，独立评分进程才读取标签；没有把结果回馈检测。

针对性替身检查和服务器一次完整工程回归为 **322 passed、1 skipped**。跳过项是快照内缺少原 IRIS 参考文件的回归；真实评分使用服务器上经过哈希验证的原文件，已经实际执行。日志见 [engineering.log](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/engineering.log)。

## 入口选择、源码曝光与可观察使用

原 Discovery 可见 360 条记录；原索引 713 条，加 AST 补充后的完整冻结索引为 751 条。可靠映射并去重后 **725 个方法可供选择**，另 **26 条无法可靠映射的记录单独保存**，没有猜测身份。

初始队列 20 项、18 个独立方法；加原 A1 动态线索后初始阶段实际调度 22 个方法。后续确定性补入 24 个方法，连同原机制生成的 3 个后续方法，共调度 27 个；全程调度 49 个。

选择池确实覆盖完整索引，但本次 24 个确定性补入方法仍都处于原 Discovery 可见的头部范围，不能宣称已经遍历截断列表以外的方法。经相关上下文读取，最终有 12 个正文曝光方法在该可见列表之外，其中初始阶段 9 个、后续新增 3 个。见 [selection-exposure-check.json](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/selection-exposure-check.json)。

| 阶段 | 请求 | 已报告 Token | 工具计数 | 新正文方法 | 新完整方法 | 显式引用方法¹ | 原始提议及处理 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 初始 | 54 | 922,169 | 99 | 50 | 50 | 19 | 31：接受 12、非法 2、重复 5、容量 12 |
| 批 1 | 9 | 178,143 | 14 | 6 | 6 | 9 | 2，均容量限制 |
| 批 2 | 9 | 153,815 | 11 | 4 | 4 | 10 | 2，均容量限制 |
| 批 3 | 7 | 133,202 | 12 | 6 | 6 | 4 | 2，均容量限制 |
| 批 4 | 12 | 291,836 | 24 | 10 | 9 | 4 | 6，均容量限制 |
| 批 5 | 8 | 137,768 | 11 | 6 | 6 | 3 | 6，均容量限制 |
| 批 6 | 16 | 326,293 | 31 | 7 | 7 | 6 | 9，均容量限制 |

¹ 每阶段显式引用方法包含此前读过的方法，不能相加当成新增使用量；定义为候选步骤或 disposition 中明确引用已曝光的 evidence_id，不表示语义确认。

最终实际正文曝光 **89** 个方法，**88** 个完整正文、1 个部分正文；包括搜索片段的任意源码曝光为 **126** 个方法，即另有 37 个只有片段。新增正文 39 个中，有 22 个观察到显式引用，其余 17 个是“未观察到明确引用”，不能据此判定未使用。全程明确引用的独立方法共 45 个，详见 [evidence-use-check.json](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/evidence-use-check.json)。

工具返回、源码进入模型、模型引用分开记录：94 个新 `source_read` 事件不等于 94 个独立方法，202 个原工具计数也不等于方法数。输入中重复出现的源码窗口共 529 次；这是曝光重复统计，**没有自动判为浪费**。逐请求 usage、预留差异、方法、行窗及引用见 [requests.json](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/analysis/requests.json)，完整源码曝光账本见 [coverage.json](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/analysis/coverage.json)。

每批具体选择如下，完整方法 ID、签名、文件、分组和原排名见 [summary.json](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/delivery/summary.json)：

| 批次 | 确定性补入的 4 个方法 |
| --- | --- |
| 1 | MethodJobHandler.execute、MethodJobHandler.init；jfinal HttpJobHandler.execute；jboot CommandJobHandler.execute |
| 2 | nutz HttpJobHandler.execute；MethodJobHandler.destroy；FileUtil.deleteFile；spring SampleXxlJob.httpJobHandler |
| 3 | XxlJobServiceImpl.remove；jfinal CommandJobHandler.execute；springboot SampleXxlJob.httpJobHandler；jboot IndexController.index |
| 4 | jfinal IndexController.index；nutz CommandJobHandler.execute；ThrowableUtil.toString；CronExpression.storeExpressionVals |
| 5 | spring 和 springboot 各自的 SampleXxlJob.commandJobHandler；EmbedHttpServerHandler.writeResponse；PermissionInterceptor.preHandle |
| 6 | EmailJobAlarm.doAlarm；XxlJobFileAppender.readLines；CronExpression.getExpressionSetSummary；FileUtil.writeFileContent |

## 协议、候选与检测结果

115 个响应中有 2 个在 JSON 前夹带说明文字，原完整 JSON 解析拒绝，分别消耗 12,925 和 14,847 Token，合计 **27,772**。各自随后在原 A1 允许的纠正轮恢复，全部计入 115 请求；没有截取局部 JSON，也没有传输重发。这与另外 2 条候选提议因源码行/方法引用校验失败是不同事件。

原始提议 58 条，最终状态为：接受 12、候选协议拒绝 2、重复 5、容量限制 39。12 个独立候选在初始阶段经过 3 次原 Verification，全部为 **RETAIN_UNCONFIRMED**，没有待验证候选；之后 6 批均记录没有未审或引用证据改变的候选，合法跳过 Verification，没有为凑阶段增加调用。

后续原始提议共 27 条，全部受冻结容量限制，未获得新增候选 ID，也未进入 Verification 或评分。初始阶段已经占满 12 个槽位；本轮没有挤掉旧候选来容纳它们。这证明容量限制确实阻断了提议到最终路径的转换，但**目标源码仍未曝光，不能推出放宽容量就能命中**。完整候选条件、缺口和原 Verification 理由见 [candidate-conditions.json](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/delivery/candidate-conditions.json)。

| 封存输出 | 保留候选 | 原 IRIS 路径 | #Detected | FDR | F1 | 位置 / CWE 一致命中 | 语义确认 |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| 初始阶段 | 12 | 11 | 0 | 1 | 0 | 0 / 0 | 0 |
| 每个后续完成批次 / 最终 | 12 | 11 | 0 | 1 | 0 | 0 / 0 | 0 |

原评分器按其原有规则忽略了一条路径，没有手工删除候选或改动分母；未出现零路径特例。后续相对本次初始阶段新增/丢失的保留路径和命中均为 0。

保留待确认不意味着条件满足：调用者权限、部署注册、文件系统控制或 HTML 模板消费等关键前提仍有缺口。原 Verification 明确指出 `Runtime.exec` 不自动解释 shell 元字符，这一语境已经排除，不能写成未知；保留的命题是带额外前提的可执行文件选择或脚本来源控制。没有把源码操作可定位、A1 接受或 IRIS 位置判定写成语义 TP。

目标仅在检测整体封存后核查：

| 目标方法 | 索引出现 | 片段送入模型 | 方法正文送入模型 | 完整方法 |
| --- | --- | --- | --- | --- |
| JobGroupController.save | 是 | 否 | 否 | 否 |
| UserController.pageList | 是 | 否 | 否 | 否 |

因此目标正文与完整正文覆盖均为 **0/2**。独立评分原始输出及离线真实 CWE 绑定见 [results.json](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/analysis/results.json)；这些信息没有进入检测输入。

## 封存与结论边界

- 执行完整性：**NORMAL_LIMIT_STOP**，初始及 6 批均 COMPLETE；无异常中断、损坏输出或未完成验证，不以 finish 掩盖欠账。停止原因是软线，索引没有遍历完。
- 覆盖机制：新增正文确实进入 Reasoning，39 个新增方法中 22 个有可观察引用；后续生成 27 条提议，最终新增路径为 0。
- 检测结果：本次 J 未命中，语义未确认；增加曝光没有在这个单例中转化为有效检出。

本轮是新的宽预算覆盖实验，没有同配置 BASE 配对。历史 A1 仅能作历史参照；不能笼统归因于窗口裁剪，不能声称等预算优于 A1、替代正式基线、推广到 120 CVE 或超过 vEcho。任务在这一次真实结果交付处结束，不启动后续实验。

代码清单 SHA-256：`b29fed16f8113fc8e882986f0dbb32f04d0a0a813ca844b05a838da73f235fd6`。

检测清单 SHA-256：`3fb032c347c3b17ac5900aaa044a057787afe000f7ab612fcb9982c1313e3f52`。

完整服务器归档 `run-artifacts.tar.gz` SHA-256：`387f44643258682f775a4c1d18d3073ffe80a9bebe04b3982921699f47b1dc3b`；服务器 `RUN_SHA256SUMS` 为 `71ab449a6024760dccb3ecc25124f5c4c9a62bb3dc911a1b5288f684591c62e3`。归档保存完整代码、实际消息、原始响应、usage、工具结果回传、阶段候选与判定、成本和评分；认证凭据未写入。详细数据保留在实验室原目录，本地可审阅交付见 [结果目录](results/fasttrack-a1-wide1-20261111/j0077-wide1-01/)。
