# FastTrack A1 离线轨迹与源码曝光修复

本任务已闭合，新增真实模型请求 **0**。没有重跑 J、BASE、其他样本或连接探针，没有继续分析或验证已恢复的补读候选，没有重新评分真实输出。既有结论保持：补读机制闭环成立，新增计分路径 1、新增命中 0、目标源码覆盖 0/2、语义未确认。这些是此前封存结果，不是本次测得的新检测收益。

本次只实现一个默认关闭的源码曝光改动：对**已经明确指定方法 ID**的越界源码窗口取方法内交集，仍由原安全读取器读取。传输统一单独记录；未加入“提前保护 Verification 预算”的调度改动。

## 证据与派生关系

实验室根目录：`/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/fasttrack-a1-source-supplement-20261111/`。

- 历史主链：`j0077-a1-supplement-01/detection/a1_only/`；完整请求账本为同运行的 `main-requests.jsonl`。
- 已完成 Verification 的只读参考：`verification-recovery-01/`。
- 本次离线目录：`offline-coverage-audit-01/`，独立代码快照为 `patched/code/`。
- 快照直接复制冻结 FastTrack A1 的 248 文件，再加入明确列出的文件与补丁；没有从 V2-R1 派生。冻结 A1 实现 SHA-256 仍为 `f4bb22a4457742b99ae08ade40c079165ecc75aed8fb0cb483d1a529b7890034`。原候选接口、Reasoning、Verification 实现未改。
- 新代码清单 SHA-256：`bb5cc32601d8f3eb1f30c1ceb1d36dd1883c048c3f45f2c01da1fb8e1bd1cc81`。服务器离线目录总清单 SHA-256：`21ae8980baf16df277db62177379a382b4b66f4ae5a11d12e279b3a57080b93d`。

历史源码、代码和检测/恢复封存清单在检查前后均通过。没有改写旧超时、旧费用或旧输出。详细绑定见 [input-bindings.json](results/fasttrack-a1-offline-coverage-20261111/audit-01/receipts/input-bindings.json)，完整派生差异见 [actual.diff](results/fasttrack-a1-offline-coverage-20261111/audit-01/receipts/actual.diff)。其中原有补读回调、输出评分适配文件来自上一份 A1 补读快照，不是本次新增检测或评分机制。

## 完整主链重建

使用原源码与静态产物、原冻结 A1 和已经记录的 20 条响应离线重放。响应替身逐条断言实际请求上下文一致，第 21 个 model_input 重放原预算拒绝；不访问提供方。重放的**完整 107 条事件轨迹和最终 checkpoint 均与原件完全相等**。另外记录排队、调度和最外层读取/查询返回，工具计数增量合计仍为 51。打补丁且开关关闭后，再次重放也完全相等。

“入口”账本穷举原索引的全部待选记录，不声称每条都是外部可达入口；原索引也包含没有 AST 可验证映射的记录，保留其身份，不按相同行号强行合并枚举项等不同符号。

| 历史主链阶段 | 重建结果 |
| --- | ---: |
| 全部索引待选记录 / Discovery 实际可见记录 | 751 / 360 |
| 曾进入队列的独立身份 / 实际调度的独立方法 | 24 / 8 |
| 停止时仍排队 / 其中尚无完整源码曝光 | 16 / 15 |
| 新建 source_read 事件 / 规范化后的独立读取方法 | 25 / 24 |
| 完整源码实际进入请求的独立方法 | 24 |
| 搜索片段进入请求的独立方法 / 其中没有完整源码 | 21 / 14 |
| 在候选步骤中明确引用源码证据的独立方法 | 10 |
| 实际请求 / 已报告 Token | 20 / 293,038 |

原 run.json 的 source_methods=25 按证据中的方法 ID 计数；按冻结 AST 的已知别名归一后为 24，不能把它们或 51 次工具计数都写成独立方法数。67 条最外层工具 API 记录含缓存/不增加计数的返回，不额外冒充 67 次底层执行。

全部记录分别在 [entries.json](results/fasttrack-a1-offline-coverage-20261111/audit-01/entries.json)、[requests.json](results/fasttrack-a1-offline-coverage-20261111/audit-01/requests.json)。前者逐条给出待选、可见、入队、调度、工具返回、源码窗口进入请求、明确证据引用和停止时状态；后者对应真实 request_key、prompt/completion/total usage、预留、独立方法及实际行窗。Token 属于整次请求，**没有向每个方法重复分摊整次费用**。源码片段与完整窗口分开；索引、签名及 evidence_catalog 不计作源码曝光。

10 个方法的“使用”来自响应中明确的候选步骤 evidence_id 引用，也保留引用是否位于本次请求正文中的标记。未明确引用标记为 NOT_OBSERVED/未知，不断言模型没有使用。反复携带的源码可能支持后续推理或多条候选，本报告没有直接判作浪费，也没有把引用写成语义确认。

727 条待选记录最终没有完整源码曝光；其中 712 条没有入队，15 条仍在队列。这些轨迹能说明曝光停在哪个阶段，不能证明应当给哪些未选入口增加风险权重。因此本次不修改 Discovery 排序或队列优先级。

## 唯一源码覆盖改动及其因果边界

直接检查 7 次原始读取失败、对应模型输入、完整响应及返回值。最小可处理瓶颈位于**明确方法 ID → 有界源码读取**，不是漏洞判定：模型申请了跨方法的行窗，读取器拒绝整个窗口。

| trace.jsonl 行 | 原请求与历史返回 | 本次窄补丁的离线回放 |
| --- | --- | --- |
| 45、46 | 容器 ID，返回 ambiguous | 保持拒绝；即使仅有一个建议也不代选 |
| 48 | `entity-3f…`，35–80，invalid_window | 保持拒绝；没有该 ID 的冻结 callable/别名映射，不按建议补身份 |
| 62 | JobCodeController.save，1–100，invalid_window | 保留相同 ID，返回 56–94；此前第 9 请求已曝光同一方法 |
| 86 | EmbedHttpServerHandler.process，125–215，invalid_window | 保留相同 ID，返回 177–215；此时尚无该方法完整源码曝光 |
| 87 | GlueFactory.getCodeSourceClass，35–110，invalid_window | 保留相同 ID，返回 64–79；此前第 14 请求已曝光 |
| 103 | 同 getCodeSourceClass，1–45，无交集 | 保持拒绝，不换方法或扩展窗口 |

历史行 86 发生在第 17 个请求响应之后；第 18 个请求仍未获得该方法完整源码，直到第 19 个请求（trace 行 96）才收到。该记录证明越界拒绝确实延迟过一个当时未曝光方法的源码送达。补丁预期让这类有效交集进入下一次正常 Reasoning，而不必让模型重选边界。其他两次成功回放不能声称带来新增独立覆盖。

首次用既有较宽的 SafeReadRepair 诊断回放可处理 4/7；最终交付刻意缩窄为 **3/7 返回源码、4/7 保持拒绝**，不启用其符号推断或其他修复能力。详见 [window-replay.json](results/fasttrack-a1-offline-coverage-20261111/audit-01/receipts/window-replay.json)。回放不改历史实验，也不算新增检出。

最小源码差异见 [source-coverage.diff](results/fasttrack-a1-offline-coverage-20261111/audit-01/source-coverage.diff)：22 行窗口辅助函数，加原 request 分支和默认关闭参数。开关为 `--a1-clip-source-windows`，仅允许 A1；关闭即恢复原路径。只接受原有四字段 inspect_entity、明确 callable/冻结别名、有序整数、非空交集且不超过原 160 行限额。合法原窗口不变，无交集、未知 ID、额外字段或其他动作交给原路径处理。工具仍逐次按原逻辑计数。

裁剪日志及返回值同时保存原申请、实际行窗和排除范围，明确排除部分未知；实际证据仍由原安全读取器生成并校验。没有增加源码批次、Agent、索引、风险规则或漏洞规则。

这能改善特定源码送达环节，**不能保证更多独立入口被选择、目标覆盖提高、候选增加或命中提高**。新增证据和裁剪说明会改变后续请求体积，仍接受原预算准入，不释放预算或强制发送。本次没有新真实响应，不能测量检测收益；也没有证据把大多数未入队入口归因于这个窗口问题。

## 后续新实验的传输路径

完整调用链已离线核对：CLI → RequestJournal → 原 A1 角色包装 → OpenLux SDK。Discovery、Reasoning、Verification 和既有补读的 Reasoning/Verification 使用同一传输类；FastTrack A1 没有另一个独立 Rescan 模型入口，未添加该阶段。

OpenLux 默认且要求 read=180 秒，SDK max_retries=0，调度传输 attempts=1；connect=15、write=30、pool=15 沿用已验证配置。旧通用 ChatPolicy 不能直接承接 OpenLux，CLI 显式传入 45/120 等旧配置会在发送前报错。独立 harness 入口也选择同一 SDK 类。

RequestJournal 的总时限与 created_at 保留，给实际传输绑定剩余运行时间；每阶段 timeout 不超过剩余时间，读取等待为 min(180, 剩余时间)。不以每次请求重新获得 180 秒运行额度，也不改变既有外部进程时限。补读独立额度不再通过修改共享 policy.timeout 传递，避免把剩余时间写成新的配置值。阶段 socket timeout 本身不是额外的整次运行时间授权。

详见 [transport-followup.diff](results/fasttrack-a1-offline-coverage-20261111/audit-01/receipts/transport-followup.diff)；CLI 的新开关和 OpenLux 参数校验同时记录在 actual.diff。测试通过 MockTransport 检查真实 SDK 请求参数、剩余时间裁剪、超时不重发及未知费用保留，未连接 OpenLux。

## Verification 估算核对

完整输入 SHA-256 为 `586cb8dc3c7f63b9e4aa9feab4cb83737313b5e5c9ed38bd3a10c1d9a7a09d64`。完整 context 包含 role、task、benchmark_first、candidates、source_evidence，system 也进入估算；user JSON 为 6,318 UTF-8 字节。

| 项目 | Token |
| --- | ---: |
| 完整 material 的 o200k_base 输入估计 | 1,844 |
| max(512, 输入估计/5) 的保护余量 | 512 |
| completion 上限 | 4,096 |
| 总准入预留 | **6,452** |
| 恢复响应 prompt / completion / total | **8,099 / 195 / 8,294** |
| 实际 total 超过本次预留 | **1,842** |

重建 SDK 请求体的本地分词为 1,967，不能解释提供方 8,099 的输入计数；不能凭此确定隐藏前缀、服务端分词或计费口径中的哪项造成差异。cached prompt 3,844 已包含在提供方 prompt usage 中，没有当成免费 Token。估算已包含完整输入、输出额度和余量，但 **o200k_base_estimate 不能当成提供方 Token 上界**。现有日志不足以证明具体的服务端原因。

增量原先的 32,000 Verification 规划保护额度不是 6,452 的实际消费或请求估计；恢复请求 8,294 小于该保护额度。本次不修改估算公式，不把 8,294 写回旧超时请求，也不把单例比率变成系数。旧请求 6,452 继续作为 usage 未知的未结算预留；恢复响应独立结算。详细复算见 [budget-estimate.json](results/fasttrack-a1-offline-coverage-20261111/audit-01/receipts/budget-estimate.json)。提前保护主链 Verification 额度未接入，保持可归因边界。

## 离线验证与交付

服务器独立快照运行一次完整 `python -m pytest -q tests/unit`：321 passed、1 skipped，耗时 12.43 秒。跳过项因该快照没有实验室原 IRIS 参考文件；不影响窗口或传输测试。本次新增测试仅核对精确 ID/行窗约束、实际源码与裁剪说明进入原 Reasoning、旧超时覆盖拒绝及截止前拒发。既有传输替身测试核对 SDK 与主链/增量接线、无重试和未知费用保留。

工程日志、JUnit、默认关闭的整轨迹相等证明、独立冻结代码清单均在 [receipts/](results/fasttrack-a1-offline-coverage-20261111/audit-01/receipts/)。所有新增真实模型请求为 0，无新真实 Token usage；报告中的请求和 usage 是带原 request_key 的历史账本。最终本地交付由同目录 SHA256SUMS 封存，服务器保留原始完整消息、读取返回及逐文件清单。

结论限于：历史主链曝光轨迹已可核验；一个有证据的窗口拒绝瓶颈已有可开关修复；原判定和关闭时的主链行为保持。新增覆盖与检测收益尚未实测，不能由离线回放替代。
