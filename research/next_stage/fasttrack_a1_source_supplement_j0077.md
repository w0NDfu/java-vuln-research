# J/0077 完整 A1 主链与一次源码补读

实验室运行 `j0077-a1-supplement-01` 已结束，检测产物已封存。主链按冻结条件在预算准入处结束，保留 9 个候选。一次补读实际执行，产生 1 个新增提议，随后原 Verification 请求超时。最终新增路径为 0，增量状态为 `INTERRUPTED_VERIFICATION`。

## 运行与预算

本轮使用冻结 FastTrack A1 快照派生执行目录。原快照代码清单 SHA-256 为 `f0d2a4e8ecd7fab3ad579ad16d0b775f15b9fc594d089d241013cb54909c2b4a`，本次清单为 `b5324a3b31f332f6a0fa6e070ed49a5e4d2604c4895d2ce1d1d874a3f384d39f`。新增评分入口、补读实现、验收测试，以及主链完成回调和开关接线，共 5 个文件有差异。冻结的 `benchmark.py`、`experiment_policy.py`、`run_harness.py` 原样核验。服务器回归为 315 项通过、1 项跳过、1 条既有弃用警告。模型为 `gpt-6.1-sol`。

| 资源 | 主链固定上限 | 增量固定上限 | 本次主链 | 本次增量 |
| --- | ---: | ---: | ---: | ---: |
| 请求 | 28 | 2 | 20 | 2 |
| Token | 300,000 | 48,000 | 293,038 已报告 | 7,236 已报告 |
| 未结算费用预留 | 单独记账 | 单独记账 | 0 | 6,452 |
| 工具执行 | 128 | 1 次源码读取，0 次关系查询 | 51 | 1 |
| 时间额度 | 1,200 秒 | 240 秒 | 原主链截止与结束规则 | 独立增量截止 |

整次进程用时 822.43 秒。总计 22 次模型请求，21 次有响应，已报告 Token 为 300,274，另保留 1 次未知 usage 请求的 6,452 Token 预留，账本占用合计 306,726。费用金额没有可靠账单。本次授权总上限为主链与增量相加的 348,000 Token，额度在发送前固定。

本轮沿用冻结 A1 的传输参数，读取超时为 120 秒。此前 J/V2 单次实验的 SDK 180 秒配置没有用于这次 A1。主链收到 20 次响应，传输收据均为 received。增量 Verification 没有收到有效响应，沿用的错误记录为 `Model endpoint could not be reached or timed out.`。本次结束后没有重发或补跑。

## 主链保存

原流程实际发出 Discovery 1 次、Reasoning 19 次，Verification 0 次。主链结束原因为 `BENCHMARK_BUDGET_COMPLETE`，协议失败节点为空。原 A1 在预算耗尽后不再调用 Verification，因此本次没有完成主链候选的模型验证。主链保留 9 个 `UNCONFIRMED` 候选，`filter_verdict` 按原保留规则为 `NOT_REVIEWED`。

`detection/a1_only/` 保存原始主链候选、源码证据、运行状态、请求账本和轨迹，共 11 个文件的内层清单通过核验。主链未为增量提前收束。补读在主链完成并生成其清单后开始。最终 `a1_plus/benchmark-candidates.jsonl` 与原文件逐字节相同，增量 Verification 的唯一候选 ID 属于新增提议，旧候选没有再次送入该次验证。

## 一次补读的实际执行

按原 Discovery 清单的轮转顺序及方法声明去重，从主链实际已发请求中提取源码曝光窗口。本次选中 `ScriptUtil.execToFile`，路径为 `xxl-job-core/src/main/java/com/xxl/job/core/util/ScriptUtil.java`，返回第 55–130 行，共 76 行。窗口覆盖完整方法，`truncated=false`，`unread_lines=null`，关系范围记为 `NOT_QUERIED`。新增证据 ID 为 `bsrc-da402be0e946e7fb9c474abe`。

Reasoning 根据实际上下文和原提示的准入估算为 6,859 Token，另保护 32,000 Token 给 Verification，合计 38,859，低于增量预算 48,000。收到 Reasoning 后实际 usage 为 7,236。形成新增候选的 Verification 请求估算为 6,452，低于当时可用的 40,764，准入通过。该请求超时，预留继续占用。此次异常来自传输，未触发补读预算或候选容量限制。新增检索请求为空。

| 机制阶段 | 本次观察 |
| --- | --- |
| 补读启动 | 是，1 次确定性安全读取 |
| 新源码进入 Reasoning | 是，完整证据对象见实际角色输入 |
| 模型使用证据 | 是，新增提议用同一证据 ID 锚定第 55、62 行 |
| 新提议 | 1 个 CWE-22 提议，通过原 A1 候选接口 |
| 原 Verification | 实际发出 1 次，响应缺失 |
| 新增最终保留路径 | 0 |
| 状态 | `VERIFICATION_INCOMPLETE`，另存 incremental_proposals |

提议 ID 为 `bcand-fea5bcacc1ddf89fb91f7179`。提议描述调用者可控的 `logFile` 到 `new FileOutputStream(logFile, true)`，源和汇都在已读窗口内。其关键外部条件仍未建立。

| 条件 | 源码旁路状态 |
| --- | --- |
| 不可信调用者可以影响 logFile | UNKNOWN，补读没有读取调用者绑定 |
| 实际路径越过日志目录且进程具备相应权限 | UNKNOWN，部署路径和权限没有证据 |
| FileOutputStream 以追加方式打开该参数 | SUPPORTED，第 62 行直接调用 |
| 进程 stdout/stderr 被复制至打开的流 | SUPPORTED，完整窗口中有两个复制线程 |
| 攻击者可以控制最终追加的字节 | UNKNOWN，进程输出来源未建立 |

这些为人工只读源码核查，未替换原 Verification，也未据此加入评分。语义确认数量为 0，未建立语义误报结论。

## 封存后的原 IRIS 评分

整体检测清单包含 25 个文件，代码清单包含 251 个文件，校验均通过。评分过程在校验检测总清单、主链内层清单、源码及静态输入绑定后，才读取该例标签。原 IRIS 文件 SHA-256 为 `9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404`。

| 输出 | 保留候选 | 原 IRIS 计分路径 | #Detected | FDR | F1 | 位置命中 / CWE 一致命中 | 目标源码覆盖 |
| --- | ---: | ---: | --- | --- | --- | --- | --- |
| a1_only | 9 | 7 | 0 | 1.0 | 0 | 0 / 0 | 0/2 |
| a1_plus | 9，全部为原主链候选 | 未独立评分 | 不判定增量收益 | 未评分 | 未评分 | 增量未完成验证，保留未知 | 0/2 |

两条原候选路径被原评分器自身规则忽略，保留原始过滤结果。两个目标声明在索引中均可定位，实际发给模型的源码窗口没有覆盖目标方法，因此曝光覆盖为 0/2。增量 Verification 异常使 a1_plus 状态为 `UNSCORABLE_INCREMENT`，没有把相同的候选文件包装成完成补读后的有效效果对照。

本次观察到源码直送、一次原 Reasoning 和新增候选接口的实际运行。验证阶段未完成，新增最终路径及新增位置/CWE 一致命中的效果尚无有效结果。主链按原预算终止与补读验证异常分别保留。

## 交付路径

实验服务器原始目录为 `/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/fasttrack-a1-source-supplement-20261111/j0077-a1-supplement-01/`。完整主链请求和响应在 `main-requests.jsonl`，原始主链轨迹在 `detection/a1_only/trace.jsonl`。增量请求、响应、解析及准入明细均在 `detection/`，原评分产物在 `scoring/`。

本地交付位于 `research/next_stage/results/fasttrack-a1-source-supplement-20261111/j0077-a1-supplement-01/`。其中 `receipts/final-audit.json` 保存最终核查，`receipts/actual.diff` 为相对冻结 A1 的实际差异，`receipts/detection/supplement.json` 和 `receipts/scoring/results.json` 保存状态与结果。检测进程已退出。
