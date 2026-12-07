# A1-Wide1 候选容量修复与封存提议恢复

容量阻断已修复，39 条封存提议已全部重新校验和归档。本次只新增 **6 次原 Verification 请求、115,069 Token**，没有 Discovery、Reasoning、项目源码读取、调用者分析或连接探针。

恢复状态为 **PARTIAL**：24 个真正新增候选中，23 个完成 Verification 并保留待确认，1 个因返回的证据 ID 非法而验证未完成。另有 15 条重复提议。原 12 个候选原样保留；合并已完成部分为 **35 个候选、34 条原 IRIS 计分路径**，相对原结果新增 **23 条路径、0 个命中**。未完成项没有参加评分，不能称为全部恢复验证完成。

## 独立目录与历史边界

实验室目录：

`/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/fasttrack-a1-wide1-20261111/candidate-capacity-recovery/`

原 `j0077-wide1-01` 的代码、检测、评分、费用和总清单均按只读处理，恢复前后重新验证完整 `RUN_SHA256SUMS`，仍为：

`71ab449a6024760dccb3ecc25124f5c4c9a62bb3dc911a1b5288f684591c62e3`

原运行 115 请求、2,143,226 Token、12 候选、11 计分路径、#Detected=0 的记录没有改写。本报告是新增的恢复结果，**不追认旧运行，也不是一次从头重跑的无容量实验**。

## 实际修复

- [candidate_capacity.py](../../src/java_vuln_research/work1_agent/candidate_capacity.py)：移除原候选函数的总数/每 CWE 数量判断，保留原接口、字段约束、源码行与表达式校验、端点身份及去重。`max_candidates` 与 `per_cwe` 明确配置为 `null`，没有换成一个更大的隐藏整数上限。
- [candidate_capacity_recovery.py](../../src/java_vuln_research/work1_agent/candidate_capacity_recovery.py)：只处理已封存提议和源码窗口，Discovery、Reasoning、源码读取及工具入口均禁止调用。
- [fasttrack_wide1.py](../../src/java_vuln_research/work1_agent/fasttrack_wide1.py)：后续宽覆盖入口使用无数量上限的接纳函数。旧运行目录中的版本不变，未启动新的完整实验。

原 Verification 判定未修改，每请求仍最多 4 个候选，只增加分批次数。候选存档与请求上下文分开：本次 36 个存档候选没有整池发送，每次仅发送 4 个新增候选及其引用证据，原 12 个没有再次验证。后续宽覆盖的 Reasoning 只携带明确标识为子集的最近 4 条候选元数据；完整候选池仍用于全局去重、checkpoint 和导出，不截断存档。

修正了分批期间的 checkpoint 接线：即使 Verification 临时只查看待验证子集，checkpoint 仍保存完整候选池。完整差异见 [actual.diff](results/fasttrack-a1-wide1-20261111/candidate-capacity-recovery/delivery/actual.diff)。没有修改冻结 A1 原文件、原工具 Schema、查询、Verification 或 IRIS 评分代码。

## 39 条原提议的恢复依据与结果

每条提议都重新关联到封存的原始响应、请求序号与 request_key、响应中的提议位置、阶段、原容量拒绝事件和当时可用的证据 ID。提议内容逐字段与原响应相等，未改写、补证或使用后来才获得的证据。

校验用源码来自已经封存的带行号工具返回。恢复过程验证每个窗口的 `content_sha256`、连续行号及重叠窗口一致性，只重建已记录的行文本；窗口外保持未知，不访问项目源码树。随后执行原行引用和表达式校验。项目源码只由封存后的独立原 IRIS 评分过程按原逻辑读取。

重新校验得到 **24 个新增、15 条重复、0 个校验拒绝**。15 条重复均与此前恢复出的候选端点重复，没有与原 12 个重复的记录；它们没有增加候选数量或重复 Verification。

| 提议原阶段 | 原容量拒绝 | 保留待确认 | 重复 | 验证未完成 |
| --- | ---: | ---: | ---: | ---: |
| initial | 12 | 8 | 4 | 0 |
| batch-001 | 2 | 2 | 0 | 0 |
| batch-002 | 2 | 1 | 1 | 0 |
| batch-003 | 2 | 1 | 1 | 0 |
| batch-004 | 6 | 2 | 3 | 1 |
| batch-005 | 6 | 4 | 2 | 0 |
| batch-006 | 9 | 5 | 4 | 0 |
| 合计 | **39** | **23** | **15** | **1** |

本次校验拒绝 0、验证拒绝 0、其他判定 0、**新增容量拒绝 0**。历史 `original_status=CAPACITY` 和原 12/4 阈值仅作为来源记录保留，不是新的限制。逐条记录见 [proposals.json](results/fasttrack-a1-wide1-20261111/candidate-capacity-recovery/detection/proposals.json)。

## Verification 与独立费用

| 请求 | 新增候选数 | 已报告 Token | 完成判定 |
| --- | ---: | ---: | ---: |
| 1 | 4 | 23,193 | 4 |
| 2 | 4 | 27,927 | 4 |
| 3 | 4 | 16,339 | 4 |
| 4 | 4 | 17,218 | 3 |
| 5 | 4 | 13,523 | 4 |
| 6 | 4 | 16,869 | 4 |
| 合计 | **24** | **115,069** | **23** |

新增 prompt 为 111,724 Token、completion 为 3,345 Token；所有请求已结算 usage，未知费用预留和未结算请求均为 0。验证耗时约 **211.478 秒**。自动传输重试 0，协议纠正请求 0，新增源码工具调用 0。读取/连接/写入/连接池为 180/15/30/15 秒，completion 上限 4,096；保留总截止。预留和实际 usage 分别记录，没有用实际量改写旧费用或设置误差倍率。美元实付账单未提供。

24 个候选各仅被发送一次，正常 6 批；冻结配置最多允许原 A1 的一次协议纠正轮/批，即实际恢复配置最多 12 请求，不是候选数量上限。配置见 [config.json](results/fasttrack-a1-wide1-20261111/candidate-capacity-recovery/detection/config.json)，逐请求账本见 [requests.jsonl](results/fasttrack-a1-wide1-20261111/candidate-capacity-recovery/detection/requests.jsonl)。

唯一未完成项为 `bcand-7dd4c644128477e3335fe2dc`，来源于原 batch-004、第 86 请求。模型返回 RETAIN_UNCONFIRMED，但引用了不存在的 `bsrc-64fe7f0e7d33e05146f9d29`，原校验记录 `Invalid review or missing source citation.`。供给的实际 ID 是 `bsrc-64fe7ff0e7d33e05146f9d29`；没有因二者相似就替换或补写。该项保持 **VERIFICATION_INCOMPLETE**，不当作验证拒绝，也没有混入新增或合并评分。原始条目和诊断见 [incomplete-review-diagnostic.json](results/fasttrack-a1-wide1-20261111/candidate-capacity-recovery/incomplete-review-diagnostic.json)。

完整候选存档与 checkpoint 均为 **36** 个；合并导出为原 12 加已完成并保留的 23，即 **35** 个。CWE-22/94/78/79 的存档数分别为 7/10/13/6，保留数分别为 7/10/13/5。减少的一项仅因验证未完成，非容量截断。

## 封存后的独立评分

恢复检测输出先独立封存，再读取标签和调用未经修改的原 IRIS。原 12 个候选在独立复制文件中重算，原始评分字段与旧结果完全相等；原文件没有改写。新增和合并只评分已完成部分，机器状态明确为 `SCORED_COMPLETED_SUBSET_ONLY`。

| 评分范围 | 候选 | 原 IRIS 路径 | #Detected | FDR | F1 | 位置命中 | CWE 一致命中 | 语义确认 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 原结果 | 12 | 11 | 0 | 1 | 0 | 0 | 0 | 0 |
| 本次新增已完成部分 | 23 | 23 | 0 | 1 | 0 | 0 | 0 | 0 |
| 原结果 + 新增已完成部分 | 35 | 34 | 0 | 1 | 0 | 0 | 0 | 0 |

新增路径 **23**，新增命中 **0**。原评分器仍按原规则忽略原集合中的一条路径，未修改分母；未完成的一项没有被评分成有效阴性。FDR=1 是该基准口径，不能据此声称全部条件候选都已被语义证伪。保留待确认也不升级为语义确认。本次没有新源码曝光，原目标正文覆盖 **0/2** 不变。评分原始输出见 [results.json](results/fasttrack-a1-wide1-20261111/candidate-capacity-recovery/scoring/results.json)。

## 必要检查与交付

针对性检查实际运行并通过：

1. 第 13 个总候选和同 CWE 第 5 个候选正常接纳；同一 CWE 连续接纳 25 个。
2. 13 个待验证候选严格按 4/4/4/1 调用原 Verification，不发送原候选。
3. 分批期间每次 checkpoint 均保留 25 个，最终合并导出仍为 25 个。
4. 原候选函数与新函数的语法树比较，差异仅为删除数量判断；非法来源引用和封存源码篡改仍被拒绝。

服务器完整工程回归 **325 passed、1 skipped**，日志见 [engineering.log](results/fasttrack-a1-wide1-20261111/candidate-capacity-recovery/engineering.log)。跳过的是缺少实验室参考文件的回归，实际原 IRIS 评分已执行。

恢复代码清单 SHA-256：`e09752d6538724469220b31f48a2cb013b21f60c5838c2307d37474a949ca028`。

恢复检测清单 SHA-256：`2f65891f4e4f1eaf5701f1b0e242dbe6822defdc49382f8e636eba02093d9008`。

完整归档 `recovery-artifacts.tar.gz` SHA-256：`cdf952ee8131b6c53b551b0577f24eb5a0eb3342eb3954f8640e288da4ba992e`；服务器总清单为 `7d206153d7b4ff6792477c6b8ec4a7cb782bf07282240af14d0f234785ddeae8`。完整历史请求关联、实际验证消息、原始响应、usage、判定和代码保留在实验室独立目录；凭据未进入日志。

容量修复成立，旧提议新增形成 23 条计分路径；本次恢复没有新增命中，且保留 1 个明确未完成项。没有自动重发该项，没有启动完整新实验。
