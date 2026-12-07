# 评估缺口逐项处理修复与接续验证

2026年11月26日。已修复坏缺口导致整份评估响应回滚的问题，完成797项工程回归、真实付费响应零请求重放和一次修复后实模型续检。完整漏洞论证与候选仍为0，未建立检出提升或发布验收。

## 实际故障与修复

本次先核验原对话之后留下的q05检查点：4次请求、62,844Token，120份冻结文件一致，已有2项性质和1条违规假设。新增只读检查点审计，核对状态计数、父子账本前缀、费用增量、代码身份与活动时间继承，并在接续准备入口执行。原tracked差异保持逐字节一致。

沿原账本续检到q08时，模型返回两项new_gaps，把claim_impact枚举误写成了说明文字；还提出两项max_results=50的搜索。逐项处理器原本已拒收这些项，但argument为null的分支随后再次整批调用add_gaps，抛出“Unknown claim impact”。响应事务整体回滚，任务成为PROTOCOL_UNRESOLVED，接纳/拒收回执均未提交。费用仍已结算，不能称这次响应已正常消费。

修复只删除这条重复的、绕过逐项回执的new_gaps处理。原apply_validated_updates继续逐项接纳或拒收；非法claim_impact、相互冲突的材料要求、超界搜索仍被拒绝，不自动纠正、不缩小参数，不消除未知项。416个其他运行时文件哈希未变，严格评估器、原子证明校验、查询、候选适配器和模型配置均未修改。

## 改动文件

源码位于本地独立快照`.codex-transfer/gap-item-isolation-20261126`，尚未合入主源码。

- `runtime/src/java_vuln_research/work1_agent/open_world/behavior_controller.py`：删除null论证分支中重复处理new_gaps的调用。
- `tests-v2/test_gap_item_isolation.py`：4项回归，覆盖ASSESS已保存响应重放与INVESTIGATE默认处理，以及非法影响字段和冲突材料两种情形。
- `tests-v2/conftest.py`、`offline_gap_tests.py`：声明本轮测试使用默认处理器，接入现有隔离回归入口。
- `replay_gap_response.py`：按原始请求、上下文、响应哈希重放已付费q08响应；禁止模型调用并保留原冻结和账本。
- 前一工程任务的`checkpoint_audit.py`、`http_quantum.py`、`http_checkpoint.py`及审计测试保留在当前快照，差异和结果另见`reports/checkpoint-continuation-20261126`。

运行时manifest文件SHA256为`7fa0ab014d5aa4f123d093e44bcfe33ae4c7bb5e9d484368dc44bd096743f0e9`。本地与实验室388份Python源码、测试和驱动文件逐一哈希匹配；其他运行时资源由417项runtime manifest核验。原tracked差异未改变。

## 完成的测试

有效红测试red-02在旧版复现4项事务回滚失败，修复版typed-02为4项通过。单次完整Controller套件797项通过，8项沿用既有排除，包含上述4项及此前13项检查点审计测试，数量不相加。前一轮793项通过是上一版本结果。

8项排除沿用5项合成评分集成和3项旧版无效计划fixture记录，不宣称全仓无排除通过。测试在实验室无网络namespace和只读基底中执行，独立目录可写。原有jsonschema弃用警告保留。

初次typed-01的ASSESS测试被正常readiness门禁提前挡下，导致测试辅助读取空outcome；已改为实际声明的保存响应重放路径，未放宽生产门禁。red-01、typed-01失败记录保留，以red-02、typed-02和controller-01为有效验收证据。

## 模型与重放结果

| 阶段 | 本次新增请求 | 本次新增Token | 实际结果 |
| --- | ---: | ---: | --- |
| q06 第二条假设提出 | 1 | 9,587 | 假设接纳，无拒收 |
| q07 定向补查 | 1 | 19,252 | 未决评估提交，保留未知项 |
| q08 评估 | 1 | 18,363 | 响应完整且费用结算，但消费因重复入库失败；原失败冻结保留 |
| q09 修复后原响应重放 | 0 | 0 | 4项非法内容分别拒收，未决评估成功提交，原请求不重发 |
| q10 修复后真实补查 | 1 | 15,588 | 完整结算；未决评估提交，两项超界动作独立拒收，无整份回滚 |
| 本次合计 | 4 | 62,790 | 全部新增付费请求结算 |

q09的185份冻结文件和q10的205份冻结文件通过完整性审计；父子账本、代码身份和计数一致。审计PASS仅表示产物及账本完整，不表示已证明漏洞或通过效果验收。

q10实际交付了action_admission_feedback，包括此前max_results=50的原动作和拒收原因；action_schema同时明确整数范围1至12。模型本次改成20，仍被原验证器拒收。一轮纠正已标记DELIVERED，没有重置同一假设与证据版本的纠正次数。不能称参数纠正成功，也不能把该次补查当作完成了搜索取证。

## 当前检查点与费用

最新实验室检查点：`/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/gap-item-isolation-20261126/controls/case-a-q10`。本次结束核验时无相关运行进程。

当前案例累计8次真实请求、125,634已报告Token、434.6098801390035秒活动时间；当前案例未结算数及hold均0。总硬上限仍为28请求、300,000Token、1,200秒和128工具操作。gpt-6-luna / medium仍只是已授权的开发替代配置。

检测状态为10项行为、2项性质、2条违规假设、0项完整论证、0条候选、10项待办任务和1项排队动作。停止原因为PAUSED_AFTER_COMPLETE_MODEL_STAGE，是主动保存的阶段边界，不是完整检测终局。没有在部分运行上重新评分或读取标签，最近完整HTTP正例的历史F1=0保持。

已知历史累计为343真实请求、4,524,880已报告Token；另有历史5请求、115,096Token未结算预留，继续单列。各检查点中复制的旧账本不重复相加。

## 保存产物与未完成操作

附件位于`reports/gap-item-isolation-20261126`：

- `FINAL_DELIVERY_VERIFIED.zip`与`verified-evidence/`：有效红绿测试、797项回归XML、隔离/排除记录、原响应重放回执、模型结算、父检查点审计和最终冻结审计。
- `SOURCE_PACKAGE_FINAL.zip`：当前源码、测试和复现入口；`SOURCE_PACKAGE.zip`保留最初上传版本及旧版红测试代码。
- `PATCH.diff`、`CHANGED_FILES.json`、`CODE_SHA256.json`、`BASELINE_CODE_SHA256.json`、`DRIVER_SHA256.json`、`PROOF_BOUNDARY_PRESERVATION.json`和`WORKTREE_PRESERVATION.json`：修改范围和来源身份。
- `CHECKPOINT.json`与`SHA256SUMS`：接续状态与交付附件校验。

首次交付源码清单误含测试运行生成的临时Python夹具，导致本地核验找不到这些临时文件；原包保留，清单范围改为runtime、reporting、tests-v2和顶层驱动后，388份源文件匹配。该交付问题没有修改实验源码、冻结或成绩。

未完成：合法搜索动作的实际模型纠正、关键适用性及传播补证、完整论证与独立复核、同版本正负控制对、公开基准和额外留出验收、跨CWE与全量实验。原生provider在当前控制中未配置，预览仍不等于原生执行。历史安全审核中止轮次继续保留为未完成，不记为本次完成。

下一项允许工程任务：离线核对参数拒收诊断是否明确携带实际值与允许范围，并检查已消耗的一次纠正和剩余排队动作；保留原上限、未知项、预算和纠正次数，先验证新的有界取证路径再发模型请求。不重新发送q08已付费请求，不自动扩大样本。
