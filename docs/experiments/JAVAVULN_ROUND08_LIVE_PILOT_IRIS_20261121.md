# Round08 真实 Pilot 与 IRIS 结果

2026-11-21，依据用户明确启动指令，使用 OpenLux `gpt-6-luna`、`medium`，按 Curekit → Perfecto 顺序运行。最终结果为 **TWO_PROJECT_DIAGNOSTIC_GATE_NOT_MET**，未放宽证据门槛。

| 项目 | 累计实际请求 | 实报Token | 工具动作 | 累计运行秒数 | 候选/复核 | IRIS路径/TP | 停止原因 |
|---|---:|---:|---:|---:|---|---|---|
| Curekit | 28 | 280441 | 109 | 777.996 | 0/0 | 0/0 | MODEL_BUDGET_EXHAUSTED |
| Perfecto | 17 | 207904 | 75 | 544.322 | 0/0 | 0/0 | 最终请求体超过16000 Token |

累计运行秒数包括各付费尝试的进程运行时间，不包括离线修复/测试和项目排队时间；各阶段起止时间及账本均已保存。累计 **45 次真实请求、488345 Token，全部结算**，包含初始和中间故障轮，未重置每项目28请求、300k Token、128工具、1200运行秒的预算。原预算内接续检查点，没有将历史响应作为新模型结果复用。

两项目均为 `CLOSED_BOUNDED_PARTIAL`，分别保留11/5个未决假设及60/132个未调查批次，不能称为完整扫描。

最终输出冻结并验证哈希后，独立进程才读取标签，使用未修改的原始IRIS方法交集和原始过滤规则评分：**#Detected 0/2，CWE一致命中0/2，AvgF1=0，AvgFDR=N/A**。两项目均零输出路径，不进入FDR分母。严格确认数0。

运行中实际出现并修复了字符串gap、结构化Unknown、证据ID/关系ID混用、空/截断JSON、非法工具参数导致整例中止等协议问题。修复保持未知项为OPEN；无效更新和论证失败关闭；非法工具动作不执行；已结算费用保留。最终修订的完整回归 **754 passed**。新增变化集中在7个已有Round08模块/测试文件，见修改清单及补丁；旧快照和所有失败轮保留。根工作区既有受跟踪文件差异字节不变。

本次并非已有候选被IRIS过滤：Curekit21条、Perfecto12条已记录论证结果均为 `LEAD / NO_VIOLATION_ARGUMENT`，正式claim未形成；另有7/3次无效更新被拒绝。实际Pilot新原生CodeQL/Joern执行数为0，使用了验证过的冻结关系查询、源码读取及证据回读，不能把离线原生查询验收计成本次新执行。

同修订额外真实HTTP对照、新留出及全量实验未运行。历史HTTP对照仅保留为历史，不能据此宣称完整分层晋级或独立泛化成绩。未追加请求、提高16k请求体上限、删除关键Unknown/Guard或强行提交候选。

已保存并验证1267个归档清单条目、本地/实验室代码一致性、所有冻结输出、源码/图/数据库core和原始评分器哈希。

- [完整报告](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/live-delivery-final/delivery-live/FINAL_REPORT.md)
- [原始IRIS结果](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/live-delivery-final/delivery-live/PAIR_IRIS_RESULTS.json)
- [管线断点诊断](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/live-delivery-final/delivery-live/PIPELINE_BREAKDOWN.json)
- [修改清单](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/live-delivery-final/delivery-live/CHANGED_FILES.json)
- [补丁](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/live-delivery-final/delivery-live/PATCH.diff)
- [完整交付包](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/round08-live-pilot-iris.zip)

实验室目录：`/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/open-world-standalone-round08-20261121/revisions/live-protocol-03/`。

最终代码身份：`74fd97802b60c2fa333681b428f637903903f68fa727f07f2b34878b374b5b2c`。
交付包SHA256：`002a420f00f0e087ded7c4181e7b289d2a34f8c1cc78e40b7a09e74d9742cc11`。

下一项允许工程任务：仅依据冻结响应和证据缺口离线诊断schema兼容、未知项分层及活跃证据选择。评分后没有再次进入检测器；不改写已冻结结果，不自动追加付费实验或扩量。
