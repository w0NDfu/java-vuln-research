# 取消固定最终预算预留：交付报告（2026-11-25）

## 结论

已按指定文档取消生产控制器中的固定4请求、4份最大Prompt+Completion Token预留及Reassessment剩余请求必须大于4的限制。当前可执行工作共享剩余硬预算，策略版本为 `NO_FIXED_FINAL_RESERVE_V1`。

本次仅做策略变更和离线验证：**新增付费模型请求0，新增模型费用Token 0；未启动检测实验、项目重跑或基准评分。** 这不是检出效果验收。

## 实际代码与入口

新实验室目录：`/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/no-final-budget-reserve-20261125/`。

实际执行的源码根是该目录的 `runtime`；测试审计记录了Python实际加载的controller路径。`runtime-red`只保留旧版对照，内容哈希未改。新项目入口 `live_main_controls.py` 的 `R=D/'runtime'` 指向新代码，且显式使用 `historical_replay=False`。本次没有运行其模型阶段。既有案例后续恢复必须携带原账本和活跃时间，不能将新项目入口当作同一案例的预算重置入口。

本地对应目录：`F:/ForGithub/java-vuln-research/.codex-transfer/no-final-budget-reserve-20261125`。代码manifest SHA256：`51af995ee8ae1915d7031b5b6887100d5b9b0577538af98451c78d1e3185db5a`。

## 改动文件

运行时仅改两文件：

- `open_world/behavior_controller.py`：删除生产Final Reserve前置过滤、选中任务前的请求/Token门禁、无ASSESS时的预留停止条件及Reassessment的`>4`限制；新运行记录策略版本和结果字段；可写历史副本追加策略迁移事件，保留原计划；冻结输出禁止原地迁移。
- `open_world/coalesced_scheduler.py`：预算计划改为动态软目标，最终请求/Token预留和buffer请求均为0；提供策略元数据和保留旧值的幂等迁移函数。

新增 `runtime/tests/unit/test_run_budget_policy.py`。更新5份直接断言旧预算规则的相关测试：`test_action_repair.py`、`test_postmortem_repair.py`、`test_core_operations.py`、`test_investigation_dispatch.py`、`test_final_static_planning.py`。没有修改计划schema、Native Provider配置、CodeQL/Joern查询、Assessor、Candidate Adapter或IRIS。

历史回放分支的末两请求选择规则保留；它在生产路径提前返回后的历史`choose()`分支使用。`choose/coalesce/finish`以及controller的`step/export/readiness/drain` AST均与旧版一致。

## 保留的硬保护

每项目仍为28次请求、300,000 Token、1,200秒、128次工具操作；每请求实际Wire Prompt仍不得超过16,000 Token。实际请求的Prompt+Completion Cap+估算误差预留、未知费用holds、未结算请求禁止自动继续、跨版本累计费用保护均保留。

`standalone_transport.py`、`iteration_budget.py`及证明核心文件哈希未改。`can_reserve_verification()`继续计算当前实际复核Wire是否能容纳，不持有未来预算。候选通过原适配器后才触发后置Verification，不能容纳则保存READY_PENDING_VERIFICATION并保留UNCONFIRMED。证明层原有的前置invariant_review仍按原协议执行，没有为取消预算预留而移动或跳过证明要求。

## 验证结果

- 专项19项全部通过；同一测试对旧版为6失败、13通过。
- Controller相关回归742项通过，8项明确排除；19项专项包含在742项中，不相加。
- 独立末槽控制：27个TEST_ONLY历史请求后，完整控制器选择并执行第28个INVESTIGATE模拟请求；结算成功，原账本前缀保留，第29次请求发送前被MODEL_BUDGET_EXHAUSTED拒绝。
- 模拟19,063 Token hold继续占用预算；未结算请求、28请求、300k Token、1,200秒、128工具、过大Prompt均有发送前/执行前拒绝控制。
- READY Assessment优先级、无新证据NO_NEW_EVIDENCE、即时复核准入及预算不足时PENDING/UNCONFIRMED均有测试。
- 历史策略迁移保留原值，重复初始化不重复迁移；冻结目录不能原地改写；原真实账本及冻结哈希核验未变。

8项排除逐项记录于 `DESELECTED-controller-04.json`：5项合成标签/评分集成测试按本次“不读取标签、不运行评分”的范围排除；另3项旧计划fixture测试在不可变旧版中同样失败，已保存 `legacy-red-01.xml`，与本次预算变更无关。本次没有扩展修复它们，也不宣称全仓所有测试通过。

早期失败记录保留：两项候选边界模拟最初缺少assessment父对象，修正TEST_ONLY fixture后通过；测试包先后补齐原有共享导入和恢复辅助文件；初轮Controller回归有上述缺失依赖、评分入口和旧fixture失败。最终结果采用targeted-02、controller-04及末槽模拟02，不将失败尝试记为成功。

所有pytest进程在独立无网络namespace及原文件系统只读的bwrap中执行，Python网络策略为OFFLINE。没有加载服务凭据，没有连接模型服务。文件访问审计未发现基准真实标签或补丁访问；初轮曾尝试一个缺失的合成评分脚本，该脚本没有执行，最终回归已排除这5项。工程单测中的合成期望不作为基准标签或检出结果。

## 账本、产物与限制

原案例19请求 / 261,496 Token、856.3668066648534秒及原冻结保持不变。已知历史累计332请求 / 4,349,638已报告Token、5请求 / 115,096 Token未结算预留原样保留，未重新结算或清零。本次模拟请求不进入真实实验累计。

已生成要求的INPUT_LOCK、策略前后对照、CHANGED_FILES、PATCH、BUDGET_POLICY_AUDIT、测试结果、硬上限负例、无固定预留控制、无模型网络/无标签/无IRIS改动审计、CODE_SHA256和SHA256SUMS。另有纯策略副本的迁移预览，未恢复或运行真实检测器。

预算可以在候选出现前被其他有效任务消耗，终局评估或复核不再保证必有4个固定槽位；剩余硬预算不足时必须保留PENDING或未完成状态。没有改变完整论证、原候选门禁、Independent Review和确认要求。

未完成操作：真实模型续跑、检出效果检验、后续原生计划执行和既有3项过期fixture修复均不属于本次执行范围，未记作完成。下一项允许工作是按新的策略和原累计账本准备后续运行配置；真实模型阶段需在后续明确运行指令下进行。
