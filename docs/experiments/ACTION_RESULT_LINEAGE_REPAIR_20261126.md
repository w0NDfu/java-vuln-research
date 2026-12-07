# 去重动作的请求者回执修复（2026-11-26）

本轮完成独立的离线工程修复：自动任务或其他模型任务已执行过的动作被再次请求时，保留执行去重，同时分别向合法请求者交付已有结果。没有新增模型请求、重新评分或修改 q18 冻结产物。

## q18 实际核查

原检查点仍为实验室 `source-snapshot-contract-20261126/controls/case-a-q18`。本轮开始核验 344 份冻结文件一致，没有相关运行进程。当前案例保持 15 次真实请求、247,532 Token，完整论证和候选均为 0。

q18 的 3 项已完成动作中，只有 1 项有模型请求者；该请求者已有 PENDING 结果回执及 QUEUED 回访任务，尚未访问。其余两项为自动静态查询，无模型请求者。已完成动作没有缺失请求者回执；另外有 1 项动作待执行。因此，本次发现的去重缺陷尚未证明在 q18 触发，也不能解释或宣称改善其零候选。

## 缺陷及改动

原 ActionQueue 保存了每次请求的 occurrence，但执行记录的 origin 只保留首次来源。结果回执只检查首次来源，且只以 action_id 为键，造成两种丢失：自动动作先执行、模型稍后请求时没有回执；多个模型任务请求同一动作时只保留第一个请求者。

新代码从已有 occurrence 恢复明确的模型请求者，并核对任务的行为与性质归属。结果回执按动作与请求任务分别保存；原回执键、交付状态和分页偏移不重置。已完成动作被再次请求时立即登记缓存结果，无需再次执行工具或等下一次重启。缺失任务、归属不符的来源不会推断成合法请求者。

`completed_model_actions` 仍按唯一执行动作计数；`delivered_results` 和 `pending_result_deliveries` 按请求者结果回执计数。多个请求者共享一项执行时，这两种口径可以不同。

修改位于本地独立快照 `.codex-transfer/action-result-lineage-20261126`，未合入主源码：

- `runtime/src/java_vuln_research/work1_agent/open_world/action_feedback.py`：请求者恢复、回执去重和唯一动作计数。
- `runtime/src/java_vuln_research/work1_agent/open_world/behavior_controller.py`：已完成动作重用时登记回执。
- `tests-v2/test_action_result_lineage.py`：六项无害算术夹具回归。
- `tests-v2/conftest.py`、`offline_lineage_tests.py`：沿用默认控制器与隔离测试入口。
- `CODE_SHA256.json`：更新独立快照的身份清单。

其他 415 项 runtime 文件不变。查询、证明校验器、候选适配器、评分代码、模型配置、一次纠正限制及预算上限均未修改。原 tracked diff 保持一致。当前 runtime manifest SHA-256 为 `422ab4ae54634ca4f54acc338d542eb4f9f1ee9ea3a9bbb9d6ec31c2e391a974`；实验室与本地 399 份 Python 源码、测试及驱动文件逐一核验一致。

## 验证

实验在实验室独立目录 `experiments/action-result-lineage-20261126` 执行，使用禁网 namespace、只读基底和该目录的可写绑定。测试只用脚本响应与无害算术源码，实际模型请求为 0。

旧版有效红测试 `red-02`：5 项失败、1 项通过。修复版定向测试 `typed-01`：6 项通过，覆盖缓存结果反馈、多请求者共享执行、原已交付回执不重置、持久 occurrence 恢复幂等、缺失或错误归属拒绝，以及默认控制器实际交付并结束。

首次 `red-01` 在测试启动前因独立目录缺少 INPUT_LOCK.json 失败，没有执行测试。随后逐字节复制原实验的锁文件并保存复制收据，以 `red-02` 为有效红测试；未重算或放宽隔离锁。

完整 Controller 回归 `controller-01`：825 项通过、8 项原排除、0 失败、0 错误，耗时 209.90 秒。六项新回归包含在 825 项中，不能相加；8 项排除沿用既有 5 项合成评分集成及 3 项旧无效计划 fixture，不宣称全仓无排除通过。原有 jsonschema 弃用警告保留。有效测试的网络日志只有隔离安装事件，访问日志没有标签、补丁或凭据访问拒绝事件；原始详细日志及其哈希留在实验室。

本轮结束再次核验 q18 的 344 份冻结文件一致，新旧 runtime 各 417 项文件通过清单校验，无相关测试进程残留。请求账本及历史评分保持原样。

## 保存产物与接续边界

附件位于 `reports/action-result-delivery-audit-20261126`：`INITIAL_Q18_AUDIT.json`、`Q18_REQUESTER_RECEIPTS.json`、`INITIAL_TRACKED_DIFF.patch`、`PATCH.diff`、`CHANGED_FILES.json`、`SOURCE_PACKAGE_FINAL.zip`、`FINAL_VALIDATION.zip` 及展开的 `validation-evidence/`。最终状态及检查点写入 `CHECKPOINT.json`，附件校验写入 `SHA256SUMS`。原始数据、数据库和详细实验日志留在实验室。

未完成：当前代码的实模型效果验证、完整漏洞论证及独立复核、同版本正负控制对、公开基准和额外留出验收、跨 CWE 和全量实验。历史被安全审核中止的操作保持未完成，本轮未重试。

下一项允许工程任务：在独立副本中离线核对 q18 回访任务的实际结果分页和上下文交付，记录动作接纳、执行、交付与证据充分性的不同状态。保持原账本及未知项，不能由本次六项算术回归推断漏洞检出提升。
