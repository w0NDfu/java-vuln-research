# 适用性与材料未决的根因定位及修复

2026年11月26日。本轮沿 q21 冻结证据定位并修复三个可复现的工程阻塞点，不以增加 Token 代替修复。改动在独立快照 `.codex-transfer/material-answerability-repair-20261126`；本轮没有模型请求、工具取证执行、标签读取或重新评分，原实验室 q21 389 份冻结文件保持一致。

## 零候选停在哪里

冻结产物中有 4 条待验证假设，3 项最终评估均为 `argument=null / NO_VIOLATION_ARGUMENT`，没有形成可交给独立复核或候选适配器的完整论证。它没有在候选排序或导出环节丢失已有完整候选。

27 项缺口中有 16 项停留在 `UNKNOWN_UNCLASSIFIED`、5 项显式外部材料要求、4 项数据传播问题及 2 项其他问题。5 项显式材料要求来自冻结的 `010-assess` 响应更新，包含业务契约、部署配置和版本信息；不是本轮根据标签新加的要求。需要区分材料真实缺失与代码把本可验证的源码事实一并挡住。

## 三个已复现的工程阻塞点

1. **默认未分类值绕过了分类器。** `gap()` 默认填入 `UNKNOWN_UNCLASSIFIED`，而该值又注册在 GAP_QUERIES 中。原判断只对“不在注册表中的 kind”运行问题路由规则，导致默认未知项不会按调用者、传播、源码观察等问题进入对应路径，直接落入外部材料占位能力。

   修复将这个哨兵值排除出“显式 canonical kind”，未知问题执行原有分类规则，无法识别的问题保留为有界源码观察。恢复独立副本时重新分类旧哨兵值，保留 gap_id、问题、影响、原子声明、证明和证据版本；仅重排旧的材料等待类任务，不恢复 BUDGET_DEFERRED 任务。

2. **父材料要求连带禁止局部源码进展。** 原 planner 对显式材料要求的所有原子声明统一返回 WAITING_FOR_MATERIAL；`apply_atomic_resolution()` 也在查看选中的原子声明前直接拒绝整项。这使已交付源码能支持的 SOURCE_FACT_ESTABLISHED 同样无法被接纳。

   修复按原子声明处理。缺失外部材料时，只允许一次有界 SOURCE 观察，已有 pending、完成或失败的读取不自动重做；不启用编译查询或用静态关系代替部署材料。通过原有快照、整行见证和实际交付校验的 SOURCE 子声明可以成立，但外部适用性、权限、运行时和材料要求继续 OPEN。即便旧 gap 恰好只有 SOURCE 子声明，也不会因此关闭外部材料父问题。

3. **模型缺口目录没有交付已有材料要求。** 实际 `017-investigate/semantic-context.json` 的 unresolved_gap_catalog 没有 `required_material` 和 `answerability`。模型看到 EXTERNAL_MATERIAL_REQUIRED 类型，却无法从该目录得知到底已登记了业务契约、版本还是部署配置；这与重复提出材料要求及冲突更新相符，但不能由离线检查断言某次模型回复的心理原因。

   修复在每项缺口目录中交付这两个字段，并明确局部源码子声明与外部父要求的不同作用。提示要求保留现有材料类型，不把重复提出同一要求当成新增证据。

## 在真实冻结证据上的离线验证

在实验室独立副本 `offline-q21-route-probe` 上禁用模型和工具调用，使用原源码及生产者绑定：

- 16 项旧哨兵缺口全部重新分类。整体分布变为 OTHER_QUERYABLE 14、DATA_PROPAGATION 6、CALLER_ORIGIN 2、EXTERNAL_MATERIAL_REQUIRED 5；没有删除问题或更改证明状态。
- 5 项材料缺口均获得仅用于局部事实的 1 项源码观察计划。其业务／部署／版本要求保持 OPEN，没有生成候选。
- 对同一个已交付源码头部赋值事实构造明确标注的工程诊断提案：旧版报 `Required external applicability material remains unavailable`；修复版接纳 SOURCE 子声明，外部父问题和 APPLICABILITY 子声明仍 OPEN。
- 新目录交付全部现有材料字段；原实际目录缺失这些字段。原 17 次请求、276,766 Token、账本字节和 BUDGET_DEFERRED 状态保持不变。

该诊断提案由工程检查构造，不是模型输出、不是检测新发现，也没有写回原 q21。它证明被错误阻止的局部进展可以通过同一组证据校验，不证明现实部署中的消费者行为、攻击者控制或完整传播链。

## 改动范围

runtime 改动 6 项：`gap_classifier.py`、`behavior_controller.py`、`investigation_planner.py`、`proof_bundle.py`、`context_split_planner.py` 和 `invariant_inference.py`。其余 411 项 runtime 文件不变。

新增 `tests-v2/test_material_answerability.py` 的 15 项回归、隔离入口 `offline_material_tests.py` 及冻结证据诊断 `audit_frozen_material_routes.py`。`tests-v2/conftest.py` 保持这些测试使用默认控制器。

更新了 `test_material_refinement.py` 和 `test_action_bounds_material.py` 中原先“材料要求禁止所有源码观察”的期待，改为明确检验“只准一次 SOURCE_OBSERVATION_ONLY、编译查询仍不执行、外部要求仍未决”。没有新增测试排除，也没有修改字段冲突拒收、证据哈希、整行源码校验、关系真实性校验、独立评估器或候选适配器。

当前 runtime manifest SHA-256 为 `1dabb4eb12c16a68bbea4067e2a6f6f2e8e71df132d3903c453dd8b4efced0b0`。原 tracked diff 保持不变，源码尚未合入主目录。

实验室与本地 404 份 Python 源码、测试和驱动文件逐一核验一致；新旧 runtime 各 417 项文件通过相应身份清单核验。

## 回归结果

完整的 15 项有效红测试 `red-02` 为 11 失败、4 通过；修复后定向 `typed-01` 为 15 项通过。更早 `red-01` 使用尚未补齐目录及预算恢复检查的 13 项集合，为 9 失败、4 通过，原记录保留。

新回归覆盖默认哨兵路由、持久状态恢复幂等、预算延期任务不重启、显式材料下的有界 SOURCE 计划、局部事实接纳但父问题不关闭、错误哈希／未交付源码／错误行号／源码伪装适用性继续拒绝、默认响应事务的局部接纳及真实材料元数据交付。

首轮完整 Controller 回归 `controller-01` 为 839 项通过、1 项失败、8 项原排除。唯一失败来自 `test_action_bounds_material.py` 仍期待禁止所有源码观察，与本轮明确修改的局部观察契约冲突；已更新为检查唯一 SOURCE 观察及外部子声明继续 WAITING_FOR_MATERIAL，原未知项与零候选检查保留。首轮失败证据保留，最终有效完整回归以 `controller-02` 的 JUnit XML 为准。

最终 `controller-02`：**840 项通过、8 项原排除、0 失败、0 错误**，耗时 224.51 秒。15 项新回归包含在 840 项内，不额外相加。8 项排除仍是原 5 项合成评分集成和 3 项旧无效计划 fixture，没有扩大排除范围；不宣称全仓无排除通过。原 jsonschema 弃用警告保留。网络隔离日志仅有安装事件，访问审计没有标签、补丁或凭据拒绝事件，详细日志和哈希保存在实验室。

## 保存产物与未完成事项

附件位于 `reports/material-answerability-rootcause-20261126`：初始冻结状态审计、两版本红绿验证、`PATCH.diff`、`CHANGED_FILES.json`、`SOURCE_PACKAGE_VERIFIED.zip`、`FINAL_VALIDATION.zip` 及 `validation-evidence/` 中的冻结证据路由诊断、原始 JUnit XML 和测试日志，另有最终 CHECKPOINT／SHA256SUMS。`SOURCE_PACKAGE_FINAL.zip` 保留首轮完整回归前的版本，其 action-bounds 测试仍有旧期待，最终可复现版本以 VERIFIED 包为准。原始源码、数据库和详细访问日志留在实验室，凭据未进入交付。

这些修复解决已复现的分类、局部证据接纳和上下文交付阻塞。**它们不能把实际缺少的部署、消费者、版本材料自动变成已证实事实。** 当前配置只授权 SOURCE／STATIC_RELATION 生产者，不能由读取源码自动供应已验证的外部契约或实际运行材料。

未完成：修复版本新的真实模型效果验证、完整论证和独立复核、同版本正负控制与公开／留出验收、跨 CWE 和全量实验。原模型运行的零候选结果保持不变，不能用工程诊断覆盖它。

下一项允许工程任务：逐项审计剩余外部适用性要求与当前声明范围的对应关系，明确每项需要的实际证据生产者，区分声明必要条件、源码可证明部分与部署未知部分。继续保持原预算终止与历史安全中止记录，不通过删除未知项或伪造材料制造候选。
