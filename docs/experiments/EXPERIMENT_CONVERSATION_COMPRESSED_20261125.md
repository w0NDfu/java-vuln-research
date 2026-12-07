# 实验对话压缩接续摘要

日期：2026-11-25。来源：[压缩实验对话并迭代实验](codex://threads/01a20e1a-d17d-77e3-a658-1070e16fb7f6)。覆盖该对话全部可读取轮次，以末尾状态为准。

当前仍为零候选，尚无检出效果提升。最新正例已经提出 2 条性质、1 条违规假设，并取回类型化关系；实际模型评估尚未完成，阻塞转移到评估上下文超限与重复拆分。601 项通过是工程回归数量，不是实验样本数量。

本次仅压缩并保存交接信息，未启动实验、调用检测模型或访问服务器。以下实测数来自原对话及本地已有检查点，不代表本次重新核验服务器结果。

## 实验费用与结果

| 范围 | 真实模型请求 | 已报告 Token | 说明 |
| --- | ---: | ---: | --- |
| 恢复的前序历史控制 | 24 | 304,976 | 已包含于前序累计，不再加到本对话新增 |
| 本对话前两轮控制及输出截断恢复 | 42 | 548,801 | 全部结算，零候选 |
| 后续性质提出修复及关系补充续跑 | 28 | 376,448 | 全部结算，零候选，评估未完成 |
| 原对话新增合计 | 70 | 925,249 | 42 + 28，不能再叠加各检查点累计 |

后续 28 次包含性质修复控制的 25 次 / 334,108 Token，剩余为续跑新增 3 次 / 42,340 Token（差额计算）。
根据前序累计 148 次 / 1,857,788 Token，加上该对话新增，可算得已知累计 218 次 / 2,783,037 已报告 Token；这不是本次重查账本的结果。
历史另有 3 次未结算、63,138 Token 预留，最后已保存检查点仍保留该状态；不能清零、算作实耗或声称已结算。

前两轮正例已独立评分，F1=0；负例零输出不等于防护反证完成。最新续跑没有已完成评估、独立复核或通过验收的证据。不得把中断或上下文失败计作检测阴性。

## 已完成工程工作

运行时代码均在本地 `.codex-transfer/` 独立快照中修改，尚未合入仓库主源码。旧工作树保留。

| 快照 | 主要改动文件 | 验证与证据限度 |
| --- | --- | --- |
| `main-source-contract-20261124` | `runtime/src/java_vuln_research/work1_agent/open_world/static_source_plan.py` | 兼容源码观察标记；18 项定向、570 项扩大回归通过。冻结旧计划有 3 条恢复可读取资格，真实正例完成 3 次源码读取 |
| `main-frozen-relation-20261124` | 同一运行时目录的 `frozen_relation_plan.py`、`investigation_planner.py` | 复用原冻结图已有精确关系；29 项定向、581 项扩大回归通过。历史两条计划取回共 3 条关系，PARTIAL 仍保持未决；离线门禁改善不等于真实检出 |
| `main-property-discovery-20261125` | 同一运行时目录的 `invariant_inference.py`、`context_split_planner.py`、`standalone_transport.py` | 区分条件性性质提案与违规证明；portfolio 输出上限统一 12,288。有效红测试 2 failed / 4 passed，修复后定向 6 passed、扩大回归 595 passed；九份历史 Wire 编码往返一致 |
| `main-static-plan-complement-20261125` | 同一运行时目录的 `evidence_strategy.py`；另有 `tests-v2/test_static_plan_complement.py`、`continue_static_plans.py` | 保留模型源码计划，同时补充至多两条与已交付源码精确匹配的既有静态关系查询；扩大回归 601 passed。续跑正例实际执行 2 次冻结图查询，读到 3 条关系，记录 2 项义务进展并做一次新证据复评 |

595、601 等为不同版本的套件总数，不能相加。前期夹具与 tokenizer 配置导致的红测试失败已保留，不计为有效缺陷复现。
严格 assessor、证明义务、生产者/角色匹配、适配器和评分规则未因上述修复放宽；源码观察、提案、关系查询成功均不自动构成完整证明。

## 最新断点与未完成操作

最新独立运行目录：

`/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/main-static-plan-complement-20261125`

正例为 `controls/case-a-01`，负例为 `controls/case-b-01`。性质修复原始冻结控制在相邻 `main-property-discovery-20261125/controls/`，已付费响应和原预算需继续继承。

关系证据已打开评估准入，但 ASSESS / INVESTIGATE 上下文超过上限，拆分任务反复派生，未形成实际模型评估。原对话曾向精确匹配的正例续跑进程发送 SIGINT；本次未核实当前进程或终局冻结，接续前必须重新查看。

最后一轮只读取了 `behavior_controller.py`、`context_builder.py`、`source_action_scope.py` 等以定位打包/拆分问题，未看到该修复的已写代码或测试证据。
原对话后续多轮因自动安全审核中止，状态保留为未完成并待人工复核，不能将这些轮次记作成功或通过。

未完成：最新评估与独立复核、正例检出、负例防护反证、最新续跑终局冻结和独立评分、同配置完整验收、Curekit/Perfecto 完整检测及更大规模实验。

## 保存产物

- `docs/experiments/AGENTIC_ITERATION_HANDOFF_20261125.md`：截至 42 次新增请求的完整交接，后续性质与关系补充进展以本摘要为准。
- `reports/source-observation-contract-20261124/`、`reports/frozen-relation-reuse-20261125/`：早期调度修复、测试、控制与评分。
- `reports/frozen-relation-reuse-20261125/iteration-delivery-20261125.zip`：早期交付包。
- `reports/conditional-property-discovery-20261125/PHASE1_CHECKPOINT.json`：性质修复控制新增 25 次 / 334,108 Token；累计 215 次 / 2,740,697 Token。
- 同目录 `README.md` 与 `CHECKPOINT.json` 尚停在更早阶段，不能当作最新终局。
- `.codex-transfer/main-static-plan-complement-20261125/START.json`、`CODE_SHA256.json`、`BASELINE_CODE_SHA256.json`：续跑起点、配置及代码身份。
- 原始账本、响应、数据库、冻结、测试 XML 与详细日志保留在实验室对应独立目录；凭据不进入摘要或交付包。

## 接续约束与下一项工程任务

用户此前授权在现有预算内继续常规工程迭代；本次请求仅为压缩对话。按根目录 AGENTS.md，先读研究与实验协议及 `AGENTIC_VALUE_PATH_VALIDATION_20261109.md`，检查 Git 差异，保留已有改动。

接续时首先只读核对现有进程、请求账本、上下文延期文件、冻结清单和评分；已完成请求不重发，已完成控制复用冻结。当前开发配置为 `gpt-6-luna / medium`，每例 28 请求、300,000 Token、1,200 秒，portfolio 输出上限 12,288；恢复不得重置已用预算。协议中的 `gpt-6.1-luna` 分层验收要求仍需单独满足，不能用本轮开发测量替代。

下一项可独立开展的有界工程任务是：用已保存载荷离线复现评估上下文超限和拆分循环，验证无损装箱、拆分去重及显式终止行为。保留证据全文、条件和未知项，先取得工程测试证据；安全审核中止的操作须保留待复核状态，不自动恢复执行。后续真实运行仍需遵守原预算和准入条件。

检测器只接收当前源码、合法静态产物和运行配置，标签与补丁留在独立评分侧。先冻结并校验哈希，再评分；不扩大到外部系统或全量主实验。
