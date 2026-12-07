# E5-R 工具协议对齐与续轮准备

2026-11-10。本轮状态为 **`PREPARED_ONLY`**，新增真实模型请求 **0**，新增模型 Token **0**。第一次真实启动的 **1 请求、7,016 Token**及其失败动作完整保留。修复范围是 Expansion 的工具参数协议、执行前验证和记账，原 A1 使用原冻结实现。

## 1. 历史保全

原运行仍位于实验室 `agentic-path-builder-20261109/a1-e5-react-20261110/run-03/startup-01`，原封存输入仍在同级 `prepared`。本轮对这两个目录的 **11 个文件**逐字节哈希核验，操作前后完全一致。其中检测清单 **5/5**、启动封存清单 **2/2**通过。

本地保存了逐字节副本及独立核验记录。

- [原始启动请求](results/tool-contract-20261110/history/prepared/startup.request.json)
- [原始模型响应、usage、动作及工具错误账本](results/tool-contract-20261110/history/startup-01/detector/execution/request-journal.jsonl)
- [原始检测冻结清单](results/tool-contract-20261110/history/startup-01/detector/detector.sha256)
- [历史完整性核验](results/tool-contract-20261110/history-audit.json)

原账本的 `receipt.tool_calls=1` 是旧版在参数验证前增加的计数，原值保留。修复后的补充审计将本次动作记为 **尝试 1、invalid_arguments 1、实际工具执行 0**。模型费用继续计 **7,016 Token**，其中 cached Token 也包含在总量中。原模型 assistant 内容和 usage 保存在原账本，提供方响应的原 SHA-256 记录也原样保留。

## 2. 修复文件

| 文件 | 改动 |
| --- | --- |
| `expansion_agent/tool_contract.py` | 12 个工具的统一 JSON Schema、公共边界常量、严格整数验证及结构化错误。 |
| `expansion_agent/explorer.py` | 模型说明直接使用统一协议；Schema 和源码坐标预检在计数与执行前完成；修复依赖查询无匹配声明时的执行计数。 |
| `expansion_agent/react.py` | 参数失败进入原动作账本、允许后续恢复；分列模型请求、工具动作尝试、无效参数与实际执行计数。 |
| `prepare_e5_continuation.py` | 从历史封存输入和真实响应生成单次续轮计划，保存原始动作与可恢复反馈。入口只准备文件。 |
| `tests/test_e5_tool_contract.py` | 全工具参数化协议对照、源码和依赖窗口、实际执行计数、ReAct 恢复与历史保全测试。 |
| `tests/test_e5_react.py` | 更新无效参数的预期结果，继续验证原 A1 候选接口和传输字节。 |
| 仓库 `pyproject.toml` | 为 agentic 声明 `jsonschema>=4.18,<5`，供统一校验器使用。 |

以上相对路径除 `pyproject.toml` 外均位于 `research/next_stage`。实验在独立目录 `agentic-path-builder-20261109/tool-contract-repair-20261110/run-02` 执行。该代码清单 **316 项**校验通过，SHA-256 为 `b4f5ffa210c033e447bf548200d72027d7c265f250bc729aaf35e44dd2b16b6e`。

## 3. 全工具协议一致性检查表

模型可见说明和执行器参数校验均读取 [同一份协议](results/tool-contract-20261110/tool-contracts.json)。所有对象拒绝额外字段，显式 null 按类型拒绝。整数采用严格 JSON 整数规则，布尔值及 `1.0` 均拒绝。Schema 的 default 只描述执行器默认行为，验证过程不插入字段或修改原动作。

以下公共定义适用于表中相应参数。

- `method_id` 为非空字符串，必须来自本项目生产方法索引。
- 分页参数为 `offset` 整数 ≥0、默认 0，`limit` 整数 **1–16、默认 8**。
- `scope` 为仓库相对 POSIX 目录字符串、默认空字符串，空或 `.` 表示根目录。绝对路径、盘符、反斜杠、父目录段及控制字符均拒绝。
- `query` 为含非空白字符、最多 160 字符的字符串。行号、列号为正整数，图列号采用 UTF-16。
- 所有窗口均为首尾行包含的范围。方法或文件末尾、方法归属和当前资源范围通过执行前预检。

| 工具 | 必填字段及类型 | 可选字段与默认值 | Schema 与执行器边界及修复 |
| --- | --- | --- | --- |
| `project_inventory` | 无 | scope、offset、limit，按公共默认值 | description 明写 **1–16**，JSON Schema `minimum=1, maximum=16, default=8`。首次故障由分派后校验改为分派前拒绝。 |
| `search_symbol` | query 字符串 | scope、offset、limit | 同分页范围；query 超长或全空白、错误类型及缺字段在检索前拒绝。 |
| `inspect_method` | method_id 字符串 | start_line 默认方法首行；end_line 默认 min(start+39, 方法末行) | 最多 **40 行、12 KB**。行号类型、逆序、跨度及方法末尾在执行前校验；字节上限仍为读窗结果的显式可用性边界。 |
| `inspect_callers` | method_id 字符串 | offset、limit；direction 默认 backward | direction 只允许 **backward**，分页按公共范围。slot 及其他额外参数拒绝。 |
| `inspect_callees` | method_id 字符串 | offset、limit；direction 默认 forward | direction 只允许 **forward**，分页按公共范围。 |
| `inspect_dispatch` | method_id 字符串 | offset、limit；direction 默认 forward | direction 只允许 **forward/backward**，只查询虚分派边。 |
| `inspect_field_relations` | method_id 字符串 | offset、limit；direction 默认 forward | direction 为 forward/backward，分页一致，额外 slot 拒绝。 |
| `inspect_consumers` | method_id；slot 对象，必须含 kind、line、column | offset、limit；direction 默认 forward | kind 为 **parameter/return/field/local**，方向为 forward/backward。值坐标须唯一属于指定方法。无图边仍为 UNKNOWN。 |
| `inspect_local_dataflow` | 同上 | 同上 | 参数协议相同，执行器只查局部流。缺槽位或错归属由早期 UNKNOWN 改为执行前 invalid_arguments。 |
| `inspect_framework_bindings` | method_id 字符串 | query 可省略以枚举；scope、offset、limit | 搜索参数按公共范围；只接受声明的搜索字段。每文件 256,000 字节、每次 8,000,000 字节的扫描界限保留并在说明中写明。 |
| `inspect_template_binding` | 搜索模式需 method_id；读窗模式需 method_id、resource 字符串、start_line、end_line | 搜索可带 query、scope、offset、limit；读窗只可额外带 scope | `oneOf` 明确区分两种模式。读窗不能混入 query 或分页。最多 **40 行、12 KB**，资源必须为当前 scope 内已枚举模板。 |
| `inspect_dependency_contract` | 恢复模式需 coordinate、class_name、method_name 字符串和 parameter_types 字符串数组；读窗模式需 evidence_id、entry 字符串、start_line、end_line | 无参数签名用空数组，其他字段均显式提供 | `oneOf` 禁止混用模式。坐标为三段非空值，类名和方法名沿用恢复器字符限制。数组元素为非空类型字符串，数组无额外人为长度上限。源码读窗最多 **160 行**，证据及 entry 须来自本项目已恢复包，文件末尾预检。 |

源码、资源、字段关系和依赖恢复的可用性仍可返回 UNKNOWN。例如格式正确且位于方法内的值坐标没有图边、合法依赖请求未配置版本匹配归档，都属于证据不足。参数校验失败统一返回 `invalid_arguments`。

## 4. 统一验证与恢复语义

采用 Draft 2020-12 校验器及严格整数类型检查。普通结构由 Schema 校验；跨字段行窗跨度由共用校验器检查；方法和资源索引、EOF、值槽归属由统一执行前入口补充。验证完成后才检查和增加实际执行预算。依赖查询也沿用这个顺序。

错误结果包含 `status=invalid_arguments`、工具名、`executed=false`、`recoverable=true`、参数路径、失败约束和修正提示。原始参数保持原值，`limit=20` 不会变成 16。错误不会写入成功结果缓存，不产生证据 ID，也不会变成候选或触发 finish。

ReAct 原动作和验证结果逐次入账。回归用两次本地替身响应验证第一轮拒绝 20、第二轮由替身响应选择 16的恢复链路，结果为 **模型响应 2、工具动作尝试 2、参数错误 1、实际执行 1、候选 0、暴露方法 0**。这是协议测试，实际 LLM 的修正行为仍待获授权续轮验证。

## 5. 实际验收与其他边界问题

实验室完整回归 **509 passed，12.16 秒**，包含本轮新增 **119 个参数化用例**。保留一条既有 `jsonschema.RefResolver` 弃用警告。见 [工程日志](results/tool-contract-20261110/engineering.log)。

覆盖所有分页工具的 limit=16、20、1、0、字符串、布尔值、小数及 null；所有工具的缺字段、类型错误、额外字段和默认参数；固定调用方向与双向关系；40/41 行方法及模板窗口；160/161 行依赖窗口；EOF、scope、精确槽位、两种资源/依赖模式互斥以及错误恢复。

另用 J 的冻结源码和图加载新版 Explorer，仅送入第一次真实模型的原动作做验证。将底层 inventory 入口替换为一旦调用即失败的检查函数，原动作得到 `invalid_arguments`，底层未调用，实际计数为 0，证据为空，原动作逐项相等。见 [真实原动作的离线检查](results/tool-contract-20261110/original-action-validation.json)。

除 limit 外，确认并处理了以下协议边界。

- 源码与依赖窗口分别是 40 和 160 行，旧说明未完整表达模式差异和文件边界。
- 模板读窗混入分页、依赖恢复混入证据读窗，以及错误工具参数名，均需明确拒绝。
- 小数形式整数、布尔值、可选字段显式 null 与实际 Python 检查存在不一致风险，现统一拒绝。
- 值槽错归属及无效方法 ID 以前可能混入 UNKNOWN 或执行后错误，现提前拒绝。
- 依赖声明查询合法但无精确匹配时，旧分支绕过了工具计数，现按实际查询计入一次。

## 6. 续轮封存与授权

续轮保留原始两条启动 messages 和真实 assistant 响应原文，再附一条用户级工具反馈及完整修复 Schema。反馈告知上次参数无效、底层未执行、`limit` 最大为 16，并让模型自行决定下一步。旧观察原样附带，修复后的验证结果另列。输入由历史检测账本与工具协议生成，未读取目标方法、标注、补丁或评分文件。

| 封存对象 | SHA-256 |
| --- | --- |
| 原始启动正文 | `eb7cd2ec12f55369bd4512462c60e9f10955bf1b4e5e46fd2b7b68329772c091` |
| 原始提供方响应记录 | `8d6ed8e4b45c0466789e419eebbbcc5ea1909a0db50229363cdcfc341ecde50a` |
| 原始请求账本 | `7853af4543c850e80da992bcbde21de7aa3b6e25341209679d0dc6f3f76a631c` |
| 修复后的工具协议 | `5461e38052c0c4a8bb25d6137bf64c787dea5ad74207534d0479c33eb54a3235` |
| **续轮请求正文** | `2a579c7aaa71059aed8a625e820c3144e0decb6c497dcfccafeb09723c957b94` |
| **续轮计划** | `392b5c6d94d234e8d39c18679c0ce3dfcaccb7291dc44e06e709320272a63d15` |

[续轮计划](results/tool-contract-20261110/continuation/plan.json) · [续轮请求正文](results/tool-contract-20261110/continuation/continuation.request.json) · [SHA-256 清单](results/tool-contract-20261110/continuation/SHA256SUMS)

本次只准备 **1 次新续轮请求**，包括历史后为 2 次请求。模型为 `gpt-6.1-sol`，端点沿用 `https://api.openlux.ai/v1/chat/completions`。扣除历史 7,016 Token 后，共享 Token 余量 **292,984**，本请求准入预留 **20,442**、completion 上限 **4,096**。实际工具执行余量 128，单次等待最多 120 秒，重试 0，总运行仍受原 28 请求、300,000 Token 和 1,200 秒预算约束。

当前新请求授权数为 **0**。续轮发送需用户明确授权这一份冻结正文及目的地址，执行时需衔接历史请求/费用和本次错误的补充计数。达到此次续轮授权后停止并封存模型自主选择的动作及本地结果，再报告实际成本。本轮到计划封存为止。
