# HECV 受控安全行为分析

2026-11-15。在实验室验收了预定义行为检查和证据收据。四例沿用已冻结的项目和版本。真实项目没有执行到测试断言，本轮不提供项目防护有效性、语义确认或新 IRIS 评分。

| 项目 | 预定义检查 | 观测结果 |
| --- | --- | --- |
| CureKit 1.1.3（CWE-22） | 项目现有正常行为测试 | `BLOCKED`。冻结快照未找到可登记的现成 Java 测试。 |
| Jenkins Workflow Multibranch Plugin（CWE-78） | 观察分支元数据恢复 | `BLOCKED`。离线缓存未能解析 Maven HPI 构建扩展的依赖。 |
| xxl-job 2.2.0（CWE-79，开发案例） | 观察正常字符串字段的 JSON 序列化 | `BLOCKED`。离线缓存缺少 Maven Resources Plugin 2.6。 |
| sqlite-jdbc 3.41.2.1（CWE-94） | 观察正常查询的结果集游标 | `BLOCKED`。离线缓存未能解析 Maven Bundle 构建扩展的依赖。 |

两个独立 Java 夹具使用固定布尔条件检查允许和拒绝分支。预期标记出现时收据记录 `GUARD_EFFECTIVE`，要求一个不存在的标记时记录 `GUARD_NOT_OBSERVED`。这两个结果只覆盖观察器及夹具行为。

[行为检查模块](../../src/java_vuln_research/work1_agent/controlled_behavior.py)接收项目、假设、调查及预定义检查的 ID。运行前按历史收据核验源码，按本轮开始时记录的哈希核验离线依赖缓存。测试使用私有网络命名空间、清空后的环境、只读输入挂载和临时构建目录。收据包含实际调用、退出状态、关联源码位置、已知限制及日志哈希。返回的 EvidenceRef 为支持性证据，直接输出保留在收据目录。

实验室确认网络命名空间与宿主不同，六份观察记录与关联日志的 SHA-256 校验均通过。新增单元测试 3 项通过，覆盖未知检查、跨项目调用及阻塞证据。Windows 全量单元套件因缺少 `tree_sitter` 等开发环境依赖未通过。

实验室目录为 `/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/hecv-controlled-behavior-20261115-2PFRZdUr/retry-02`。运行结果见 `observations/summary.json`，代码和收据清单见 `SHA256SUMS`。同级目录保留初次启动与旧版 Bubblewrap 参数不兼容的尝试。

上述受控验证阶段没有接入 Investigator/Explorer。模型调用为 0，原 A1 Verification 与 IRIS 评分器未修改。

## 双 Agent 接续

[双 Agent 编排](../../src/java_vuln_research/work1_agent/hecv_defensive.py)运行假设生成、取证、反证复查和状态更新。两个角色使用独立的系统提示和模型调用，通过经验证的证据 ID 交接。项目级请求账本共用 28 次请求、300,000 Token 和 1,200 秒上限。控制面限定在实验人员给定的源码窗口、冻结 CodeQL 事实和预定义行为检查。假设和证据历史写入各自的 JSONL，结束时封存。

[实验室入口](../../research/next_stage/hecv_defensive_lab.py)接收冻结静态清单、离线 Maven 仓库和新输出目录。入口使用 `WORK1_AGENT_API_KEY`，默认模型为 `gpt-6.1-sol`，可用 `--project` 限定四例中的成员。

实验室目录 `agentic-path-builder-20261109/hecv-defensive-code-20261115-WRy4Biqs` 存放代码快照、测试和回放收据。四个冻结项目的静态输入校验和协议回放均通过，每例四个脚本回合，真实模型调用为 0。针对性测试在本地和实验室均为 5 项通过。

CureKit 的前次检查遗漏了以 `Tests.java` 结尾的文件。接续时补登记了现成的目录内路径测试。新的隔离运行缺少 Maven Source Plugin 2.2.1，仍在测试断言前阻塞，收据见 `curekit-observation/`。

## 假设拆分与合并

后续版本加入 SPLIT 和 MERGE。拆分要求引用本轮已核验的证据，为两个不同机制各创建子假设和调查记录。子假设沿用父项的批准范围。合并仅允许选择同一范围内尚待复核的假设，并追加修订，保留两边的证据、未知条件和调查 ID。总假设数上限为 8。

后续实验室快照位于 `agentic-path-builder-20261109/hecv-evolution-20261115-cut5vo1z`。本地与实验室均通过 7 项针对性测试，覆盖拆分后重新调查、合并保留历史和拒绝跨范围拆分。四例冻结项目的回放和收据校验均通过，真实模型调用为 0。

原任务书中的 PROMOTE、A1 Verification 和 IRIS 评分接入，以及面向项目的广域 Discovery，仍未实现。受控测试环节只运行预定义的正常行为检查。

## 六样本接续实验

按操作者调整，从同一份冻结 12 例清单中纳入全部 3 个历史 A1 未命中样本。三例均为 CWE-79。CWE-22、CWE-78、CWE-94 各保留原先的一例，运行顺序如下。

| 样本 | 项目版本 | CWE | 历史 A1 方法位置命中 |
| --- | --- | --- | --- |
| `pool_0077` | xxl-job 2.2.0 | 79 | 否 |
| `pool_0081` | AntiSamy 1.6.5 | 79 | 否 |
| `pool_0087` | Apache Sling XSS 1.0.8 | 79 | 否 |
| `pool_0032` | CureKit 1.1.3 | 22 | 是 |
| `pool_0062` | Jenkins Workflow Multibranch Plugin `706.vd43c65dec013` | 78 | 是 |
| `pool_0114` | sqlite-jdbc 3.41.2.1 | 94 | 是 |

历史列取自 Selective-CEG 最终封存评分中的 `history_A1.#Detected`。评分摘要 SHA-256 为 `482c990036defa81029f45ca81668ae65627b27d262f7c757fe85ee3d5bd5ba0`，与完成收据一致。按历史表现选样使本批适用于漏检诊断，xxl-job 仍为开发案例。

[六样本实验入口](../../research/next_stage/hecv_a1_lab.py)分为静态预检、检测与独立评分。检测只读取六个样本的冻结静态输入。每例共用 28 次请求、300,000 Token 和 1,200 秒预算，模型为 `gpt-6.1-sol`。Discovery 和 Verification 复用哈希固定的 A1。Investigator 使用 A1 排序后的前四个不同方法的源码窗口开展防御性审查，通过原候选接口提交静态候选。已接受候选优先交给独立 Verification。每例的检测收据与全批检测文件先封存，评分进程再读取标签并调用固定版本 IRIS。

本轮检测使用冻结源码及静态证据。此前四例受控行为观察保留在各自的实验收据。六样本接线没有启用项目行为检查。

实验室目录为 `/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/hecv-six-20261115-wP9D2rmc`。六例均通过源码、数据库、静态导出及查询收据校验。实验室 7 项针对性测试通过，xxl-job 的脚本回放通过了 Discovery 与 Investigator 起步接线，回放发送真实模型请求 0 次。

独立 Java 夹具以脚本响应走通 PROMOTE、原 A1 候选接收、Verification 拒绝和封存后的 IRIS 评分，发送真实模型请求 0 次。评分进程使用冻结 A1 实验快照的 `code/reproduction` 提供 `agentic_detection.benchmark_track`；检测进程无需加载该路径。

### CWE-79 重跑

首批中，xxl-job 的 Discovery 请求发生写入超时。AntiSamy 的 Explorer 返回 Markdown 围栏包装的 JSON。Apache Sling XSS 的 Explorer 将同一证据同时列为支持和反证。三例均为部分完成。

修复版接受单个完整代码围栏内的 JSON 对象，把双向引用的证据保留在 `mixed` 字段和未决记录中。该证据仍可供 Investigator 讨论。原有证据范围检查继续生效。两处修复的组合回归通过，本地和实验室针对性套件均为 8 项通过。

在独立快照 `hecv-retry-20261115-wSUyhPu8` 重跑三例 CWE-79。重跑沿用模型、原 A1、静态输入、资源上限和传输配置。首批已发送的请求与未结算预留保留在首批收据。

后续修正 Investigator 的引用范围。Evolution 同时收到 Explorer 挑出的证据和当前假设原有的范围内证据。RETAIN 可在无有效引用时保留为待确认，未知引用记录为 `REFERENCE_REJECTED`。Jenkins 和 xxl-job 的引用修复运行位于 `hecv-reference-retry-20261115-reeGLJDF`。

AntiSamy 与 Sling XSS 的后续响应包含分别为 1,177 和 695 字符的合法说明。将说明与决策理由上界调为 2,400 字符，同时在 Investigator 系统提示中明确启用已接入的 PROMOTE 动作。最新的 AntiSamy、sqlite-jdbc 运行位于 `hecv-format-retry-20261115-yVOObeeo`，同一代码快照的 Sling XSS 运行位于 `hecv-sling-retry-20261115-flyAXt8P`。本地与实验室针对性测试均为 9 项通过。

### 封存结果

下表为各样本最后一次运行。请求列依次列出 Discovery、Investigator 和 Explorer。六例均提交 0 个候选，Verification 请求均为 0。

| 样本 | 状态 | 请求（D / I / E） | 已结算 Token | 秒 | 历史 A1 命中 | 本次 IRIS 命中 |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| xxl-job | 完成 | 1 / 5 / 8 | 250,184 | 246.812 | 0 | 0 |
| AntiSamy | 完成 | 1 / 5 / 8 | 221,684 | 257.064 | 0 | 0 |
| Apache Sling XSS | 完成 | 1 / 7 / 12 | 265,911 | 396.430 | 0 | 0 |
| CureKit | 完成 | 1 / 5 / 8 | 156,479 | 231.926 | 1 | 0 |
| Jenkins Workflow Multibranch Plugin | 完成 | 1 / 5 / 8 | 192,792 | 254.419 | 1 | 0 |
| sqlite-jdbc | Token 预算准入停止 | 1 / 6 / 11 | 276,503 | 310.271 | 1 | 未评分 |

三例历史漏检的 CWE-79 样本均未恢复命中。五例完成评分的样本均为 F1 = 0，IRIS 因候选为空未定义 FDR。Sling XSS 记录了一次假设拆分和六份完整调查。sqlite-jdbc 在累计 276,503 Token 时因下一次请求的预算预留触发 `RESOURCE_BUDGET_EXHAUSTED`，保留为 `PARTIAL`。

各例最后一轮合计 94 次模型请求，已结算 1,363,553 Token。计入首批和中间重跑共 147 次请求，已结算 2,264,110 Token，另有 xxl-job 首次超时的 73,567 Token 预留未结算。五个批次的预检、检测和评分封存清单均通过 SHA-256 校验。首批评分曾因缺少冻结评分器的导入路径停止，补齐导入路径后只重新执行了评分。各样本来自逐步修复后的多个代码快照，这组结果用于诊断。

### 零候选归因

对照各例最后一次封存运行，六份候选提交账本均为空，原 A1 候选校验与 Verification 均无输入。五例评分为零源于空候选集。原 A1 的推理流程可以跟随调用关系、补读相关源码并根据新证据迭代。HECV 接入时截断了该流程。每例实际只读了四个方法的首个窗口。初始 Discovery 每例列出 15 至 22 个不同方法。Explorer 两轮使用固定的证据集，CodeQL 事实要求所有位置落在同一窗口。UPDATE 仅记录待补证据，调度器没有补查并再次评估该假设的步骤。

将历史 A1 已命中位置按相对文件和方法名与封存的 Discovery 清单及源码窗口进行交集核对。Jenkins 命中的方法出现在原始队列第 5 位，未进入四个源码窗口。CureKit 的历史命中方法进入了源码窗口，最终仍没有候选提交。sqlite-jdbc 的两个历史命中方法有一个进入源码窗口。该交集只判断方法是否出现，源码窗口可能只覆盖方法首段。历史命中位置仅用于本次封存后诊断。

六例共构造了 28 份 Explorer 第二轮复查上下文，证据内容均与同一假设第一轮一致。实际发出 27 次，合计 308,843 Token，占各例最后一次运行结算 Token 的 22.6%。sqlite-jdbc 未发出的那次请求按旧账本规则预留 25,580，剩余 23,497。用仓库已有的 `o200k_base` 估算器复算，同一请求预留 9,462。它没有实际发送，实际用量未知。

此前的针对性单测覆盖协议、账本、假设操作及受控检查范围。离线脚本预先填了 PROMOTE 及复核响应，验证了接口连接。真实模型在正负对照上自主取证、提交和复核这一验收层未执行，本次公开样本运行提前越过了该验收环节。

### 补查修复后的真实模型对照

独立实验目录为 `/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/hecv-live-controls-20261115-VIuyp2dQ`。两个历史 HTTP 夹具使用相同的 `gpt-6.1-sol` 和冻结 A1，每例预算为 28 次请求、300,000 Token。运行前验证了源码、CodeQL 数据库、导航图和原生查询收据。源码审查阶段未读取预期结果。代码快照与检测输出的 SHA-256 清单均通过核对。

| 对照 | 请求 | 已结算 Token | 停止状态 | 实际观察 |
| --- | ---: | ---: | --- | --- |
| HTTP 正例 | 6 | 71,233 | COMPLETE | 一次 UPDATE 未获得可供选择的补查窗口，零候选，Verification 未触发 |
| HTTP 负例 | 6 | 79,172 | PARTIAL | 一次 UPDATE 成功读取关联方法，后续 UPDATE 引用了本次运行中从未提供的证据 ID，协议校验停止 |

两例实际使用 12 次请求、150,405 Token，未进入评分或基准样本阶段。正例的候选召回和负例的防护判断都未通过验收。正例排查集中在候选假设缺少可用补查选项，负例排查集中在 UPDATE 引用校验后能否保留有效证据并继续处理。

### 补查选项与提交协议修复

导航图没有合适的邻接方法时，从同一 Java 文件的索引声明中补充有限选项，并明确这些选项不代表调用关系。UPDATE 中未提供的证据 ID 记入账本，其余有效证据继续参与判断。首轮修复复跑目录为 `hecv-live-control-retry-20261115-021GKhLO`。正例 10 次请求、131,925 Token，负例 12 次请求、153,749 Token。两例都完整结束、各补查两次，候选和 Verification 均为零。

该轮正例的 Investigator 识别了源码支持的防护缺口，但在部署和客户端假设未决时仍选 UPDATE。再次修复统一了动作协议。运行时列出各阶段可用动作，提示明确说明 PROMOTE 的嵌套候选格式，要求把部署和客户端假设作为候选条件与不确定性，由独立 Verification 审查。

动作协议复跑目录为 `hecv-live-decision-retry-20261115-rn1swL9r`。两例完整结束，正例 8 次、103,037 Token，负例 10 次、132,599 Token。正例发出两次 PROMOTE，负例发出一次。三份候选均把提示里的说明词 `tentative` 写进 CWE 字段，原 A1 校验全部拒收。现已把 CWE 的精确值列为单独枚举，并在适配器中兼容已观察到的单一前缀，仍由原 A1 校验类型。

CWE 字段修复复跑目录为 `hecv-live-cwe-retry-20261115-OLOYGcuE`。正例 8 次、103,798 Token，候选的一条证据 ID 多出一个字符，协议校验因此停止。负例 6 次、79,047 Token，Investigator 给出了局部防护反证，Explorer 仍留有异议，旧版把这个分歧当成整例协议失败。

后续修复为模型分配短证据 ID，收据保留完整 ID 与一对一的映射，提交前做精确反向映射。Investigator 与 Explorer 对拒绝意见有分歧时，由 Explorer 复查该具体防护判断。无法独立支持拒绝时，假设保留为未确认。26 项实验室回归通过。

短 ID 复跑目录为 `hecv-live-reference-retry-20261115-GvyIlHIQ`。两例均完整结束。正例 12 次、145,434 Token，唯一候选因末尾是 GUARD 步骤被 A1 拒收。负例 11 次、136,799 Token，零候选，Explorer 在补查后记录了相关防护反证。此后明确了候选路径的首尾约束。A1 返回候选校验错误时允许一次格式修正，仍须引用原决策中的源码证据。27 项实验室回归通过。

候选格式修复复跑目录为 `hecv-live-promotion-retry-20261115-yP1tezYD`。正例 11 次、133,030 Token，负例 13 次、153,580 Token。两例均完整结束，各有一条候选进入原 A1 Verification 并保留为未确认。负例误报源于候选把其他可能的 HTML 输出上下文当成了当前输出的防护缺口。Investigator 和 Explorer 现需先确认写入点的实际上下文。已有防护时，只有源码支持可定位的防护与实际上下文不匹配，才提交候选。原 A1 Verification 的候选校验与判定规则沿用冻结版本。

输出上下文修复复跑目录为 `hecv-live-context-retry-20261115-0gbSiE0i`。两个夹具均以 `COMPLETE` 结束，检测产物和代码快照均通过 SHA-256 核验。

| 对照 | 请求 | 已结算 Token | 提交后通过 A1 校验 | 已复核 | 最终保留 |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP 正例 | 8 | 85,331 | 1 | 1 | 1（未确认） |
| HTTP 负例 | 10 | 124,396 | 0 | 0 | 0 |

正例首次提交的不确定性列表超过 A1 约束。模型收到校验反馈后修正一次，随后原 A1 Verification 以 `RETAIN_UNCONFIRMED` 保留。负例识别了编码处理，其两个假设均保留为未确认，未产生候选，也没有独立防护确认。本轮只验证了这对夹具的候选输出，未执行六例基准。

### xxl-job 单样本试跑

使用通过 HTTP 对照的相同代码快照在 `hecv-benchmark-pilot-20261115-vBIZLgIT` 运行 `pool_0077`。源码与静态输入通过预检，检测阶段只使用冻结输入。运行设置沿用每例 28 次请求、300,000 Token 上限与 `gpt-6.1-sol`。

| 角色 | 实际请求 | 已结算 Token |
| --- | ---: | ---: |
| Discovery | 1 | 82,602 |
| Investigator | 7 | 128,082 |
| Explorer | 7 | 89,122 |
| Verification | 0 | 0 |
| 合计 | 15 | 299,806 |

实际耗时 312.595 秒。创建 4 个假设，3 次 UPDATE 均取得补查证据，3 个假设保留为未确认。停止时没有候选或 Verification 结果。预算只余 194 Token，状态封存为 `PARTIAL / RESOURCE_BUDGET_EXHAUSTED`。评分入口判定该运行不具备 IRIS 评分资格。代码快照、预检、检测和评分汇总的哈希均通过核验，留出样本和其余基准样本未启动。

### xxl-job 取消 Token 停机阈值重跑

独立目录为 `hecv-xxl-no-token-cap-20261115-X3cPZgkE`。从上一轮代码快照复制，仅把本次请求账本的 Token 预留上限设为 `sys.maxsize`，配置记录在 `budget-override.json`。每例 28 次请求和 1,200 秒时限继续生效。两轮均为独立调用。

| 角色 | 实际请求 | 已结算 Token |
| --- | ---: | ---: |
| Discovery | 1 | 82,309 |
| Investigator | 13 | 209,879 |
| Explorer | 11 | 142,371 |
| Verification | 3 | 25,623 |
| 合计 | 28 | 460,182 |

实际耗时 535.142 秒。5 次 UPDATE 均取得补查证据。3 条候选通过 A1 校验并完成独立复核，判定均为 `RETAIN_UNCONFIRMED`。候选标签为 1 条 CWE-22 和 2 条 CWE-78，目标 CWE-79 没有候选。检测在第 28 次请求结算后因请求次数上限封存为 `PARTIAL / RESOURCE_BUDGET_EXHAUSTED`，没有正式 IRIS 评分。代码快照、预检、检测产物和评分汇总均通过 SHA-256 校验。

### 封存请求核对

以下序号按请求账本的实际送达顺序计数，行号以该例产物目录为起点。28 条请求均有结算。核对过程没有调用模型或改写封存结果。

| 检查项 | 请求与事件位置 | 观察 |
| --- | --- | --- |
| Discovery 是否考虑过网页输出 | 请求 1，`requests.jsonl:2` 响应的 `leads[6]`，重排后见 `initial-discovery.json` 第 3 条线索 | Discovery 提议调查 CWE-79。 |
| Investigator 是否建立过网页假设 | 请求 2，`hecv/communication.jsonl:1`，`hecv/hypotheses.jsonl:7` | 建立 `h-03`，主题是错误视图的输出上下文。生成请求只包含 Java 窗口。 |
| 是否委派页面、接口字段、存储和渲染调查 | 请求 18，`hecv/communication.jsonl:21`，任务 `i-05` | Explorer 收到该假设及 Java 窗口。28 条请求均没有模板、JavaScript 或 XML 窗口，也没有接口字段到存储和页面消费的关系依据。 |
| 相关源码是否进入 Investigator | 请求 19，`hecv/communication.jsonl:23`、`hecv/hypotheses.jsonl:8` | 网页假设被保留，补查选项仍在 Java 序列化范围内，页面处理方式未查明。 |
| 是否在 PROMOTE、身份或引用处拒绝 CWE-79 | 请求 6、11、12、23、28，`candidate-ledger.jsonl:1–5` | 账本只记录其他类别的提交。第 11 条请求被要求引用读取过的行和实际方法，第 12 条纠正后获准。第 28 条的 `uncertainties` 未通过格式校验。未发生 CWE-79 的 PROMOTE 或独立复核。 |

第一个断点在取证入口。请求 2 以 Java 方法为唯一范围生成假设，在该范围建立的 `h-03` 随后仍只获准读取 Java。复核阶段没有收到这条网页假设的候选。通用角色提示里没有针对该项目的文件操作、命令执行或特定 CWE 指令。`--case` 仅选择输入，旧运行使用通用静态排名。

对 28 份归档请求逐份解码请求体和消息 JSON，把其中 46 次已投递的带行号源码窗口逐行与冻结原文比较，共 49,858 字符一致。已声明范围内没有发现双重转义、字符丢失或漏行。该检查覆盖实际投递范围，网页资源缺失发生在取证阶段。

### 修复后的离线验证

`run_a1_hecv` 在配置初始审查范围时，先为 Web 输出预留至多两个范围，再用 Java 方法填充其余名额。匹配到的页面和脚本、Java 接口及 mapper XML 源码窗口进入 Investigator 生成请求。若生成 Web 假设，Explorer 优先收到原始窗口、关系锚点与未解析引用，Investigator 决策也会收到这些证据。字面路由、脚本引用和 mapper 声明匹配只提供静态关联，字段名匹配只提供文本线索。CodeQL 可为已读取的 Java 窗口补充证据，查询结果为空仍可调查。发现范围限于常用 Java Web 资源目录、可读的本地脚本和可静态识别的引用，动态路由和超出窗口的表达式可能无法解析。

以断网进程和本地固定响应运行实际入口，输入为原例冻结源码，CodeQL 输入为空。两个 Web 范围排在 Investigator 请求首位，共送入 11 个模板、5 个 JavaScript、5 个 Java 和 4 个 XML 窗口（按进入范围的窗口计，可能重复）。证据包含 4 个已定位的脚本引用、3 个字面路由和 2 个 mapper 调用。2 个字段名线索有 Java 窗口作为依据，另 4 个尚未解析。没有调用模型或生成该例候选。独立验证目录为 `hecv-web-offline-cj5Lw0JE`。

另一项离线回归通过同一入口执行 `PROMOTE`。`entity-unknown` 被拒绝，使用实际方法 ID 和资源 ID、准确引用跨行 Java 和 JavaScript 表达式的候选被原 `review_pending` 接收，两个源码窗口均进入原 A1 Verification。夹具写入 `textContent`，固定复核响应 `REJECTED` 被原判定流程保留，该候选未进入评分输入。无模型回归共 409 项通过、2 项跳过。

行为检查独立于请求编码核对。Chrome 在单独的网络命名空间加载无脚本静态页面，两分支都使用普通标记 `<strong>Plain mark</strong>`。文本分支的 DOM 序列化包含 `&lt;strong&gt;Plain mark&lt;/strong&gt;`，HTML 分支包含实际 `<strong>` 元素。夹具和输出留在实验机 `/home/dcj/hecv-web-render-H2DndR2e`。此观测仅适用于夹具，原例没有重新检测或评分。

### 修复后实跑记录（2026-11-16）

在独立目录对 `pool_0077` 启动修复后的 HECV。各次均通过冻结静态输入预检，沿用上轮每例 28 次请求和 1,200 秒上限以及 Token 停机设置。首次误用 `gpt-6.1-sol`，随后改用用户指定的 `gpt-6.1-luna`。各次均封存为 `PARTIAL`，在首条 Discovery 调用中停止，无候选、复核或正式 IRIS 评分。

| 独立运行目录 | 请求模型 | 实际发起 / 收到响应 | 本地预留 Token | 观察 |
| --- | --- | ---: | ---: | --- |
| `hecv-web-live-GkfGyZzy` | `gpt-6.1-sol` | 1 / 0 | 73,567 | `WriteTimeout`。 |
| `hecv-web-live-luna-E3N5h9BI` | `gpt-6.1-luna` | 1 / 0 | 73,567 | 约 180 KB 的请求 `WriteTimeout`。 |
| `hecv-web-live-luna-bounded-R518HYxB` | `gpt-6.1-luna` | 1 / 0 | 19,412 | Discovery 清单从原排序的 360 条限为前 64 条，请求缩至 42,371 字节，随后在等待响应时 `ReadTimeout`。其余检测与评分代码同上一轮。 |

预留值仅是账本对未结算请求的本地计量。OpenLux 的模型列表返回了 `gpt-6-luna`，没有列出 `gpt-6.1-luna`，后者的单模型元数据也未返回可核验的 ID。两次指定模型的请求均无服务端请求 ID 或用量回执，故没有可归因于修复的实跑命中数据。

### gpt-6-luna 续跑

用户随后指定 `gpt-6-luna`。`hecv-web-live-gpt6luna-E9wKqom7` 首条 Discovery 调用仍超时，未结算的本地预留为 19,412 Token。连接统计出现未确认数据和重传。独立的无凭据传输检查后，在 `hecv-web-live-gpt6luna-paced-0z0EWmIU` 用 800 字节、间隔 12 毫秒的分段发送取得了 Discovery 响应，服务端报告 16,031 Token。第二条 Investigator 请求为 118,834 字节，在上传时 `WriteTimeout`，本地为该未结算调用预留 52,034 Token。该错误没有 HTTP 上下文超限响应。

`hecv-web-live-gpt6luna-source-VamoQjl9` 以同一输入哈希复用上述 Discovery 响应，复用占用一个逻辑请求和 16,031 Token。为控制单次传输量，初始范围取两个 Web 范围加两个 Java 范围，Web 主资源窗口上限为 5，生成请求只附前 8 条 Discovery 线索，模型证据只发源码。已有 CodeQL 产物仍通过预检并供原 A1 排名和导航使用。本轮为诊断配置，输入缩减记录在独立快照中。

本轮全部 12 条新增请求成功结算，共 57,230 Token，实际检测耗时 55.938 秒。包含复用部分的逻辑工作量为 13 条请求和 73,261 Token。产生 1 条 CWE-78 候选并完成独立复核，IRIS `#Detected=0`、`FDR=1.0`、`F1=0`。两个 Web 假设进入 Investigator 和 Explorer，均因缺少来源或渲染上下文保留。第二个 Web 范围已经含接口和 mapper 原始窗口，但仅有 Java 补查选项，无法读取已引用脚本中的后续渲染代码。

针对该断点，真实 `run_a1_hecv` 补查入口加入安全读取的资源选项，按通用输出操作、渲染回调、字段和接口语法定位已引用脚本的未读窗口。每个 Web 假设至多补查 3 次，已取得的证据在同一范围内累计。源码检索先检查页面脚本中的消费字段，再检查模板字段。25 项相关无模型回归通过，其中通过实际入口连续补查两个资源窗口，并用真实方法和资源身份进入原复核。后续实跑目录为 `hecv-web-live-gpt6luna-resource-nbG4Oio4`。

该轮检测及原 IRIS 评分完成，状态为 `COMPLETE`。新增 19 条请求全部结算，共 168,048 Token，实际检测耗时 105.758 秒。加上复用的 Discovery，逻辑工作量为 20 条请求和 184,079 Token。角色分别为 Investigator 9 次、Explorer 9 次、Verification 1 次。产生 1 条 CWE-78 候选，复核为 `RETAIN_UNCONFIRMED`。评分仍为 `#Detected=0`、`FDR=1.0`、`F1=0`，没有 CWE-79 候选。

`h-02` 连续执行 3 次资源 UPDATE，原始窗口分别记录在 `hecv/evidence.jsonl:46`、`:52`、`:58`，均进入后续 Explorer 和 Investigator 请求。前两个窗口来自页面明确引用的表格脚本，第三个来自页面业务脚本的渲染回调。复核取得了 HTML 插入位置，但该假设涉及的回调输出固定链接和列表长度，未显示把所假设的存储字段原文接入该输出。Explorer 给出反证，Investigator 仍保留未确认假设。`h-01` 的消息消费假设则仍缺服务返回值来源及组件渲染语义。两条 Web 假设均没有发起 PROMOTE，所以此次实跑尚未验证真实 CWE-79 候选通过混合位置门禁的表现。

核对全部实际请求的模型 ID 均为 `gpt-6-luna`，解码后的 103 次 Investigator 源码窗口投递、91 次 Explorer 投递及 1 次 Verification 投递均与源码账本一致。代码、检测和评分的冻结清单通过校验。全量单元回归为 410 项通过、2 项跳过。该轮沿用缩小 Discovery 清单、源码证据及分段传输配置，属于公开样本上的诊断结果。
