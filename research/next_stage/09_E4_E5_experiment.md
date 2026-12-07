# E4 自动契约补证与 E5 主动发现：零模型开发实验

日期：2026-11-10。结论：**E4 的自动恢复与负对照通过；E5 尚未达到发现成功条件，EVP 未形成开发样本闭环。保留冻结 A1，不晋级，不执行模型实验。**

这份报告区分依赖事实恢复、工具导航、候选提交协议和真实检测收益。后面三者不能由前者推定。当前 12 例是 CodeQL 缺口开发集，不代表原始 120 例。

## 1. 现有入口与复用接口

| 现有能力 | 本轮复用方式 |
| --- | --- |
| 冻结 `frozen-r12-benchmark.py` 的 `PROMPTS`、`inventory`、`explore` | A1 Discovery、排序和 Reasoning 不变，原代码按哈希加载 |
| `fasttrack.build_runner(strategy='A1')` | 使用 r13 符号解析；B1 仍为关闭；默认行为做完整轨迹回放 |
| `BenchmarkRun.read/request/candidate` | 新证据通过独立适配器重新读取并交给原候选校验；原上限 12 条、每 CWE 4 条 |
| `RepositoryTools`、`JavaSymbols` | 复用 AST、规范化方法 ID、重载候选、参数、源码边界 |
| 原 Graph CSV、`risk_shadow.build_index` | 复用真实调用坐标、调用者、字段和风险操作；不重新运行或修改查询 |
| CodeQL/SARIF 原收据 | 只读复用；Independent Discovery 不要求存在原生告警 |
| E1 | 只复用原始二进制 JAR、源码 JAR、校验文件及冻结 A0 输入；不读取 C/D 人工补证文本生成自动结果 |
| E2 `EvidenceRetrieval.query` | 复用精确值槽、静态关系类型和未知状态；框架/模板绑定缺口仍明确返回未知 |
| E3 `EvidenceCache.fetch` | 七维完整身份键不变，各配置缓存策略相同；不调整上下文压缩策略 |
| Harness `RequestJournal.wrap` | Expansion 使用相同实例管理请求、Token、时间；实验臂进入请求键，避免跨臂响应复用 |
| 原 IRIS 参考评分器 | 保持只读，检测冻结后执行独立 12 例差分 |

E3 文件 SHA-256 仍为 `a9472b3f622e8b11064ca078b9c410e8d7768d9150727e18ff7565e37351dd36`。历史 910→455 只是重复查询的离线执行次数，不是实测模型 Token 节省。

## 2. 实际新增文件与默认行为

新增 15 个 Python 文件，均位于 `research/next_stage/`：

- `automatic_contract/{__init__,resolver}.py`：Maven/Gradle 字面依赖、精确版本、JAR 校验、签名、文档、实现及 Evidence Package。
- `expansion_agent/{__init__,agent,harness_adapter}.py`：一个 Expansion policy、ReAct 动作协议、工具视图及原账本适配。
- `evidence_rescan/{__init__,tasks}.py`：TP/FP/UNCONFIRMED 的确定性任务生成和有界执行。
- `candidate_fusion/{__init__,fusion,a1_adapter}.py`：原候选保留、方法分组、严格路径等价合并及原 A1 提交适配。
- `tests/{test_e4_e5,encoder_context_controls}.py`：工程夹具和独立编码上下文控制。
- `run_e4_e5_offline.py`、`audit_e4_e5_frozen.py`、`prepare_e4_probe.py`：零模型实验、冻结后诊断和未发送的下轮请求准备。

自动契约、Expansion、Rescan、Fusion 均默认关闭。没有修改 A1、原始评分器、旧实验报告或数据库。当前 Git 原有 18 项 tracked 改动及未跟踪文件保留。

Expansion 的每个非结束动作都必须包含假设、缺失事实、目的、预期证据；相同语义查询去重。工具支持符号搜索、方法窗口、调用者/被调用者、分派、字段、精确值消费者、局部关系、模板绑定查询和依赖契约。模板或框架事实不足时保持 UNKNOWN，不把接口存在当成绑定成立。

独立入口由源码中的操作/未决操作、框架声明和调用关系产生。方法名只能提供待解析的导航入口，不能产生 CWE 结论或漏洞。ReAct 可离开入口队列搜索其他符号，不受 A1 Top-K 限定。

真实接入时，`A1CandidateAdapter` 将 Expansion 的工具计数绑定到同一个 A1 runner，超出原工具上限会停止；`JournaledExpansionPolicy` 使用同一个 RequestJournal，不提供额外模型预算。依赖完整包保存在本地，工具只返回选中声明及支持证据引用，后续源码窗口最多 160 行。

## 3. E4 自动契约恢复

K 的依赖声明独立解析为 `org.owasp.encoder:encoder:1.1.1`。从实际已解析调用定位类与 API，自动恢复：

1. `java.lang.String forHtml(java.lang.String)`；
2. `java.lang.String forHtmlAttribute(java.lang.String)`；
3. `java.lang.String forJavaScriptSource(java.lang.String)`。

没有使用真实 CWE、补丁、目标方法或 E1 的人工补证正文。每个包包含项目调用坐标、声明文件哈希、二进制 Maven 元数据、两份归档校验、精确描述符、参数/返回值文档、实现、适用上下文及未决条件。

二进制 SHA-256：`45195faeb11e5ab6251da4f0f19f06748ab340f3477d2a5eef73bdf8a867c74d`。

源码 JAR SHA-256：`ba1a78bc05d178997bafb807f771efed55a283652e379ba35be1a29b61948c49`。

除校验归档坐标和相邻 checksum 外，禁用 annotation processor 重编译源码，再比较 **22 个实现类** 的方法、符号操作数、分支/异常范围。仅归一化常量池编号、`ldc/ldc_w` 宽度及指令地址布局；保留字符串常量内容、switch 键和真实目标差异。修改实现的同名源码 JAR 被拒绝。

`Encode.java:1131–1169` 的选中声明、`Encoders` 的具体工厂配置、`JavaScriptEncoder` 的模式实现均可追溯。自动发现的同类上下文文档还包括 Attribute 1045–1070、Block 1086–1115。相关文档自身不冒充逐方法二进制验证结论；整体实现类已另行核验。

| 上下文 | 恢复的契约边界 |
| --- | --- |
| JavaScript Source | 面向 JavaScript/JSON 源文件中的字符串内容，调用方负责引号；不能推广为 HTML 嵌入安全 |
| JavaScript Block | 处理 HTML script 块中的 JavaScript 字符串上下文；不能推广为任意 HTML 属性或通用 JSON 编码 |
| HTML Script Element | 外层 HTML 解析器会识别结束标签，JavaScript 字符串引用本身不能阻止该边界 |
| JSON | 独立 JSON 字符串与嵌入 HTML 的 JSON 不是相同外层上下文 |
| HTML 属性 | 普通 HTML 属性编码与属性内 JavaScript 字符串编码不同；仍需确认外层引用和实际消费者 |

真实 1.1.1 二进制的独立良性控制 **5/5 通过**：Source 独立 JSON 往返；Source 保留 HTML script 结束边界的负例；Block 去除字面结束标签；Block 不能当通用 JSON 编码器的负例；Source 不能直接放进带引号 HTML 属性的负例。额外工程负对照覆盖错误版本、错误重载、同名但实现不同的源码 JAR。

这证明自动恢复了关键版本化库事实，**没有证明 K 的外部输入或生产 HTML 消费者**。J/D/M 没有可恢复的匹配归档时保持无包，不借用 Encoder 契约。

限制：支持字面 Gradle 坐标、项目 POM 属性和本地 dependencyManagement；不执行构建脚本，不猜测动态版本、远程父 POM、BOM 或最终部署 classpath。模块版本/归档归属有歧义、源码依赖无法编译、归档不匹配或规模超出比较界限时返回 UNKNOWN。

## 4. 四组离线实验与逐例结果

A0 为冻结原 A1；A1 为 A0+自动契约；A2 为 A0+Independent Discovery；A3 为 A0+Discovery+Rescan。所有组使用相同源码、静态产物、缓存策略、候选提交协议和输出上限。以下 A2/A3 是标明 `OFFLINE_SCRIPTED_NAVIGATION` 的证据驱动工具预演，不是 LLM 输出或付费模型响应回放。

| 样本 | A0 原读目标 | 独立入口数 | A2/A3 各新增 A1 未读方法 | 新增目标方法 | A2 / A3 工具调用 | 新增候选 / 再扫描任务 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| D / 0062 | 2/3 | 84 | 6 / 6 | 0 / 0 | 12 / 14 | 0 / 0 |
| J / 0077 | 0/2 | 273 | 6 / 6 | 0 / 0 | 12 / 15 | 0 / 0 |
| K / 0087 | 4/6 | 35 | 6 / 6 | 0 / 0 | 12 / 12 | 0 / 0 |
| M / 0114 | 2/2 | 468 | 6 / 6 | 0 / 0 | 12 / 14 | 0 / 0 |
| HTTP 编码负对照 | 不适用 | 0 | 0 / 0 | 不适用 | 0 / 0 | 0 / 0 |
| 固定命令负对照 | 不适用 | 1 | 1 / 1 | 不适用 | 2 / 2 | 0 / 0 |

A2/A3 访问集合高度重叠，不能把四例 24 个方法计为 48 个独立发现。入口数包含待解析操作和框架声明，不代表风险数量。目标覆盖只在检测侧 215 文件冻结并校验后由独立诊断计算，没有反馈到入口选择、排序或路由。

**J**：工具确实访问六个未读方法，但未恢复两个目标方法；原检索覆盖瓶颈仍在，不能把增加读码量当作检出改进。

**K**：自动恢复了此前需要人工提供的精确契约，已有 4/6 目标读取没有改变；尚缺真实输入及返回值消费者/外层 Web 上下文。契约不能自动生成最终漏洞。

**D**：新导航没有补齐第三个目标读取。已读生命周期/文件操作不能凭 `Execution.run` 名称升级为命令执行证据；本轮没有新增可信命令候选。

**M**：原目标已读取 2/2，新读方法没有增加目标覆盖。不能把原位置命中或动态库加载直接当成另一类注入已成立。

新消费者关系为 0；新增有效/通过验证候选为 0；新增错误 CWE 候选为 0（因为没有新增候选）；新增 Benchmark 命中未测量。无新增候选时去重率和验证通过率无统计分母；raw metrics 的零占位不应解释为实测 0% 通过率。

## 5. EVP 与 Candidate Fusion

Rescan 任务包含要求的全部字段；只引用有源码哈希、位置和 evidence ID 的 confirmed facts。TP 搜相似操作及条件，FP 仅使用已确认保护，UNCONFIRMED 仅查询事实/未知条件。任务必须指向新方法、消费者或新关系；候选同级最多触发一次，重复任务去重。

开发样本的 A1 retained 候选保持 UNCONFIRMED。没有把 Benchmark 位置命中转为 TP。生产样本没有同时满足 confirmed 事实和未探索目标的任务，故任务数、任务访问和新候选均为 **0**；A3 的额外 2/3/2 次调用只是有界调用者查找。EVP 闭环成功条件未通过。TP/FP/UNCONFIRMED 的生成、去重和新目标执行只在独立夹具中验证。

Fusion 保留全部 A1 候选及顺序；原集合不参与新候选重排。方法分组不删除不同 CWE、Sink 或机制。只有完整路径、源码内容哈希、CWE、输入/效果/防护及条件均相同才合并，证据和来源在 sidecar 合并。超限新增项保留为 deferred。多个工具命中同一方法不提升可信度。

所有项目的原集合逐项相等，新增原始集合为空。夹具验证精确合并、不同机制保留、源码哈希变化不合并、输出上限及原 A1 精确表达式校验；这不是项目候选质量收益。

## 6. 主指标与真正负对照

原 12 例继续为 **#Detected 10/12，AvgFDR 0.565972，AvgF1 0.552994，CWE 一致命中 8/12**。本轮没有更新这些成绩。

| 样本 | A0 历史 #Detected | A0 FDR | A0 F1 | A0 CWE 一致 |
| --- | ---: | ---: | ---: | ---: |
| D | 1 | 0.75 | 0.400000 | 0 |
| J | 0 | 1.00 | 0 | 0 |
| K | 0 | 1.00 | 0 | 0 |
| M | 1 | 0.50 | 0.666667 | 0 |

A1/A2/A3 的真实模型主指标均为 **未运行/未测量**，不填零，不沿用 A0 冒充新实验结果。

负对照 1 是原冻结 HTTP handler：外部 query 经过 HTML 文本编码后进入 HTML text 响应。负对照 2 是新建、实际编译执行的固定 `ProcessBuilder` 程序：固定可执行文件、固定实参、不读取传入参数。两者都有实际代码，第二个实际输出已校验；都没有新增候选。固定命令仍可作为待核查操作入口，不因此判为命令注入。第二个没有历史模型运行，A0 明确为 `NO_HISTORICAL_MODEL_RUN`；不声称测试了模型真负率。

## 7. 回归、成本和失败记录

最终 **382 passed**：358 项既有 unit、6 项 E2/E3、18 项本轮测试。另有一项既有 jsonschema 弃用警告。全部原候选、读取、库存、静态候选、review 和 trace 均通过默认关闭回放。D/J/K/M/HTTP 负对照分别复用 27/18/28/20/5 个冻结响应，共 98；核对完整上下文、原提示词和请求键，并处理真实历史前缀账本。D 的 27 是逻辑响应数，其中 3 个是既有 r12 精确前缀，24 个为该历史 A1 新请求，本轮新增为 0。

原评分器 SHA-256 保持 `9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404`。12 例 × 4 子集共 **48/48** 与原始参考一致，含 `ignore_code_flow` 实际规则。

| 本轮最终离线运行成本 | 实测 |
| --- | ---: |
| 新外部模型请求 / Token | **0 / 0** |
| 导航及再扫描查找工具调用，24 个 shadow 配置合计 | 107 |
| E4 JDK 子进程 | 18，合计 8.577 秒 |
| 编码上下文控制及固定命令控制子进程 | 4 |
| 上述新增机制工具/子进程合计 | 129 |
| 六例最终离线流程总耗时 | 36.779 秒 |
| 最终工程回归 | 12.80 秒 |

129 不含 A0 历史轨迹的本地工具回放 I/O、静态索引初始化及本轮研发期间的多次离线重试；不是整个研发过程工具总量。逐臂耗时、工具调用和 E4 每条命令/输出哈希见 raw artifacts。缓存命中/执行均如实记录，本预演未调用新的值槽查询，不宣称模型 Token 节费。

失败全部保留：初始接口适配错误、UNKNOWN 导航遗漏、部署包缺 schema/查询文件、冻结模块相对导入、r12 前缀/全前缀账本处理、一次 Python 语法错误、javap 注释/常量池布局比较错误和计划中错误假设 `case SOURCE`。这些均为离线失败，没有发送模型请求。旧输出目录不覆盖，`offline-01` 至 `offline-07` 及其日志仍在实验服务器；本地附带失败日志。先前全类匹配 UNKNOWN 不计为成功恢复。

最终共享工具预算防护在独立 `code-budget-final` 快照中。先前 316 文件实现恢复后逐哈希校验通过；过程中 pytest node 缓存变动的核验失败也保留，缓存仅在与原哈希完全匹配后恢复。最终代码清单排除可变 pytest 缓存。shadow 测量复用：该防护绑定在工具预演中未启用，原输入/工具结果不变；新增绑定行为由专门测试验证。

## 8. 冻结与交付位置

服务器独立根目录：

`/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/a1-e4-e5-20261110/run-01`

只读历史验证：A1 代码 248 文件、CD 60 文件、十二例 31,021 文件、E1–E3 1,014 文件全部通过。最终检测侧冻结 215 文件，零请求账本为空文件。

- 检测 manifest：`51097ef511cef2c085a8551a4e827d8a9392b8143c68fef24a55eb27ed26361f`。
- 最终实现 `implementation-budget-final.sha256`：`ec5bdb0ace84c2223c678623256f51484359c3db93e493bb4c34f5b6e19e9390`，311 文件。
- 上一实现 manifest：`81eae3cbca9767211ef4f555ebeaaf186c881db83a83d0b80df38f3b697fa557`，完整保留。

本地结果：[results/e4-e5-20261110](results/e4-e5-20261110)。关键原件：`offline-final/*/automatic-contracts.json`、各臂 `navigation/rescan/fusion/metrics/source-evidence.json`、`post-freeze-diagnosis.json`、`validation/scorer-differential.json`、工程和失败日志。归档/JAR、数据库和更早未完成输出仍保存在对应服务器目录。

在服务器最终代码快照下，可用以下命令复验工程检查（不连接模型）：

```bash
LAB_BASE=/home/dcj/java_vuln_work1/vecho-reproduction
RUN=$LAB_BASE/agentic-path-builder-20261109/a1-e4-e5-20261110/run-01
cd "$RUN/code-budget-final"
TIKTOKEN_CACHE_DIR=/tmp/data-gym-cache \
PYTHONPATH=.:src:reproduction:research/next_stage:$LAB_BASE/experiments/work1-m7-source-only-20261108/test-deps \
"$LAB_BASE/.venv/bin/python" -m pytest -q tests/unit research/next_stage/tests research/next_stage/test_evidence_retrieval.py
```

重新运行离线 runner 必须指定新的 `--output` 目录；不得覆盖 `offline-final`。标签诊断与评分脚本只能在 detector manifest 校验之后运行。最后交付清单 `results/e4-e5-20261110/local-delivery.sha256` 从仓库根目录校验，涵盖本轮代码、报告和同步的原始结果，不替代服务器历史冻结清单。

## 9. 下一轮真实模型计划——仅准备，未发送

只建议验证 **E4 自动补证是否替代人工补证**，暂不验证 E5。具体请求已生成：[计划](results/e4-e5-20261110/real-model-plan/plan.json)、[请求正文](results/e4-e5-20261110/real-model-plan/request.json)。

使用 K 冻结 trace index 71，Reasoning 前缀 17 请求、163,311 Token。选择依据是实际依赖调用和自动恢复的精确契约，不使用标签。保留原 A1 系统提示词，只加入自动来源的精确文档、工厂和模式源码窗口。关闭 B1、E5、Rescan。

拟新增 **最多 1 次请求、40,000 Token、无重试**，`gpt-6.1-sol`，原输出上限 4096。o200k admission 估算 **17,654 Token**，不是实耗。含前缀最多 18 请求、203,311 Token，低于原 28/300,000 上限。原 A0 请求键 `0244db8ce1b97836a535f1a4b98c3967e45fc7f3e224ebf213c1947ee197c857`；新输入键已变化，必须真实调用，不能复用 E1 C/D 或另一实验臂输出。

拟发送正文 SHA-256：`d90dce223dcb94326d208a55509aadb4e6e72022015ca4427717fdf914074583`。目的地记录为 `https://api.openlux.ai/v1/chat/completions`；状态为 `PREPARED_ONLY_NOT_AUTHORIZED_NOT_SENT`。必须另行授权，本轮不执行。

单次检查模型是否引用自动证据、是否保留输入和消费者未知、是否产生通过原 A1 协议的新条件候选。若未使用证据或没有可核验改善，立即停止。不得据此更新原十二例主指标。

**决策：E4 达到离线恢复条件，值得一次单请求对照；E5 只有工程能力及无新增目标覆盖的工具预演，Discovery/EVP 成功条件均未满足。A1 继续作为唯一基线，本轮完成后暂停。**
