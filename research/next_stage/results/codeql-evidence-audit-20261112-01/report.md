# CodeQL Evidence Audit

**现有 CodeQL 产物值得进入小规模 CodeQL-guided A1 成对实验。** 它能补充精确调用方向、未读端点的位置、局部流和已报告的 Java 污点路径。原 A1 实际发送了方法源码和导航投影，已有路径正文及多种关系细节没有进入请求。最值得先做的是一个按当前 Java 焦点取证、带原始坐标和出处的 CodeQL 证据接口。

范围为最近冻结的五个项目。J 的原 FastTrack A1 和 Wide1 单独核对，另外用五个冻结 `interface_only` 轨迹检查同类 Java 输入，后者保留衍生版本身份。审计只读取已有产物，使用封存的方法 ID 与文件行范围做坐标关联。未执行新 CodeQL 查询、模型请求或评分，未使用目标标签，未修改 A1 或 Resource Resolver。

## 数据库、查询和现有输出

五库均为 CodeQL CLI **2.26.4** 的 finalized Java 数据库。五份源码树哈希与图导出、Native 执行收据一致。按数据库 `sourceLocationPrefix` 对齐后，数据库归档中的 Java 文件全部与对应冻结源码逐字节相同。清单绑定了源码树、数据库 YAML、`db-java` 表文件树、`src.zip`、图 BQRS/CSV、Native report/SARIF、执行收据和查询文件哈希。数据库结果缓存的 BQRS 也单独列出。源码版本以精确快照哈希标识。 [完整哈希清单](F:/ForGithub/java-vuln-research/research/next_stage/results/codeql-evidence-audit-20261112-01/inventory.json) · [缓存与补充收据](F:/ForGithub/java-vuln-research/research/next_stage/results/codeql-evidence-audit-20261112-01/additional-receipts.json)

| 项目 | 源码树 SHA-256 前缀 | 数据库归档匹配的 Java 文件 | 关系 CSV 记录 | Native 结果 / 带路径结果 | SARIF 线程流 / 路径位置 |
|---|---|---:|---:|---:|---:|
| pool_0003 | `a99b3d29cc15` | 167 | 50,823 | 12 / 12 | 48 / 2,144 |
| pool_0019 | `a1b1e6cecf7e` | 232 | 200,027 | 4 / 0 | 0 / 0 |
| pool_0026 | `8051d6f1f9e0` | 91 | 26,630 | 1 / 1 | 2 / 6 |
| pool_0030 | `9f1abb3db530` | 135 | 53,292 | 8 / 0 | 0 / 0 |
| J-0077 | `e27b93f00c91` | 146 | 49,679 | 0 / 0 | 0 / 0 |
| **合计** | | **771** | **380,451** | **25 / 13** | **50 / 2,150** |

导航产物来自 `w0ndfu/msa-p0-a@0.0.1` 的 `RepositorySiteGraph.ql`，实际执行的查询文件哈希为 `82348bcd6ca495b6a5fe2ca164988b9c02febe30209f8616aae5847aafd4cbb3`。归档的导航包锁文件声明 `java-all@9.2.3`。Native 执行收据指定 `codeql/java-queries@1.11.9`，其包元数据声明 `java-all@9.2.4`。这两个版本字段分别来自不同产物链。导航查询执行日志没有单独列出实际解析到的依赖路径，故导航的动态解析版本保留为未独立核验。

| 导航查询实际输出 | pool_0003 | pool_0019 | pool_0026 | pool_0030 | J-0077 | 含义 |
|---|---:|---:|---:|---:|---:|---|
| 直接调用 | 1,299 | 5,117 | 381 | 1,018 | 810 | Java 调用点指向静态解析的声明 |
| 声明调用 / 可能虚分派 | 809 / 742 | 2,092 / 7,971 | 204 / 380 | 960 / 921 | 794 / 130 | 分派候选未验证运行时接收者 |
| 调用目标类型 / 常量实参 | 4,672 / 2,013 | 17,070 / 8,433 | 1,943 / 389 | 4,979 / 1,148 | 4,159 / 1,173 | 声明类型和常量实参序号 |
| 局部值流 / 返回位置 | 4,382 / 610 | 17,091 / 971 | 2,820 / 556 | 5,004 / 450 | 5,090 / 588 | `localFlowStep` 与返回表达式坐标 |
| 字段写读候选对 | 2,188 | 5,846 | 626 | 1,394 | 1,151 | 共享同一字段声明，未证明同一实例或读到该次写入 |
| CFG 后继 | 34,108 | 135,436 | 19,331 | 37,418 | 35,784 | 控制流拓扑，未携带分支真假或防护有效性 |

Native 收据覆盖 **27 个查询文件**，含标准与 experimental 变体。下表按实际查询所在 CWE 目录归组。所有五份 SARIF 的执行均成功。Native canonical report 保留了两例的路径记录，供 A1 加载。

| 查询组 | 已执行查询范围 | 五例实际结果 |
|---|---|---|
| CWE-22，2 个 | TaintedPath、ZipSlip，均为路径查询 | `pool_0003` 12 条 `java/path-injection`，`pool_0026` 1 条 `java/zipslip`，均带路径 |
| CWE-78，7 个 | 相对命令路径、命令拼接、命令实参与环境流，以及 3 个 experimental 命令查询 | `pool_0019` 4 条、`pool_0030` 8 条，全部来自相对命令路径或命令拼接查询，SARIF 无 `codeFlows` |
| CWE-79，3 个 | Java XSS 路径，另含两项 Android WebView 配置检查 | 0 条结果 |
| CWE-94，15 个 | Groovy、表达式语言、模板、脚本引擎、Spring View 及部分 Android 加载场景 | 0 条结果 |

`pool_0003` 的 48 条线程流各自经过至少两个能唯一关联的已封存 Java 声明。它们是查询模型下的跨方法路径见证。`pool_0026` 的两条线程流各关联到一个方法。图 CSV 没有单独的实参到形参或返回值到调用结果关系。已有 `ValueBridges.ql` 源码包含这些关系的查询定义，但当前五例未找到可绑定的独立桥接导出。旧的独立桥接产物另列为未绑定旁证。五例的独立调用图证据来自关系 CSV 的调用类行。没有找到与这五个快照绑定的独立 Guard、防护见证或通用全局数据流导出。 [原生路径坐标](F:/ForGithub/java-vuln-research/research/next_stage/results/codeql-evidence-audit-20261112-01/native-facts.json) · [路径跨方法对应](F:/ForGithub/java-vuln-research/research/next_stage/results/codeql-evidence-audit-20261112-01/native-cross-method.json)

## A1 已发送什么

原 A1 发送焦点及邻近方法源码窗口，另带 `related_methods` 和部分 `follow_graph` 导航结果。导航摘要按邻居去重，保留种类和对端行号，每份列表最多 16 项。它省略了边的完整双端坐标、方向和查询出处。原 A1 读取 canonical report 并映射静态位置与路径节点，用于 `codeql_alert` 标志和优先级。七组实际发送的请求正文均未发现原生路径、Source/Sink 结构或 Guard 见证字段。`pool_0003` 的实际请求中有 24 个方法带 `codeql_alert=true`，`pool_0026` 有 1 个，其余为 0。

逐请求用冻结模型、提示、输出上限和正文重算请求键，对齐账本上的物理发送及回执。Wide1 额外核对了 **115 条**保存的传输正文与源码曝光收据。CSV 关系以任一端所在文件和行号唯一落入实际焦点声明为关联条件。重叠声明无法唯一识别时保留未知。模型收到的导航摘要与 CSV 用「焦点 ID、对端 ID、关系种类、对端行号」对齐，分别记录唯一、多条或无匹配。计数单位为 CSV 记录及独立导航投影，复用同一图的不同轨迹分别统计。

| 轨迹 | 焦点 / 物理 Reasoning | 关联 CSV 行 | 投影唯一 / 歧义 / 无匹配的 CSV 行 | 其中调用与字段类无匹配行 | 已发投影中，输出未引用对端 / 无可解析输出 | 关联 Native 结果 |
|---|---:|---:|---:|---:|---:|---:|
| J 原 FastTrack A1 | 7 / 17 | 1,781 | 38 / 19 / 1,724 | 86 | 58 / 0 | 0 |
| J Wide1 | 49 / 111 | 10,573 | 164 / 92 / 10,317 | 302 | 218 / 0 | 0 |
| pool_0003 对照臂 | 5 / 14 | 336 | 29 / 6 / 301 | 56 | 24 / 0 | 11 |
| pool_0019 对照臂 | 5 / 12 | 884 | 32 / 17 / 835 | 130 | 33 / 0 | 0 |
| pool_0026 对照臂 | 2 / 4 | 529 | 13 / 3 / 513 | 6 | 10 / 10 | 1 |
| pool_0030 对照臂 | 1 / 1 | 229 | 8 / 0 / 221 | 0 | 0 / 8 | 0 |
| J-0077 对照臂 | 3 / 11 | 790 | 14 / 5 / 771 | 15 | 12 / 0 | 0 |

「无匹配」指送出的正文中找不到对应的结构化导航投影。源码可能已包含该位置，且投影不会保留原始边的全部信息。唯一匹配也只证明投影可追溯到一条原始记录。引用按同一请求的可解析输出中，候选步骤、检索请求或 lead 是否显式出现对端 ID 统计。原格式没有边 ID，因此无法用它统计模型是否实际利用了边。J 原 A1 发出 62 个不同投影，4 个对端被显式引用，58 个没有。J Wide1 为 252、34、218。`pool_0030` 的发送无回执，8 个投影全部归入无可解析输出。

关联明细逐条给出 CSV 记录号、双端行列和对应的请求键、trace 行号、物理请求序号及回执行号。Native 关联给出 SARIF run/result/flow/step 索引。审计发现 J 原 A1 的 86 条无投影记录既没有导航投影，两个端点也未同时落入对应焦点的任一已发送源码窗口。Wide1 的同口径数为 386。 [请求与焦点明细](F:/ForGithub/java-vuln-research/research/next_stage/results/codeql-evidence-audit-20261112-01/focus-request-audit.json) · [逐行 CodeQL 关系 JSONL.gz](F:/ForGithub/java-vuln-research/research/next_stage/results/codeql-evidence-audit-20261112-01/focus-linked-codeql-rows.jsonl.gz) · [源码窗口对照](F:/ForGithub/java-vuln-research/research/next_stage/results/codeql-evidence-audit-20261112-01/source-window-comparison.json)

## A、B、C 的实际增量

| 供给方式 | 从现有证据得到什么 |
|---|---|
| A，原请求源码窗口 | J 原 A1 的第 12 次物理请求含 `XxlJobTrigger.java:111–199`，第 114 行可读到调用表达式。该请求未给出对应枚举方法的声明窗口。源码仍适合判断实际参数表达式、分支语句和局部条件。 |
| B，现有 CodeQL 事实 | J 的 `graph.csv` 第 36,101 条 CSV 记录给出 `XxlJobTrigger.java:114:51 → ExecutorBlockStrategyEnum.java:25:45` 的直接调用，补上经查询定位的方向和对端锚点。另一个真实例子是 `pool_0003/native.sarif` 的 `runs[0].results[11].codeFlows[0].threadFlows[0]`，保存了跨方法、按顺序排列的原生路径；A1 的布尔标志无法表达其路径内容。 |
| C，源码加 CodeQL | 在 J 同一请求的真实源码片段旁附上该直接调用。模型可把词法调用与查询已解析的目标对齐，并以对端行号选择必要补读。事实包同时标明实参传递、路径条件和运行时影响仍为 UNKNOWN。 |

[可直接复用的结构化样例](F:/ForGithub/java-vuln-research/research/next_stage/results/codeql-evidence-audit-20261112-01/llm-evidence-examples.json)

## 未建模边界与下一步

- **数据库能查、当前没导出。** Java 实参到形参、返回值到调用结果，以及限定在明确程序点的条件见证。已有 `ValueBridges.ql` 仅证明部分查询定义存在。CFG 邻接不提供分支极性，Native 路径结果也未提供独立的防护充分性证明。
- **已有事实，仍缺值传播证明。** 字段写读对只证明同字段引用，虚分派只给出候选。运行时接收者、对象别名、读写顺序、授权和环境条件保持 UNKNOWN。
- **当前产物未建立跨语言链。** 五库均为 Java。没有证据连接 Java 持久化或 JSON 返回到实际 Mapper/XML、页面 JavaScript 与浏览器消费。Java 查询包含部分模板或 WebView 检查，不能据此给 J 补造完整路径。J 的 Native 结果为零。

对「CodeQL 本身无法建立多少关系」没有可审计的总体分母。能确定的是当前五例中上述独立实参／返回桥、Guard 证明和端到端跨语言链的绑定产物数量均为 0。缺少导出与已执行查询零结果保留各自状态，运行时不确定性保留 UNKNOWN。

**只建议下一项改动：给 A1 增加按焦点绑定的、限量的 CodeQL 事实字段。** 从已绑定的 CSV 和 Native SARIF 选取关联事实，按证据种类传递两端坐标、方向、原始产物哈希、查询／规则 ID 及已知限制。先离线验证事实确实进入实际请求正文且可以被显式引用，再考虑固定预算的成对实验。首个实验可以检验现有 Java 证据的供给效果，跨语言链留在实验结论之外。
