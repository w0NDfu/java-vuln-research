# FastTrack A1 CEG 离线验收

独立分支 `codex/fasttrack-a1-ceg` 已实现 CEG。入口是 `a1_ceg.build_ceg_runner` 或 `run_ceg`，由调用方传入原 A1 策略。两臂复用冻结 FastTrack A1 和已有无数量截断候选适配器。原 Discovery、源码步骤、Reasoning 基本判断、Verification 与 IRIS 实现沿用。CEG 在 Reasoning 附加 `codeql_facts` 及解释字段，其他角色正文沿用原格式。关闭 CEG 时不创建 Provider。 [实际代码差异](F:/ForGithub/java-vuln-research/research/next_stage/results/a1-ceg-offline-20261112/implementation.diff)

Provider 一次校验并加载现有关系 CSV 和 Native SARIF。它检查冻结审计清单、源码树、数据库表与源码归档、执行收据、查询和导出的哈希。坐标用已存在的 A1 方法范围关联，只有唯一匹配才附方法 ID。每条事实包含稳定 ID、关系种类、双端行列、原始记录位置、查询和规则来源、数据库与导出哈希及 UNKNOWN 项。虚分派、字段写读、CFG 后继和直接调用分别保留各自的静态语义。

每个焦点最多 **8 条事实、12,000 字节的规范化事实 JSON**。Native 路径优先，其次是精确直接调用、虚分派候选、局部值流、字段写读和 CFG。Native 路径最多保留 8 个原始路径位置，保留首尾并记录省略数。相同原始记录在一包内只出现一次，跨请求复用缓存。Provider 读取 CSV 与 SARIF 各一次，A1 自己的原有静态加载继续独立执行。

可选的 `fact_refs` 仅接受当前 Reasoning 事实包中的 ID，并逐项验证事实类型、产物 SHA-256 和双端行列。引用另存到 `codeql-fact-refs.jsonl`，原候选和 Verification 输入结构保持原样。合法引用不改变判定或可信级别。

## 真实产物验收

- `pool_0003` 从冻结 SARIF 提取了 `java/path-injection` 路径。已发历史焦点的离线请求包包含 `runs[0].results[0].codeFlows[0].threadFlows[0]`，双端行列与封存 SARIF 一致。
- J 从冻结 CSV 第 **36,101** 条记录提取了 `XxlJobTrigger.java:114:51 → ExecutorBlockStrategyEnum.java:25:45` 的直接调用。它进入对应历史焦点的离线捕获正文，仍标明运行时可达性和实参值传播未知。
- 两例真实事实的有效引用均通过。篡改 ID、产物 SHA-256、列号或事实类型均拒绝。单元测试也覆盖了重复、未曝光 ID 和篡改事实副本。
- 两例的 Discovery inventory 在两臂间完全相同。关闭 CEG 后，抽取的 **12 个**历史焦点 Reasoning 正文均与原封存正文一致。开启 CEG 后，移除两个新增字段即可逐项对回原正文。验收中反复取同一焦点，Provider 的 CSV 和 SARIF 读取数始终各为 1。

[两例结构化事实](F:/ForGithub/java-vuln-research/research/next_stage/results/a1-ceg-offline-20261112/examples.json) · [引用校验与关闭一致性收据](F:/ForGithub/java-vuln-research/research/next_stage/results/a1-ceg-offline-20261112/acceptance.json) · [离线复核脚本](F:/ForGithub/java-vuln-research/research/next_stage/results/a1-ceg-offline-20261112/verify-real-inputs.py)

| 样本和焦点 | 可关联 | 提供 | 数量截断 | 字节截断 | 省略的路径位置 | 额外输入 Token 估算 |
|---|---:|---:|---:|---:|---:|---:|
| pool_0003 · AbstractResourceHandler.getResource | 175 | 5 | 0 | 170 | 225 | 4,819 |
| pool_0003 · ClassPathResourceHandler 构造 | 37 | 8 | 29 | 0 | 0 | 3,632 |
| pool_0003 · ClassPathResource 构造 | 38 | 5 | 0 | 33 | 155 | 4,841 |
| pool_0003 · ClassPathResource.exists | 87 | 5 | 0 | 82 | 155 | 4,841 |
| pool_0003 · AbstractFileResolvingResource.getFile | 71 | 5 | 0 | 66 | 225 | 4,819 |
| J · XxlJobFileAppender.readLog | 224 | 8 | 216 | 0 | 0 | 3,840 |
| J · SampleXxlJob.commandJobHandler | 0 | 0 | 0 | 0 | 0 | 141 |
| J · WebExceptionResolver.resolveException | 150 | 8 | 142 | 0 | 0 | 3,746 |
| J · JobCodeController.save | 195 | 8 | 187 | 0 | 0 | 3,775 |
| J · XxlJobTrigger.processTrigger | 735 | 8 | 727 | 0 | 0 | 3,836 |
| J · GlueFactory.loadNewInstance | 100 | 8 | 92 | 0 | 0 | 3,782 |
| J · JobCodeController.index | 108 | 8 | 100 | 0 | 0 | 3,771 |

Token 通过离线缓存的 `o200k_base` 对相同请求正文的增量测得，包含解释字段和 JSON 分隔符。按原历史焦点及请求次数保持不变外推，`pool_0003` 的 14 次 Reasoning 约增加 **64,037 输入 Token**，J 原 A1 的 17 次约增加 **53,545**。按每百万输入 Token 单价 \(p\) 折算，分别约为 \(0.064037p\) 与 \(0.053545p\)。这不含生成变化、提供方分词差异、缓存折扣和请求数变化。同预算下，额外证据也可能减少可发出的后续请求。实验室单次离线构建实测，启用 CEG 约额外耗时 **1.11 秒 / 1.55 秒**，受文件缓存和机器负载影响。 [逐焦点成本与截断数据](F:/ForGithub/java-vuln-research/research/next_stage/results/a1-ceg-offline-20261112/focus-costs.json)

全量无模型单元回归 **387 项通过、2 项跳过**。本次真实模型请求、正式检测运行和评分均为 **0**，尚未启动固定成对实验。
