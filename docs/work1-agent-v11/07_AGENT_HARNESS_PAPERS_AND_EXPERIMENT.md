# Evidence-Driven Agent Harness for Repository-Level Vulnerability Detection

研究任务是在未知目标标签的 Java 源码快照中搜索 CWE-22、CWE-78、CWE-79 和 CWE-94。主要问题是，在静态分析缺少路径时，Agent 能否找到可复核的程序证据，并在相同资源预算下通过定向恢复增加有效发现。

## 十篇论文

### 1. vEcho

arXiv v2 §III–IV 将 CodeQL、Coverity 和 ScanAgent 的候选合并，再由 VerifyAgent 调用工具核查上下文。认知记忆复用项目知识和通用经验，EVP 把复核发现的根因与误报模式反馈到 ScanAgent。arXiv v2 表 II 为 78/120，表 III 去除 EVP 后为 62/120。作者的 SSRN 摘要及公开结果 CSV 为 73/120，两个口径分别保留。公开代码中，ScanAgent 的 ContextAudit 有源码引用与结构门槛，Judge 有独立工具循环，跨轮衔接依靠文件。作者的历史静态告警和知识快照缺失。我们借鉴“发现、复核、复扫”拆分，分别记录候选首次出现、最终采纳及复扫增量。 [arXiv v2](https://arxiv.org/html/2603.01154v2) · [作者公开代码](https://github.com/vEcho-project/vEcho/tree/68da10388878f8626f0a1d124e500c979ac1e82d) · [SSRN 摘要](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=6981148)

### 2. IRIS

§3、§5 和附录 C 从项目提取第三方库和公开 API 的候选接口，用 LLM 推断 source/sink 规范，交给 CodeQL 做全局分析，再用上下文分析筛查告警。ICLR 2025 表 1 的 CodeQL 2.15.3 是 27/120，IRIS + GPT-4 是 55/120。原实验按 CWE 使用专门查询，路径与修复函数相交是基准代理指标。借鉴方式是让模型提出可审计的端点与摘要，由分析器构造路径，并把原文指标保留在协议对齐对照中。 [ICLR 论文](https://proceedings.iclr.cc/paper_files/paper/2025/file/582d4e27fa24168f3af1f4582655034b-Paper-Conference.pdf) · [同版 HTML](https://arxiv.org/html/2405.17238v3)

### 3. Argus

§3–4 从项目依赖和公告、社区线索中找危险 sink，并通过 ReAct PoC Agent 调查。Re³ 先找通往 sink 的静态路径，遇到断点时从 sink 向上回溯，把上游调用作为临时 sink 做前向分析，最后审查连接与净化。评测对象是 7 个大型 Java 仓库，表 2/3 给出发现数和 token，无法用作 120 案例的检出率。迁移的是“前向失败后，从 sink 回溯并定位缺失边”。项目级 CWE-Blind 运行使用冻结的通用知识，不开放针对测试项目的公告检索。 [原文 §3–4](https://arxiv.org/html/2604.06633v1)

### 4. CognixShield

§3–5 从 AST 递归分块并建立向量索引，从已知危险 API 的调用点向外拉取上下文，以 PoV 测试表达触发条件后交给模型判断。57 个 Java 应用上报告 95% recall 和 89% F1。已知危险 API 与 PoV 是原方法输入。我们的迁移点是完整语法边界、精确位置和跨过程按需读取，触发条件须从当前仓库推断。向量相似度只负责检索或排序，边的证据另行记录。 [ESEM 全文](https://drops.dagstuhl.de/storage/00lipics/lipics-vol394-esem2026/LIPIcs.ESEM.2026.1/LIPIcs.ESEM.2026.1.pdf)

### 5. RepoAudit

§3–4 用 Initiator 找分析起点，Explorer 在函数内按可行路径提炼数据流事实，再沿调用传播。记忆缓存已分析函数和状态，Validator 检查事实及分支条件能否共存。ICML 版在 15 个项目上报告 40 个真 bug 和 78.43% precision，任务涉及 C/C++ 的空指针、内存泄漏和释放后使用等问题。Java 侧借鉴按需探索、带调用上下文的缓存键和独立复核，特别核对跨函数实参/形参、返回值和互斥路径。 [方法全文](https://arxiv.org/html/2501.18160) · [ICML 版本](https://proceedings.mlr.press/v267/guo25n.html)

### 6. SCOUT

作者接受稿以文件依赖图做粗粒度导航、函数索引做精确读取。给定目标函数后，Agent 从局部子图出发，根据需要读函数或扩大子图。PrimeVul 的 C/C++ 主实验包含 435 对，报告 108 对同时判对。已给目标函数的设置适合作为检索/判断的对照设计，项目级发现要单独测候选覆盖。Java 中先由调用和数据流关系扩展邻接实体，文件级关联作为低置信导航线索。 [作者接受稿](https://www.researchgate.net/publication/406031677_SCOUT_LLM-Driven_Vulnerability_Detection_via_Interactive_Repository_Exploration) · [IEEE DOI](https://doi.org/10.1109/ACCESS.2026.3700477)

### 7. Vul-RAG

§4–5 从漏洞及修复对提炼功能语义、触发条件、根因和修复策略，通过功能语义检索知识并对照当前代码。PairVul 测的是漏洞函数和相似修复函数的成对判别。对我们的意义是将 Knowledge RAG 做成含适用条件、反例、危险行为和所需源码证据的规则卡，按功能语义召回。知识卡生成假设，报告中的路径仍需来自当前快照。测试家族及其别名、版本和补丁排除在知识库建设之外。 [作者全文](https://arxiv.org/html/2406.11147v3) · [TOSEM DOI](https://doi.org/10.1145/3797277)

### 8. AgentFlow

§4–7 用有类型的图表示角色、工具、消息和协作，外循环根据执行结果、覆盖率、分支和 sanitizer 信号定位失败并改写 Harness。评测包括 TerminalBench-2 和可编译、可插桩的 Chrome。我们先在单个项目内用可观察的证据缺口进行路由，固定调度规则开展评测。自动搜索拓扑属于以后独立的外循环实验。 [原文](https://arxiv.org/html/2604.20801v1)

### 9. MetaVul

优化器保留结构化推理和判定格式，读取旧 Harness 的轨迹、日志和指标，在脆弱/修复函数对上迭代，按准确率和成本保留 Pareto 候选。论文用 202 对优化、430 对做未见验证，并检验跨模型迁移。其任务是函数级判断。我们借鉴开发集优化、按项目家族隔离和运行轨迹归因，配对测试中单独扫描两个版本，由评测侧配对。 [原文](https://arxiv.org/html/2610.40721v1)

### 10. How Much Does the Harness Matter, and for Whom?

论文对 24 个 model-runner 组合做评测，并用 4 个模型比较不同上下文条件。表 3 以弱提示为参照时，部分模型增加发现，但表 4 和 §17 把工程化提示单列后，预设 CodeQL-CPG 组只在 Gemma 上超过同模型的工程化提示基线。不同模型的误报和成本方向也不同。我们的消融应固定提示模板和模型快照，只改一项上下文策略，并同时报告真发现、误报和实际 token。 [原文 §4、§17](https://arxiv.org/html/2610.28802v1)

## 数据与输入协议

1. 从 [CWE-Bench-Java 作者仓库](https://github.com/iris-sast/cwe-bench-java) 和 [IRIS v1](https://github.com/iris-sast/iris/tree/v1) 冻结原始 120 案例。开跑前生成清单，逐案例核对漏洞提交、匿名源码树哈希、构建/数据库身份、查询包版本和摘要。冻结清单需要通过 120 行、唯一案例、四类分布和方法标签可用性检查。
2. 按仓库家族分组划分开发集和留出集。同仓库不同版本、别名和 fork 同组。任何在 Work1、M6、vEcho 实验诊断中用过的家族预先列入开发侧。分组后在不拆家族的前提下尽量维持四类比例，划分一次并冻结。完整 120 汇总注明哪些样本已用于开发。
3. CWE-Blind 给匿名源码、四类允许集合与同快照产生的通用工具产物。真 CWE、CVE、修复内容、修复位置、基准路径提示和带标签的目录均留在评测侧。若做 CWE-Guided，独立运行并只加入真 CWE。输入分区、网络和工具白名单在正式运行器中执行，评测侧只读冻结产物。
4. 另建配对验证子集。每个漏洞版本和修复版本分别作为匿名输入，结束后由评测器配对。审查漏洞版本报出目标且修复版本不再报出同一根因，并检查最接近的安全用法。所有失败、缺标签和不可构建案例保留独立状态。

## 假设与对照

Work1 现有 Route B 在开发实验中留下大量同包配对，却没有构成新的静态完整路径。M6 用诊断侧给出的最小语义假设，在 10 个漏检案例中恢复 9 个。这两项结果把下一步问题收窄到自主提出正确的缺失语义。M6 使用的 benchmark-informed proposal 仅留作机制上限参照，严禁导入 Agent。 [Route B 记录](../experiments/W1_P0_B_ROUTE_B_REPORT.md) · [M6 记录](06_REAL_MISS_RECOVERY_KILLTEST.md)

以下 E0–E7 是本协议的实验组名。既有 Work1 E1 静态实验用原名报告。

| 组 | 配置 | 检验 |
| --- | --- | --- |
| E0 | 冻结 CodeQL，多 CWE 同时启用 | 静态基线 |
| E1 | E0 + 工程化提示的单 Agent 告警复核 | 仅复核能改变多少采纳结果 |
| E2 | E1 + 结构检索，并允许从源码独立生成线索 | 是否触达静态告警之外的实体。另跑仅开结构检索的 E2 子组以分离主动发现收益 |
| E3 | E2 + 类型化污点提案、Evidence Gate 和路径构建 | 证据约束下的缺失边恢复 |
| E4 | E3 + 冻结知识卡 | 通用漏洞知识的增量 |
| E5 | E4 + 固定的发现、检索、推理、复核角色 | 固定分工的增量 |
| E6 | E5 + 缺口分类和定向反馈 | **主对照 E6−E5**，比较相同预算下的新增验证发现 |
| E7 | E6 + 当前项目已验证经验和定向复扫 | 记忆驱动的新增发现，保持测试项目之间隔离 |

另外保留等资源的弱提示参照、文本 Top-K 与结构邻接检索对照。E5 与 E6 使用相同模型、角色提示、工具、上下文容量、模型轮次、输出 token 上限和工具总数。为主实验预注册两个预算档位，执行顺序在样本内配对并随机化，至少三次独立重复。每条轨迹记录实际输入/输出 token、工具成本、墙钟和退出原因。主结果以相同预算上限比较，另报告实际成本和发现数的关系。缺调用方、缺传递边、未知净化、工具失败和无进展均单独归因。

## 结果定义和推进门槛

- **候选覆盖**分开记录符号定位、路径构造和最终报告三层。任一阶段的未决结果可作为诊断，报告保留通过独立复核的发现。
- **基准发现**主指标采用同冻结方法评分下的配对检出差值。并列报告位置命中、路径命中、每 CWE 命中、已匹配告警上的 CWE Accuracy/Macro-F1、AvgFDR/AvgF1、未执行和不可评分数。未匹配告警做盲审抽样，基准未标注的结果单列。
- **证据质量**区分端点存在、值传递、调用可达、校验支配和输出上下文。标注方法相交只用于基准匹配，完整路径质量在另外人工标注或可执行验证的子集上评估。
- **恢复与统计**给出 E5/E6 每个项目家族的新增、退化和未决结果。以家族为单位做配对 bootstrap 区间，列出每个复跑结果。只有新增的已验证发现才计入发现收益。修复配对和未匹配告警审查用来检验误报是否随候选量上升。
- **推进顺序**先用受控程序测试工具、门槛和失败恢复，再在已知开发家族验证自主候选与负例，接通 CodeQL 邻居和独立 Verification 后冻结运行器。冻结成功且离线输入审计通过，再开始留出集配对实验。

## 已接通的 M7 源码试验入口

`harness.py` 复用 M1 实体索引、仓库读取工具、M4 Evidence Gate 和 M5 路径构建器。模型从符号搜索结果选择实体并读取局部源码，Harness 生成带文件、行号、内容哈希和调用 ID 的 EvidenceRef。每条提案由运行时生成 ID 和 provenance。证据不足时允许同一语义 ID 重提，已经采纳的语义去重。自适应模式根据工具和 Gate 状态反馈搜索、补证或修订方向，缺证时先路由到检索/读取。固定模式给同样的工具返回与 Gate 判定，省去定向路由。

在安装项目包后，从已准备的无标签快照运行。兼容 OpenAI Chat Completions 的服务凭据可由 `WORK1_AGENT_API_KEY` 提供。各组使用新产物目录。

```text
python -m java_vuln_research.work1_agent.run_harness --repository /data/blind/sample-001 --output /results/m7/adaptive/sample-001 --endpoint http://127.0.0.1:8000/v1/chat/completions --model MODEL --feedback adaptive --max-turns 16 --max-tool-calls 12
```

产物为 `trace.jsonl`、`candidate_paths.jsonl`、`run.json`。当前入口是单策略、源码工具驱动的 M7 候选试验，输出明确标为不可计入正式发现指标。完整 E5/E6 仍需接入 CodeQL 数据流邻居、独立语义复核、快照/运行身份校验和批次预算账本。源码级固定/自适应比较可以先用于观察失败路由，不代表完整多 Agent 消融。
