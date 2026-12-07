# 冻结 A1：E/F 完成，四项目开发小集 4/4

2026-11-10。E/F 使用冻结 FastTrack A1（r12 检索选择+r13 安全读码/符号解析）完成真实检测、封存和独立评分。C/D 直接复用冻结 A1 结果。本轮没有启用 A3 路由、影子排序或去重，没有修改检测器、提示词、输出限制或 Benchmark 评分器。

| 范围 | #Detected | AvgF1 | AvgFDR | CWE 一致命中 |
| --- | --- | --- | --- | --- |
| C/D，历史 A1 | 2/2 | 0.533333 | 0.625000 | 1/2 |
| E/F，本轮实测 | 2/2 | 0.750000 | 0.333333 | 2/2 |
| C/D/E/F，开发小集 | **4/4** | **0.641667** | **0.479167** | **3/4** |

这些是开发小集结果，不外推为 120 例成绩。D 仍是 CWE-22 路径在目标方法上的 Benchmark 命中，没有成为 CWE-78 一致检出。四例平均 FDR 降低来自新增 E/F 的结果，不代表已经修复 C/D 的误报或 D 的类型失配。全部候选仍未严格确认。

## E 替换与数据边界

原 E（样本 69）元数据写 AntiSamy 1.5.3，但指定提交 `1369d4c...` 的实际 POM 为 1.7.6-SNAPSHOT，提交日期为 2024-03-18。本轮在模型调用前发现并报告该异常；按用户“把 E 换了，不要保留快照”的指示，删除原实验的 `a3-evidence-routing-20261110/sources/case_e` 和 `private/E.tar`，未对原 E 调用模型。

新 E 选用既定大小排序中下一条版本核对一致的 CWE-79 样本 81，仍为 AntiSamy，标注与实际 POM 均为 1.6.5。选择没有参考补丁位置或模型结果。原始数据集只读；旧实验只保留替换/删除收据，不保留旧 E 的实验源码归档。原 A3 总清单中对应旧 E 的条目因此不再可全量复核，例外记录在 `old-e-removal.json`；A1、C/D、A3 代码和审计结果未修改。

| 样本 | 仓库 | CWE | 生产 Java 文件/行 | 固定提交 |
| --- | --- | --- | --- | --- |
| C | apache/sling-org-apache-sling-servlets-resolver | 22 | 33 / 7,167 | `cb80c5e80144fcd9f6ac283ffb564f3b863cfbb2` |
| D | jenkinsci/workflow-multibranch-plugin | 78 | 13 / 2,003 | `d43c65dec013812b084fecbb4a310d856eb6b89a` |
| E | nahsra/antisamy，样本 81 | 79 | 27 / 6,165 | `b7c151112dd19928e700ee48639942fd1079d1e3` |
| F | jmrozanec/cron-utils，样本 102 | 94 | 84 / 8,906 | `34493c66edb490396202edad66c5f8cc5717d494` |

四例构成开发小集，覆盖四种 CWE。真实 CWE 只在策划侧分层和冻结后评分中使用；检测清单仅含 project/revision/source_path/codeql_db_path。模型每例均探索全部四类，未接收标签、修复提交、补丁位置或历史评分结果。

## 静态准备与一致性

独立目录：
`/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/fasttrack-a1-ef-20261110/run-01`。

`experiment/code` 逐文件复制并核验冻结 A1 的 248 个文件，检测配置也完全相同。两个 HTTP 对照复用冻结 A1 的通过结果。已有 335 项工程回归覆盖相同 A1 文件；本轮只增加实验控制与冻结后汇总脚本，进行语法检查和真实离线预检，没有修改检测运行代码，也没有为此额外调用模型。

E/F 分别创建 CodeQL 2.26.4 Java 数据库，沿用 `--build-mode=none`、2 线程、4096 MiB 的 A1 静态流程。依赖解析使用现有 Java/Maven 环境。数据库均已 finalized，源根目录、完整源码树、导航查询与导出哈希均通过绑定检查。查询包为 `codeql/java-queries/1.11.9`，每例实际执行相同四类 CWE 的 27 条安全查询，共 54 次。

两例均为 **执行成功且零原生告警**，不是未执行或执行失败。SARIF、规范化报告和查询哈希收据均保留；没有告警位置可供映射，映射成功率为不适用。零模型 A1 候选清单可见方法为 E 244、F 360，沿用原有上限。

## 检索、候选与成本

| 样本 | Candidate Recall@10 | @30 | 实际目标方法读取 | Discovery 输入 Token | 请求/总 Token | 读码失败 |
| --- | --- | --- | --- | ---: | --- | ---: |
| C，历史 | 1/3 | 3/3 | 3/3 | 47,968 | 19 / 290,780，逻辑量 | 3 |
| D，历史 | 0/3 | 2/3 | 2/3，含执行方法 | 20,282 | 27 / 270,005，逻辑量 | 4 |
| E，本轮 | 0/1 | 0/1 | 1/1 | 41,169 | 17 / 293,295，真实调用 | 6 |
| F，本轮 | 0/2 | 0/2 | 2/2 | 57,970 | 22 / 294,235，真实调用 | 1 |

Candidate Recall@K 为模型调用前静态候选次序；实际读取另外按冻结源码窗口评分。E/F 的目标方法均不在初始 Top-30，但被后续探索读到，不能仅凭初始 Top-K 为零判断最终漏检。E 读到 `AntiSamyDOMScanner.processStyleTag`；F 读到 `CronParser.parse`、`CronValidator.isValid`。这些名称只在检测封存后用于诊断。

E 保留 3 条 CWE-79 候选，其中 1 条 Benchmark 路径命中；F 保留 2 条 CWE-94 候选，2 条路径均命中。全部五条原始候选、源码锚点和轻量过滤状态保留，没有根据评分挑选输出或新增去重。摘要如下：

| 样本 | 原始候选标题 | Benchmark 路径命中 |
| --- | --- | --- |
| E | CSS string reconstruction may expose an HTML style-element closing boundary | 否 |
| E | Scanned stylesheet output may escape the HTML style element through a closing-style sequence | 否 |
| E | Reconstructed CSS may introduce an HTML closing-style boundary into DOM output | 是 |
| F | Rejected cron text reaches a Bean Validation message template through parser exceptions | 是 |
| F | Untrusted cron input may be interpreted as a Bean Validation message template | 是 |

E 达到原 Token 预算后以 `BENCHMARK_BUDGET_COMPLETE` 封存，不能将保留的候选称为已完成严格证明；F 为 `GRAPH_COMPLETE`。两例严格确认数均为零、候选协议拒绝均为零。七次读码失败均为请求行窗越过所选方法边界，安全读码工具返回 `invalid_window`，没有放宽边界或因此重跑。

**本轮新增合计 39 次真实请求、587,530 Token，全部结算，精确前缀复用为零。** 每例均保持 `gpt-6.1-sol`，最多 28 请求、300,000 Token、128 工具调用、1200 秒，项目最多 12 候选、每 CWE 最多 4 候选。没有额外模型重跑或服务失败。C/D 未重跑；四项目逻辑总量为 85 请求、1,148,315 Token，其中历史 C/D 为 46/560,785。本轮收费量只计 E/F。

两个模型工作进程互相独立，使用相同 A1 Agent 角色与策略，没有新增 Agent 角色。模型全部输入改变均真实调用，未把其他项目的请求或结论作为精确重放。

## 评分与最终封存

两例各自完成后先生成 `frozen-case_e.sha256`、`frozen-case_f.sha256`，两份封存都通过后才启动独立评分进程。现有 Benchmark Track 的全部保留 CWE 输出进入精度/FDR 分母。E 的路径精度为 1/3、F1 为 0.5；F 为 2/2、F1 为 1.0。没有修改评分器，也没有把未确认候选升级为已确认漏洞。

本轮 E/F 的 submitted/strict/retained 共 **6 组**原始 IRIS 评分代码差分全部一致；此前 A1 对照的 12 组验证保留。该结论仅覆盖有限冻结产物和当前方法位置适配，不宣称等同完整作者 vEcho 可执行系统。

本地 [实测指标](../../reports/fasttrack-a1-ef-20261110/metrics.json)、[四项目结果](../../reports/fasttrack-a1-ef-20261110/four-case-results.json)、[全部候选摘要](../../reports/fasttrack-a1-ef-20261110/candidate-summary.json)、[最终哈希收据](../../reports/fasttrack-a1-ef-20261110/final-receipt.json)。完整请求账本、源码窗口、静态查询、SARIF、失败记录和运行日志留在实验服务器独立目录。

E/F 工作已完成，四项目开发基线继续使用 A1。A3 仍未晋级；本轮不自动调参、不追加模型测试、不启动 120 例。四项目 4/4 和较低平均 FDR 尚不能代替独立评测或说明 D 的 CWE-78 问题已经解决。
