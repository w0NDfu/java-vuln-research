# r12 接续摘要（2026-11-09）

原聊天：[调整 vEcho 基准研究路线](codex://threads/01a1c049-51f2-7c92-94fc-9d6bd9d1257e)。
本文件压缩其有效目标、已做改动、实验状态与下一步边界，供后续直接接续。

## 已确定的研究路线

- 主目标为原始 CWE-Bench-Java 120 个 CVE 的 Benchmark Track，四类 CWE 均扫描。
  对照目标为 vEcho v2 的 78/120；当前只有开发样本结果，不能外推。
- 不再以完整逐跳独立证明阻止候选输出；保留真实源码锚点、有序假设、条件、防护分析和不确定性。
  可选轻量复核只能过滤，保留候选仍为 `UNCONFIRMED`。
- CodeQL/AST/GraphRAG 服务发现与位置召回。禁止标签、补丁、真实 CWE 和评分反馈进入检测器。
  检测先冻结，评分独立进行。C/D 已用于开发，不能称为盲测。
- 主分母包含所有保留 CWE 输出；候选上限每项目 12、每类 4。不能按评分事后挑候选。

## 已完成与当前状态

本地目录 `F:\ForGithub\java-vuln-research`，分支 `work1/agent-active-security-v11`。
大量未提交及未跟踪改动需保留，没有提交或推送。
入口 `run_dag --benchmark-first`；核心 `work1_agent/benchmark.py`；
实验监督 `reproduction/agentic_detection/r12_lab.py`。

服务器 `ssh dcj@10.12.152.159`，根目录
`/home/dcj/java_vuln_work1/vecho-reproduction`；使用 `.venv/bin/python`，
Python 3.11.12、CodeQL 2.26.4、`gpt-6.1-sol`。凭据沿用服务器现有配置，不写入摘要。
本地受限 shell 的 `ssh` 被拒绝 shim 遮蔽时，通过正常权限升级执行系统 OpenSSH。

实验父目录为根目录下 `agentic-path-builder-20261109/`：

| 相对目录 | 状态与用途 |
| --- | --- |
| `r10-budget-fit/` | 历史对照，只读 |
| `r11-general-evp/refinement-06/` | r11 最终对照，只读 |
| `r12-benchmark-first/refinement-01/` | 首轮；HTTP 对照通过，C 预算准入执行失败，D 未启动；保留 |
| `r12-benchmark-first/refinement-02/` | 当前完成版本，四例均结束并冻结；开发门槛未通过 |
| `r12-benchmark-first/continuation-audit-01/` | 本次无模型审计、评分器差分及 r10/r11/r12 对比 |

第二版合并同方法探索，补查后允许一次收束推理，改用 Token 估算准入；
服务器工程回归 **292 passed**。此前原聊天停在 C 已完成、D 运行中；
本次已核实 D 完成，结束剩余冻结审计，无在途请求，不需要重启监督进程。

| 样本 | 请求 | Token | 保留候选 | 结果 |
| --- | ---: | ---: | ---: | --- |
| HTTP 正例 | 7 | 41,552 | 1 | 对照通过 |
| HTTP 负例 | 5 | 29,123 | 0 | 对照通过 |
| C | 19 | 291,658 | 3 | 基准命中 1/3 路径，方法读取 3/3；预算停止，未做轻量复核 |
| D | 27 | 261,759 | 1 | 基准未命中，方法读取 2/3；轻量复核保留 CWE-22 假设 |

C/D：**#Detected 1/2、AvgFDR 0.833333、AvgF1 0.25**，严格确认数为零。
四例共 58 请求、624,092 Token，全部结算；r11 四例为 20 请求、283,219 Token。
两个 r12 开发运行合计 118 请求、1,126,825 Token。本次接续没有新增模型调用。

开发门槛在运行前固定为：HTTP 对照通过、C/D 都检出、AvgF1 ≥ 0.5、AvgFDR ≤ 0.5。
当前 `DEVELOPMENT_GATE_NOT_PASSED`；尚未进入独立评测，不自动启动 120 例。

## 核验与下一步

- r10/r11 历史冻结、r12 的 237 个代码文件及 56 个最终冻结文件，审计前后均一致。
  四例源码、数据库、查询和导航导出绑定正常。
- 新增评分器差分 12/12 一致；历史 16/16 一致。仅为有限冻结产物一致性，
  使用 AST 声明表适配，不能宣称原版 vEcho 全量可执行评分重放。
- C 假设相近但不同端点的三个候选均进入分母，不能用标签删除其中两条。
  D 尚未读到关键执行方法；C/D 共八次读取参数错误，涉及方法范围和方法 ID。
  下一最小开发方向为通用方法解析、作用域内读码和更有用的反馈，而不是增加逐跳证明门禁。
- 当前原生漏洞查询没有实际执行（四例 `native_alerts=null`），只有静态导航导出复用。
  不能将计划中的 CodeQL 告警召回写成已测收益。
- 再修改时在本地完成，工程回归后建新的独立快照，先 HTTP 对照再开发诊断；
  复用历史冻结产物，保留当前预算与未通过的成绩。未验证的改进不写成结论。

完整报告：[AGENTIC_R12_BENCHMARK_FIRST_20261109.md](AGENTIC_R12_BENCHMARK_FIRST_20261109.md)。
机器摘要：[summary.json](../../reports/agentic-r12-continuation-20261109/summary.json)。
详细轨迹、评分标签、数据库与凭据继续保留服务器。

2026-11-09 r13 审计纠正：本摘要之前将 `static.native_alerts=null` 解读为没有原生输入，
该解释不准确。r12 的 `outcome.native` 实际复用了 C/D 各一条历史告警，C 的 Discovery
也收到过原生标记；没有本轮重新求值不等于没有告警输入。原成绩和冻结产物均保持不变。
当前应接续 [r13 实验报告](AGENTIC_R13_NATIVE_DISCOVERY_20261109.md)。
