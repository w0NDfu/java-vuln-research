
# Core Principles


# java-vuln-research

本文件适用于仓库根目录及其子目录，供在本项目中工作的 Codex 对话使用。
# Research Scope

This repository is an academic research project for
Java static vulnerability detection.

## Authorized environment
- Public or explicitly authorized benchmark snapshots
- Local offline source-code analysis
- Supported CWEs: every cwe
- No production or third-party systems

## Allowed work
- Implement and debug static analysis algorithms
- Analyze source-to-sink data flows
- Improve CodeQL and agent-based retrieval
- Run local unit and regression tests
- Evaluate precision, recall, and F1
- Produce evidence-based vulnerability reports

## Boundaries
- Do not scan external hosts or services
- Do not access unrelated credentials or secrets
- Do not perform unauthorized exploitation
- Ask for approval before sensitive operations
- Preserve logs and reproducibility

## Benchmark integrity
- Do not reveal ground-truth CWE labels to detector
- Do not expose patches during detection
- Use ground truth only after candidate freezing


## Experiment Reliability and Recovery

This is an authorized, offline academic benchmark project
for defensive Java vulnerability detection.

Rules:

1. Preserve the current Git working tree.
2. Before changing code, inspect the existing experiment
   status and relevant output files.
3. Work on one bounded engineering task at a time.
4. Persist completed results and checkpoints to disk.
5. Never claim an experiment passed without test evidence.
6. Do not infer a vulnerability detection from a partial run.
7. Keep benchmark ground truth inaccessible to detection.
8. Never treat a safety-blocked step as completed.
9. If a safety review blocks an operation, stop that
   operation and record its status for human review.
10. Produce a handoff summary showing:
    - Changed files
    - Completed tests
    - Incomplete operations
    - Saved artifacts
    - Next permitted engineering task

Do not scan external systems or perform unauthorized
exploitation. Keep research scoped to explicitly
authorized benchmark snapshots.

## 工作区与验证

- 开始前查看 `git status --short` 和相关差异，保留已有改动。源码在本地修改，实验在实验室服务器的独立运行目录执行。
- 先读 `docs/research_protocol.md` 和 `docs/experiment_protocol.md`。Work 1 的 Agentic 检测覆盖 CWE-22、CWE-78、CWE-79 和 CWE-94。
- 本地使用 Python 3.10 或更高版本。需要安装开发依赖时执行 `python -m pip install -e ".[test,agentic]"`。工程验证使用 `python -m pytest -q tests/unit`。改动 CodeQL 查询时，使用实验所固定的 CodeQL 版本编译查询，并在对应的 Java 数据库上检查导出结果。

## 接续实验

- 实验室服务器的工作目录为 `/home/dcj/java_vuln_work1/vecho-reproduction`。接续前先核对已有进程、请求账本、CodeQL 收据、冻结清单与评分结果。已完成的用例复用其冻结产物。需要重跑时创建独立的运行目录，记录代码快照、源码和查询哈希、模型配置及预算。
- 数据集、CodeQL 数据库、缓存与历史结果按只读方式复用。使用缓存前验证数据库已完成、属于相同源码树，且查询与导出收据匹配。数据库、依赖和模型服务故障单独记录。
- 检测器只接收当前源码、合法的静态分析产物及运行所需配置。真实 CWE、补丁、修复提交和标注位置只供离线评分使用。先冻结检测产物并校验哈希，再由独立评分过程读取标签。用于诊断或调参的样本单独标记。
- 候选路径的每一段传播都必须有可定位、可核验的证据。分别记录候选提交、独立复核、有效防护和证据缺口。检索要有界、去重，并为复核补查保留预算。
- 沿用分层验收。先跑无模型回归，再用 `gpt-6.1-luna` 检查 HTTP 正例、HTTP 负例、一个公开基准样本和额外留出样本。汇报每例的实际模型请求、Token、停止原因和冻结评分。按验收条件逐步扩大到小规模跨 CWE 验证，再决定全量主实验。沿用当前预算与 Agent 分工。
- 续跑前查看 `docs/experiments/AGENTIC_VALUE_PATH_VALIDATION_20261109.md`。实验报告区分本次测得的数据、历史结果和待验证的假设。原始数据、数据库、详细运行日志和凭据保留在对应实验环境。
