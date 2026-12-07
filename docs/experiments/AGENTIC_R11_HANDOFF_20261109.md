# r11 实验接续交接：2026-11-09

## 当前状态

`r11-general-evp` 已完成本地实现、服务器 275 项单元回归、最终四例分层验收。最终快照为 `refinement-06`，不是 r11 根目录中的首版。状态 `COMPLETE`；四例均 `GRAPH_COMPLETE`，请求全部结算。交接时服务器没有匹配 `r11-general-evp` 的运行进程，没有待接管的后台实验。

下一段对话先阅读本文件、研究协议、实验协议和 r11 完整报告，再核对现状；不要直接重跑历史 supervisor。实现完成不表示诊断检出已提升。

## 本地 Windows 工作区

- 仓库：`F:\ForGithub\java-vuln-research`
- Shell：PowerShell；用户时区 Asia/Shanghai。
- 分支：`work1/agent-active-security-v11`
- 当前 HEAD：`d7cd7231429785b714e5ade69d578efec5207aef`
- 工作区有大量既有修改及未跟踪文件，本次实现也有未跟踪文件，尚未提交。HEAD 本身不能复现本次实现；以本地现有文件及服务器哈希绑定代码快照为准。先 `git status --short`，不要 reset/clean 或覆盖已有改动。

优先阅读以下文件，均在本地仓库内：

```text
F:\ForGithub\java-vuln-research\AGENTS.md
F:\ForGithub\java-vuln-research\docs\research_protocol.md
F:\ForGithub\java-vuln-research\docs\experiment_protocol.md
F:\ForGithub\java-vuln-research\docs\experiments\AGENTIC_R11_HANDOFF_20261109.md
F:\ForGithub\java-vuln-research\docs\experiments\AGENTIC_R11_GENERAL_EVP_20261109.md
F:\ForGithub\java-vuln-research\docs\experiments\AGENTIC_VALUE_PATH_VALIDATION_20261109.md
F:\ForGithub\java-vuln-research\docs\experiments\AGENTIC_R10_CONTINUATION_20261109.md
```

用户 r11 原始任务附件：

```text
C:\Users\戴超杰\.codex\attachments\48acaa61-5568-4771-8e16-09952916b3db\已粘贴的文本.txt
```

`AGENTIC_JAVA_VULNERABILITY_EXPERIMENT_OVERVIEW_20261109.md` 是较早概览，不能代替上述 r11 最终报告。

## 当前实现文件

以下路径均相对于本地仓库根目录；服务器最终副本在 `refinement-06/code/` 下保持同样结构。

| 文件 | 职责 |
| --- | --- |
| `src/java_vuln_research/work1_agent/dag_harness.py` | 上下文、工具执行、账本注入、候选准入、定向探测、调度与审计 |
| `src/java_vuln_research/work1_agent/evp_memory.py` | 新增持久传播段账本、哈希校验和有界 DAG 拼接 |
| `src/java_vuln_research/work1_agent/state_dispatch.py` | 新增 AST 字段读写索引和作用域内回调/分派检索 |
| `src/java_vuln_research/work1_agent/dag_retrieval.py` | 导航、结构源汇先验、Discovery 推断锚点刷新 |
| `src/java_vuln_research/work1_agent/evidence_chain.py` | 源码见证校验、最多两条显式语义桥 |
| `src/java_vuln_research/work1_agent/experiment_policy.py` | 物理请求与 Token 预留账本、审计包装属性透传 |
| `src/java_vuln_research/work1_agent/run_dag.py` | CLI、角色提示、`--general-evp` 和六轮配置 |
| `src/java_vuln_research/work1_agent/repository/indexer.py` | AST 实体元数据，含既有修改，不能将整个差异归为本次 |
| `reproduction/agentic_detection/validate.py` | 四例验收控制器、缓存收据核验、冻结及独立评分 |
| `tests/unit/test_general_evp.py` | 21 项新增回归；全量共 275 项 |

相关既有模块为 `value_paths.py`、`harness.py`、`dag_cases.py`；静态查询为 `codeql/work1_agent/RepositorySiteGraph.ql` 和 `ValueBridges.ql`。本轮未修改 CodeQL 查询。

本地 `.tmp/r11-reuse-cohort.py` 是历史实验编排脚本，当前硬编码目标仍为 `refinement-05`，不是最终 06；不要直接运行。临时目录还包含大量旧快照，不能当作当前实现入口。

## 实验室服务器与运行环境

SSH 使用本机会话已有的认证配置：

```powershell
ssh -o BatchMode=yes -o ConnectTimeout=8 dcj@10.12.152.159
```

服务器目录及版本：

```text
工作根目录：
/home/dcj/java_vuln_work1/vecho-reproduction

实验父目录：
/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109

最终实验目录：
/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/r11-general-evp/refinement-06

最终代码快照：
/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/r11-general-evp/refinement-06/code

r10 对照目录：
/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/r10-budget-fit

Python：3.11.12
/home/dcj/java_vuln_work1/vecho-reproduction/.venv/bin/python

CodeQL：2.26.4
/home/dcj/java_vuln_work1/experiment-output/tools/codeql-v2.26.4/codeql/codeql

额外 Python 依赖目录：
/home/dcj/java_vuln_work1/vecho-reproduction/experiments/reconstruction-framework-20261019/reproduction
/home/dcj/java_vuln_work1/vecho-reproduction/experiments/work1-m7-source-only-20261108/test-deps
```

模型为 `gpt-6.1-sol`，完整 endpoint 为 `https://api.openlux.ai/v1/chat/completions`。验证器从服务器 `OPENLUX_API_KEY` 环境变量或 `/home/dcj/java_vuln_work1/vecho-reproduction/vEcho/.env` 读取现有凭据；不要打印、复制进报告或提交密钥。

每例配置：16 次实际请求、150,000 Token、64 次工具调用、1,200 秒模型阶段时间、单次输出最多 4,096 Token。DAG 模型逻辑调用上限另为 24，不能和物理请求上限混淆。最多六轮，由 `detector-config.json` 的 `{"general_evp":true}` 启用。无待复核候选时仍留 12,000 Token 和一次复核请求。

## 源码、数据库和静态缓存

四例 key 映射：A=`http_fixture_1`，B=`http_fixture_2`，C=`project_1`（sample_0055），D=`project_fresh_fixed`（sample_0062）。key 中的 `fresh_fixed` 是历史命名，不能据名字推断源码已修复或充当盲样本。

实际源码目录：

```text
A /home/dcj/java_vuln_work1/vecho-reproduction/agentic-framework-audit-20261108/sources/http_fixture_1
B /home/dcj/java_vuln_work1/vecho-reproduction/agentic-framework-audit-20261108/sources/http_fixture_2
C /home/dcj/java_vuln_work1/vecho-reproduction/agentic-framework-audit-20261108/sources/project_1
D /home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/r1/sources/project_fresh
```

四例静态缓存统一在以下目录下，`<key>` 替换为上述 key：

```text
/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/r9-sink-gate/static/<key>/
  database/              已完成的 CodeQL 数据库
  graph.csv              RepositorySiteGraph 导出
```

最终运行的值流导出与收据在：

```text
.../r11-general-evp/refinement-06/static/<key>/value-bridges.csv
.../r11-general-evp/refinement-06/static/<key>/value-receipt.json
```

完整路径映射在最终目录的 `private/selection.json` 和 `runs/<key>/outcome.json`。`private/selection.json` 属实验编排/评分侧，不能将其中诊断和标签信息传给检测模型。复用前须校验数据库、源码树、查询和导出哈希。源码、数据库、历史结果均按只读资产处理。

## 最终产物在哪里

以下树形结构以最终实验目录为根：

```text
refinement-06/
  code/                         独立代码快照
  detector-config.json           r11 开关
  supervisor.py                  已完成的四例编排脚本，固定历史目录
  supervisor.log                 编排日志
  engineering-final.log          275 passed, 1 warning in 4.91s
  status.json                    COMPLETE
  validation-results.json        四例冻结后评分
  code.sha256                    187 个代码文件
  config.sha256                  1 个配置文件
  frozen-all.sha256              76 个冻结产物
  local-source-binding.json      十个本地实现/测试文件的哈希绑定
  final-audit.json                请求结算、实际轮次、段状态和预算事件汇总
  hop-results/hop-diagnostics.json
  hop-results/validation-results.json
  private/selection.json         实验编排侧样本映射
  static/<key>/                  值流导出和收据
  runs/<key>/
    request-journal.jsonl         实际请求/响应/Token 账本
    request-journal.receipts.jsonl
    outcome.json
    frozen.json
    detector.log
    attempt-0001/
      run.json                   实际获准轮次、停止原因、预算和分支状态
      trace.jsonl                完整上下文、动作、响应及预算事件
      candidates.jsonl
      reviews.jsonl
      protection_reviews.jsonl
      verified_subpaths.jsonl
      semantic_bridge_probes.jsonl
      checkpoint.json
```

请求账本实际事件名是 `request_started` 和 `response`，不是 `request_finished`。按 request_key 检查结算；按响应中的 `charged_tokens` 统计实际成本。`model_input` 事件可能对应被准入挡下的尝试，实际模型轮次应核对 `model_response`、账本和 `reasoning_rounds_admitted`，不能只数 DAG 节点。

## 已测得结果与未解决问题

| 样本 | 请求 | Token | 候选进入复核 | 结果 |
| --- | ---: | ---: | ---: | --- |
| A | 3 | 26,544 | 1 | CWE-79 SUPPORTED |
| B | 3 | 26,667 | 0 | 有效防护确认 |
| C | 8 | 140,409 | 1 | CWE-22 UNRESOLVED / INSUFFICIENT_EVIDENCE |
| D | 6 | 89,599 | 1 | CWE-94 UNRESOLVED；目标 CWE-78 未检出 |

最终四例均新调用供应商，共 20 次请求、283,219 Token。全部 r11 开发快照累计 81 次请求、1,380,831 Token，含首版故障和中间修订，不重复计算冻结重放。各版明细保存在完整报告。r11 根目录首版及 `refinement-01` 至 `refinement-05` 都是历史结果，不能混为最终版本。

当前限制：

- C 第二轮实际触发 `evp_budget_synthesis` 并提交候选；随后独立复核缺少辅助方法实现、路径约束和安全效果，保持未决。
- D 类加载候选缺少框架请求绑定和实际执行效果，保持未决。类加载不能直接当任意代码执行。
- C 的补丁方法读取覆盖从 r10 的 3/3 降为 1/3；四组关键导出关系 `EXPORTED_NOT_RECALLED`。D 已解析生产补丁方法未读到，一处 `Execution.run` 无法解析。
- 最终真实轨迹最多第二轮；六轮重分配及显式软桥探测由回归验证。四例实际显式软桥探测为零，不可宣称真实软桥闭环已验证。
- C/D 第二轮输入分别 31,431 / 24,196 Token，压缩到约 5k 或降低 40% 的目标未达成。相较 r10 总 Token 增加约 12.3%，目标检出未改善。
- 持久段中的待复核状态不能当已证明传播；C 两段、D 五段独立确认也不等于漏洞确认。
- 标签只有补丁方法集合，没有可信有序源汇链；源/汇召回及最大真实连接跳数保持 null。内部最长账本链 C 六段、D 五段不是标注链覆盖指标。
- C/D 已用于诊断调试，不是新盲样本。没有全量正式实验或超过 vEcho 的结论。

## 下一段对话的操作边界

用户已允许写入。本地是源码修改权威位置，服务器只接收独立快照运行，不直接改历史代码。需要新实验时创建新的唯一目录，记录代码、配置、源码树、查询和模型哈希；不要重跑已完成的 `refinement-06/supervisor.py`，其中使用排他建文件且固定历史目录。

先保留当前成果，核对进程、账本、冻结清单和评分，再决定下一项通用修订。不能依据 C/D 标注方法名、包名或补丁硬编码规则；标签仅供冻结后的离线诊断。预算、协议、模型服务或静态数据库故障须单列，不能记为安全结论。下一步研究重点是控制重复上下文并改善关键路径召回，而不是直接扩大到全量 benchmark。

只需要重新检查工程测试时，可在服务器使用以下 Bash 命令；该操作不会调用模型：

```bash
task_root=/home/dcj/java_vuln_work1/vecho-reproduction
task_exp="$task_root/agentic-path-builder-20261109/r11-general-evp/refinement-06"
cd "$task_exp/code"
PYTHONDONTWRITEBYTECODE=1 \
PYTHONPATH="$task_exp/code/src:$task_root/experiments/reconstruction-framework-20261019/reproduction:$task_root/experiments/work1-m7-source-only-20261108/test-deps" \
"$task_root/.venv/bin/python" -B -m pytest -q -p no:cacheprovider tests/unit
```

本轮已经通过测试；无新代码修改或失败疑点时无需重复消耗验收资源。报告保留本地，详细原始数据、数据库、运行日志和凭据保留实验环境。
