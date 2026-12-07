# FastTrack A1 接续摘要与实验室预检

2026-11-10 · [历史对话](codex://threads/01a1c07d-4a70-7e52-9c1f-1550c418bf75) · 本次状态为本地准备，服务器待预检。

## 冻结结果

FastTrack A1 沿用 r12 的 Benchmark-first Discovery 与检索选择，加上 r13 的 Java 符号解析和安全读码。A2 压缩 Discovery 后丢失 C，A3 影子排序没有为 D 提供进程执行证据，均已停止。早期强制逐跳证明和扩大 Agent 探索也没有带来稳定收益。[FastTrack](docs/experiments/FASTTRACK_20261109.md) · [A3](docs/experiments/A3_EVIDENCE_ROUTING_20261110.md)

| 冻结范围 | #Detected | CWE 一致命中 | AvgF1 | AvgFDR |
| --- | ---: | ---: | ---: | ---: |
| C/D/E/F | 4/4 | 3/4 | 0.641667 | 0.479167 |
| CodeQL 漏检开发集，12 例 | 10/12 | 8/12 | 0.552994 | 0.565972 |

十二例主指标使用未改动的原始 IRIS 参考代码，58 条保留路径计入 55 条。累计历史实付 248 次请求、3,316,069 Token。该开发集按 CodeQL 漏检筛选，AvgFDR 超过 0.5 的开发门槛。vEcho v2 的 78/120 是未来全量同口径对比目标。[十二例结果](docs/experiments/FASTTRACK_A1_CODEQL_GAP_12_20261110.md)

- **B1** 离线恢复 22/37 次读码失败，300 个成功窗口无回归。H 的单次真实探针用 1 请求、12,590 Token，没有产生新导航或候选。B2、B3 暂停。兼容评分器补齐首尾消息过滤后，48/48 组差分一致。[A1 Optimization](docs/experiments/A1_OPTIMIZATION_20261110.md) · [B1 探针](reports/b1-real-probe-20261110/B1_REAL_PROBE_REPORT.md)
- **A1-Risk** 的 33 条路由建议中，4 条指向 A1 推理未显式提到的目标，全部延续原 CWE。影子 Top-10 从 9/45 降到 7/45，Top-30 为 14/45。历史验收 358 项、12 例重放和 48 组评分差分通过，新增模型调用为零。保持停用。[A1-Risk 决定](reports/a1-risk-shadow/A1_RISK_DECISION.md)

| 样本 | 已观察到的瓶颈 |
| --- | --- |
| J · `sample_0077` | 两个相关方法排第 121、719，实际读取 0/2。 |
| K · `sample_0087` | 4/6 个标注方法的读窗进入 Reasoning，未形成基准命中。实际 Web 消费者、输出上下文和生效的编码或过滤策略仍待证实。 |
| D · `sample_0062` | 位置命中来自 CWE-22 路径，缺实际进程启动与可控命令参数的关联。 |
| M · `sample_0114` | `System.load` 的原生库加载效应可定位，仍缺与可控二进制来源的关联。 |

样本与 CWE 对照只用于离线诊断。真实 CWE、CVE、修复信息和标注位置留在独立评分或解释流程。[逐样本诊断](reports/a1-risk-shadow/J_K_D_M_DIAGNOSIS.md)

## 实验室只读预检

在实验室主机 `dcj@10.12.152.159` 的 Bash 中执行。若第一段发现相关进程，先核对进程归属、账本与是否仍在运行，再执行第二段。A1 以服务器的 248 文件冻结清单标识。当前本地 Git 工作树包含在做改动。

```bash
ps -eo pid=,comm=,args= | awk '$2 != "awk" && /[r]un_dag|[c]ohort12_lab|[b]1_real_probe|[a]1_risk_lab|[c]odeql|[e]vidence_driven/ {print $1, $2}'
```

```bash
(
set -euo pipefail
lab=/home/dcj/java_vuln_work1/vecho-reproduction
parent="$lab/agentic-path-builder-20261109"
a1="$parent/fasttrack-a1-12-20261110/run-01"
code="$a1/experiment/code"
cd "$a1"
printf '%s\n' \
  '2eaaa877ebe9972bd99a3ca10129819a5e36570b854d9a1898dc5de912820bac  frozen-all.sha256' \
  'f0d2a4e8ecd7fab3ad579ad16d0b775f15b9fc594d089d241013cb54909c2b4a  experiment/code.sha256' \
  'f74a4366b46f5d5dd3bb89d2f7e05425ef6ce862c37898a83801d8a14a43ab43  metrics.json' | sha256sum --check --strict
sha256sum --check --strict --quiet frozen-all.sha256
(cd experiment && sha256sum --check --strict --quiet code.sha256)
(cd "$parent/fasttrack-20261109/comparison-02/A1" && sha256sum --check --strict --quiet frozen-diagnostic.sha256)
(cd "$parent/fasttrack-a1-ef-20261110/run-01" && sha256sum --check --strict --quiet frozen-case_e.sha256 frozen-case_f.sha256)
printf '%s  %s\n' '9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404' \
  "$parent/r12-benchmark-first/scorer-reference/evaluation_pipeline.py" | sha256sum --check --strict
"$(dirname "$lab")/experiment-output/tools/codeql-v2.26.4/codeql/codeql" version
PYTHONPATH="$code/src:$code/reproduction:$lab/experiments/work1-m7-source-only-20261108/test-deps" \
  "$lab/.venv/bin/python" -B - "$a1" <<'PY'
import json
import sys
from pathlib import Path

from agentic_detection.r12_lab import sha
from agentic_detection.validate import check_database, frozen_output, read_jsonl, tree_hash

root = Path(sys.argv[1]) / 'experiment'
job = root / 'runs/case_k'
item, = (row for row in json.loads((root / 'private/selection.json').read_text())
         if row['key'] == 'case_k')
outcome = json.loads((job / 'outcome.json').read_text())
static, native = outcome['static'], outcome['native']
source = Path(item['source'])
db, graph = Path(static['database']), Path(static['graph'])
original_db = Path(native['original_database'])
check_database(db, source)
check_database(original_db, source)
output, _ = frozen_output(item, job)
checks = {
    'complete': outcome['status'] == native['status'] == 'complete',
    'output': output == Path(outcome['output']),
    'source': tree_hash(source) == item['tree_sha256'] == static['source_tree_sha256'] == native['source_tree_sha256'],
    'graph': sha(graph) == static['graph_sha256'],
    'graph_query': sha(root / 'code/codeql/work1_agent/RepositorySiteGraph.ql') == static['query_sha256'],
    'native_db_copy': db.resolve() == Path(native['database']).resolve() and db.resolve() != original_db.resolve(),
    'native_original_db': tree_hash(original_db) == native['original_database_before_sha256'] == native['original_database_after_sha256'],
    'native_report': sha(Path(native['report'])) == native['report_sha256'],
    'native_sarif': sha(Path(native['sarif'])) == native['sarif_sha256'],
    'native_queries': len(native['queries']) == 27 and all(sha(Path(q['path'])) == q['sha256'] for q in native['queries']),
}
journal = read_jsonl(job / 'request-journal.jsonl')
started = sum(row['event'] == 'request_started' for row in journal)
settled = [row for row in journal if row['event'] == 'response']
tokens = sum(row['charged_tokens'] for row in settled)
checks['journal'] = started == len(settled) == 28 and tokens == 276557
print(json.dumps({'case': 'case_k', 'checks': checks, 'historical_requests': started,
                  'historical_tokens': tokens, 'stop': outcome['summary']['stop_reason']}, indent=2))
if not all(checks.values()):
    raise SystemExit(1)
PY
)
```

通过后用 `mktemp -d /home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/a1-evidence-driven-20261110.XXXXXX` 创建独立目录，保存预检结果、代码和提示词快照、配置及 SHA-256。K 的实际证据以 `experiment/runs/case_k/outcome.json` 指向的静态收据和 `attempt-0001` 下的 `trace.jsonl`、`source-evidence.jsonl`、候选及复核为准。只读复用已有源码、数据库及静态产物。预检接触的策划、标签和评分文件与后续模型工作目录隔离。CodeQL 或依赖故障单独记录。

## 首轮工作 · 零模型基线审计和 E1

1. **基线审计。** 从 `validate.py:detect_locked` 的 `run_dag --benchmark-first --fasttrack A1 --r12-implementation …/frozen-r12-benchmark.py` 追踪到 `fasttrack.py:build_runner` 和冻结 `BenchmarkRun`。核对 Discovery、检索、Reasoning、AST/CodeQL/SARIF、安全读码、候选提交和过滤、Harness、预算账本与独立评分。B1 的实验入口为 `read_repair.py:SafeReadRepair` 和 `b1_real_probe.py`。用冻结账本统计各角色实报成本，另按实际输入估算新增或重复源码、静态证据、历史推理、提交及错误恢复的用量。交付 `research/next_stage/01_baseline_audit.md`。
2. **K 证据诊断。** 还原实际送达 Reasoning 的证据，从目标源码和对应版本依赖材料查 `Encode.forJavaScriptSource` 的契约，再追踪实际消费者、解释上下文和有效策略。逐候选记录 `controllability`、`value_relation`、`execution_effect`、`security_context`、`framework_contract`，分别标为 `supported`、`contradicted` 或 `unknown`。前两种状态附文件、行号、符号、源码、来源和适用条件。
3. **封存四套对照输入。** 选同一候选生成节点，固定前缀、模型设置、候选协议、预算和评分，仅改变下表两项。人工补证限机制诊断。审查输入无真实标签、补丁和标注位置后分别封存并记录哈希。交付 `research/next_stage/02_evidence_diagnosis.md`，说明已经证实的消费者与库契约、决定性缺口以及四组的运行状态。

| 组 | 冻结 A1 已送达证据 | 显式缺口清单 | 人工最小补证 |
| --- | --- | --- | --- |
| A | 相同 | 无 | 无 |
| B | 相同 | 有 | 无 |
| C | 相同 | 无 | 有 |
| D | 相同 | 有 | 有 |

B/A 检查缺口提示效应，C/A 检查补证效应，D/C 检查补证后的提示效应。只有完整请求一致才复用历史响应，分别记逻辑预算和实付成本。付费调用等本次授权，历史 B1 单次授权已用完。每例上限为 28 请求、300,000 Token、128 工具调用、1,200 秒，最多 12 条候选、每 CWE 最多 4 条。

## 后续门槛

- **E2 定向语义检索** 以 E1 暴露的证据缺口为准。以默认关闭的独立原型区分普通调用、可能调用、值传播、框架消费和安全契约。对 J/K/D/M 加至少两个负对照，检查可核实导航、新语义、误边、未知状态和 A1 回归。交付 `03_on_demand_retrieval.md`。
- **E3 语义缓存** 固定候选全集、探索策略、预算、模型及评分，对比缓存关和开。键包含源树哈希、依赖版本、方法、值槽、上下文、查询及规则版本，区分已证明、已证伪、未知和失败。交付 `04_token_optimization.md`。
- **CWE 语义校验** 独立诊断可控输入、实际效应、被破坏的安全条件和源码锚点。允许 `type_unresolved`，默认只记录诊断。交付 `05_cwe_semantics.md`。固定样本消融先通过无模型回归，再按 HTTP 正负对照、公开样本和独立留出分层验收。统一报告检出、CWE 一致命中、AvgF1、AvgFDR、请求、Token 与停止原因。`FINAL_REPORT.md` 记录是否具备 120 例评测条件。

本轮本地单元回归 356 项通过、2 项跳过。当前沙箱禁用 SSH，服务器进程、哈希和账本检查仍待运行。本轮新增模型请求与 Token 均为零。
