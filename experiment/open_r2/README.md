# Open-R2: 泛化性 CWE 无关 Java 漏洞发现系统

Open-R2 基于 `r2_explorer` 的高召回探索骨架进行完整重构，彻底移除 4-CWE 硬编码检索与 18 条款形式化自杀门禁，采用 **CodeQL 通用静态底座（+ 可选动态污点 / Joern 降级）+ 3+1 轻量多 Agent 架构 + 事后开放 CWE 归类 + 独立五段式漏斗评估**。

## 架构概览

1. **静态分析底座**（`repo_index.py` + `static_engine.py`）
   - Tree-sitter Java AST 符号索引、常量实参识别与非 Java 资源安全读取（JSP/FTL/HTML/JS/XML/YAML）。
   - 流式读取任意大小的 CodeQL `graph.csv`（原生支持 >16 MiB 大图，按扇出阈值 >8 隔离虚分派/字段噪音）。
   - 可选启用 **IRIS 风格动态 CodeQL 污点查询**（`--enable-dynamic-codeql`），把 Agent 1 推断的自定义 Source/Sink 注入通用 `TaintTracking` 模板执行。
   - 可选启用 **Joern v4 CPG 降级引擎**（`--enable-joern-fallback`），在无 CodeQL DB 时自动解析 Java 源码生成调用图。
2. **3+1 轻量多 Agent**
   - **Agent 1 (`spec_agent.py`)**：CWE 无关项目侦察与安全规格推断，生成 Top-K 焦点队列。
   - **Agent 2 (`explorer_agent.py` + `memory.py`)**：6 工具自主 ReAct 探索 + 跨焦点函数语义摘要记忆（支持数据流、权限/控制流、API 误用、状态逻辑四类缺陷）。
   - **Agent 3 (`critic_agent.py`)**：独立上下文对抗式反证复核，支持 1 轮定向补读关键防护函数；仅在源码明确反证时拒绝。
   - **Stage 4 (`cwe_classifier.py`)**：仅对 Critic 保留的漏洞做开放词表事后 CWE 归类（任意 `CWE-xxx` 或 `CWE-OTHER`）。
3. **零泄露边界与独立评分**（`pipeline.py` / `evaluator.py`）
   - 检测进程不导入评分器、不读取任何真实标签或补丁；结束后生成 `SHA256SUMS` 与 `FREEZE.json`。
   - 独立 `evaluate` 进程先校验冻结哈希，再调用未修改、哈希锁定的原始 IRIS `EvaluationPipeline`，并输出 **五段式漏斗诊断**（Static Top-90 → Spec Focus → Read Recall → Proposal Recall → Verified Recall/F1/FDR → Post-Hoc CWE Accuracy）。

## 实验室服务器运行方式（`/home/dcj/java_vuln_work1/open-r2`）

```bash
VENV=/home/dcj/java_vuln_work1/vecho-reproduction/.venv/bin/python
cd /home/dcj/java_vuln_work1/open-r2

# 1. 离线自检与单元测试（0 模型调用）
$VENV run.py selfcheck
$VENV -m pytest -q tests/test_open_r2.py

# 2. 12 样本 + HTTP 对照静态预检与零模型静态漏斗诊断（0 模型调用）
$VENV run.py preflight --config configs/cohort12.lab.json
$VENV run.py static-funnel --config configs/cohort12.lab.json --output /tmp/open_r2_static_funnel.json

# 3. 真实模型分层验收（兼容 OPENLUX_API_KEY 与 WORK1_AGENT_API_KEY，默认模型 gpt-6-luna）
read -r -s -p "OpenLux API Key: " OPENLUX_API_KEY
printf '\n'
export OPENLUX_API_KEY
RUN_DIR=/home/dcj/java_vuln_work1/open-r2-runs/run-$(date +%Y%m%d-%H%M%S)

# 3a. 先跑 HTTP 正负对照
$VENV run.py batch --config configs/cohort12.lab.json --output-root "$RUN_DIR" \
  --cases http_pos,http_neg --model gpt-6-luna

# 3b. 再跑 12 个小样本（已冻结的样本自动跳过，支持安全续跑）
$VENV run.py batch --config configs/cohort12.lab.json --output-root "$RUN_DIR" \
  --cases C,D,E,F,G,H,I,J,K,L,M,N --model gpt-6-luna

# 4. 冻结后独立 IRIS + 五段式漏斗评分
$VENV run.py evaluate --config configs/cohort12.lab.json --run-root "$RUN_DIR"
```
