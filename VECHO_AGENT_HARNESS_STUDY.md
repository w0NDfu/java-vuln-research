# vEcho Agent Harness 源码学习笔记

日期：2026-10-16。源码：https://github.com/vEcho-project/vEcho 。
固定提交：68da10388878f8626f0a1d124e500c979ac1e82d。
本地：F:\ForGithub\java-vuln-research\vEcho。

## 核心理解

它用自行实现的运行时，把“分块找线索、逐线索追链、独立复核、经验反馈复扫”连接起来。
模型产生结构化行动和增量更新，程序执行工具、核对引用、管理预算和案件状态。

```mermaid
flowchart TD
    I[Inventory] --> P[规则 Planner]
    P --> S[SeedScan 工具循环]
    S --> C[Collector 校验 / 合并 / 评分]
    C --> A[每个 seed 建一个 ContextAudit case]
    A --> V[检查源码引用与 guard / sanitizer 效果]
    V --> E[导出 confirmed 候选报告]
    E --> J[独立 Judge 工具循环]
    J --> B[true 记录 + guidance 组成 bundle]
    B --> G[指导 rescan 的优先扫描块]
    G --> S
    M[可选 Memory] -.查询和写入.-> J
    M -.复扫前查询.-> G
```

Judge 和 rescan 通过文件接口衔接；公开实现没有统一的自动循环调度器。

## 源码阅读地图

路径相对克隆目录。

| 实现 | 阅读重点 |
|---|---|
| scaner/internal/app/app.go:52 | 建 session，inventory → plan → seeds → ContextAudit → export |
| scaner/internal/planner/planner.go:13 | 规则生成安全主题扫描块，带 scope、查询建议和完成条件 |
| scaner/internal/seedscan/runner.go:63 | 每块独立 messages，JSON action → 工具执行 → seed/status |
| scaner/internal/scanner/seeds.go:22 | 基本字段校验、合并、启发式评分 |
| scaner/internal/contextaudit/runner.go:36 | case worker pool、预算、持久化 |
| scaner/internal/contextaudit/runner.go:189 | 重建单步上下文，接收增量 steps/facts |
| scaner/internal/contextaudit/chain.go:314 | proof 对照本 case 的 Read 行缓存 |
| scaner/internal/contextaudit/chain.go:385 | source/sink 顺序、校验效果与状态裁决 |
| judge/vecho_judge/runtime/llm_loop.py:38 | 原生工具调用，save_result 提交 verdict |
| judge/vecho_judge/outputs/writer.py | true 记录和 guidance 输出为 rescan bundle |
| scaner/internal/rescan/plan.go:53 | guidance follow-up 块优先，保留基础扫描块 |
| memory/services/mcp_service.py | 公共知识、项目经验、待审核知识与独立分析报告 |

## 五个可借鉴的机制

1. 分离搜索与证明。SeedScan 只找 source、sink、sanitizer、propagation_hop、control_point。sanitizer 和 guard 也能成为起点，适合调查“有检查，但检查语义不正确”的情况。Planner 是确定性模板，没有调用模型规划，也没有运行 CodeQL 证明某处确实是静态分析盲区。
2. 每条线索一个 case。保存 Steps、Facts、NextQuestion、ReadWindows、Status、ToolCalls。source 起点向下游 append，sink 起点向上游 prepend，传播节点向两侧扩展。
3. 用结构化状态管理长任务。每个外层 step 重建 messages，带最近五个链节点、全部 facts、source/sink 标志和下一问题；同一步的内部 turns 保留工具交互。长期工作状态放在 case，模型只拿当前投影。
4. 让模型提交增量，再由代码校验。applyDrafts 检查链节点的引用来自本 case 成功 Read 返回的行；忽略空白、允许包含匹配和 ±3 行纠偏。批内有效项保留，无效项逐条反馈，模型只修失败项。
5. 复核产出下一轮调查经验。Judge 的 true 记录和 guidance 组成 bundle，驱动 rescan 查相似根因和兄弟路径。Memory 的知识与分析结果分开保存，save_knowledge 默认进入 kb_tmp 待审核。

## 工程控制

- 默认每扫描块 8 个 turns；每 case 8 个外层 steps、每 step 6 个 turns、每 case 30 次工具调用；case 并发 5。
- MaxFilesPerBlock=40 只是提示词建议，没有代码计数执行。
- 多工具调用顺序执行，并发发生在不同 case 之间。
- 扫描端普通聊天接口加自定义 JSON action；Judge 优先原生工具调用，并兼容文本标签。
- Scan API 对部分网络错误、429、5xx 最多尝试三次；无效 action 通过提示纠正并消耗 turn。
- inventory、plan、seed、case、tool result、transcript、events、usage 分别保存。
- QualityScore 是字段和 confidence 的启发式加分，不是校准的漏洞概率。
- 已出现的 guard/sanitizer 需要显式效果：blocks 导致 dead_end；bypassed / not_dominating / not_applicable 可满足效果闭合；unknown / 缺失不能满足相关确认条件。

## 实现边界：哪些不能直接照搬

1. 源码引用有证据，不等于每条数据流边被证明。stepFromDraft 接收模型的 relation_from_prev；evaluate 不逐边检查参数绑定、返回值、别名、字段流、调用可达性和路径条件。confirmed 是该规则下的候选成立。
2. 起始节点类型沿用 seed。factFromDraft 对不带文件、行号、proof 的事实不强制证据，弱于提示词“每个 fact 都须 proof”的要求。校验效果语义也仍由模型判断。
3. guardEffectClosure 按 sanitizer_result / guard_condition 两类汇总最新效果，没有逐个 guard ID 与具体值绑定；多个检查可能混在一起。
4. Read 行缓存收录完整工具结果，但 ContextAudit 给模型的摘要约 1800 字节；“工具返回过”与“模型实际看见”范围可能不同。facts 无总量限制，最近五步截取也不是完整上下文压缩。
5. resume 主要是扫描块级恢复：跳过 completed/skipped 块，未完成块重新开始。ContextAudit 新建 case，不加载旧 case 接着追，并清理相关事件/对话文件。
6. Judge 的“必须读代码”主要在 prompt。save_result 没有检查源码读取和证据充分性。独立上下文不自动意味着独立模型或客观验证器。
7. Memory 联接待确认：Scan/Judge 客户端 POST {tool, arguments}，服务端是 FastMCP HTTP；公开代码未见对应简单 JSON 网关，需要 MCP 客户端或适配层，不能只填 URL 就假定可用。
8. 没有统一的全局轮次、成本、无新增发现等收敛控制；提示词规避重复发现不等于全局去重保证。
9. Bash 的字符串只读分类和词法路径边界不是系统沙箱；Registry 未根据工具声明的并发安全属性自动串行。

## 结合当前项目的迁移建议（尚未实施）

当前已有 RepositoryTools、SecurityProposal、EvidenceGate、HybridEvidenceGraphBuilder，可复用现有结构，外面补 case 运行时。

| vEcho 思路 | 建议接法 |
|---|---|
| scan block | inventory + 显式 scope + 输入/预算/完成条件 |
| seed | 候选实体 ID + 语义疑问 + 缺口假设 |
| case | frontier + facts + open_questions + evidence_refs |
| 增量 action | SecurityProposal，由 Gate 决定是否准入 |
| Read proof | EvidenceRef 绑定实体、范围、哈希与工具产物 |
| chain | 混合证据图，保留每条边的来源和证据强度 |
| guidance | 调整下一轮 scope 和查询，仍重新获取证据 |

```text
读取 case/frontier → 模型请求受限工具 → 登记 evidence refs
→ 提交 SecurityProposal → Gate 返回准入/补证/拒绝及原因
→ 更新图和 frontier、持久化 → 按预算/完成度/无进展决定继续或停止
```

ADMISSIBLE 只表示满足准入要求，不等于语义为真或漏洞成立。优先补 case 状态、工具循环、增量提案、预算和可恢复日志，再接经验库与多轮复扫。

## 本次核验范围

已阅读上述核心链路和上游 ContextAudit 测试；本机 PATH 未发现 Go，未运行 Go 测试。
用 Python 本地 stub 替换模型客户端，并让 read_lines 报错，Judge 仍接受首轮直接 save_result(true)。探针通过，零网络请求，验证了“必须读代码”缺少运行时门槛。
未安装依赖、启动 Memory、调用真实模型、运行端到端扫描或验证 Result 指标。
