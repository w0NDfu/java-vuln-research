"""Render measured offline evidence into the six requested reports."""
import argparse
import json
from pathlib import Path
from collections import Counter


def main():
    p=argparse.ArgumentParser();p.add_argument('--artifacts',type=Path,required=True);a=p.parse_args();root=a.artifacts
    def load(name):return json.loads((root/name).read_text(encoding='utf-8'))
    def save(name,text):(root/name).write_text(text.strip()+'\n',encoding='utf-8')
    gate=load('a1-optimization-offline-gate.json');scorer=load('scorer-differential.json');repairs=load('read-failure-diagnosis.json')
    common='本轮仅使用冻结轨迹、只读源码和既有静态产物。新增模型请求 0，Token 0；不包含任何真实模型反事实结果。A1 历史快照、候选与评分均保持原样。'
    counts=Counter((r['result']['status'],r['recovered']) for r in repairs)
    per=Counter(r['key'] for r in repairs if r['recovered'])
    rows='\n'.join(f"| {c['key']} | {sum(r['key']==c['key'] for r in repairs)} | {per[c['key']]} |" for c in gate['cases'])
    save('READ_REPAIR_REPORT.md',f'''# Safe Read Repair：零模型验收

{common}

37 次失败全部保存原请求、原错误、AST 边界/候选、规范化决策和实际返回结果，见 `read-failure-diagnosis.json`。30 条越界中恢复 {gate['recovered']} 条，安全拒绝 {gate['safe_refusals']} 条；3 条未找到与4条歧义均没有强行绑定。B0 的37条原始失败状态全部重现。

| 用例 | 原失败 | 恢复 |
| --- | ---: | ---: |
{rows}

返回源码准确率 {gate['returned_source_accuracy']:.0%}（22/22），错误方法读取 {gate['wrong_method_reads']}。12例共 {gate['historical_successes_checked']} 个历史成功窗口逐字、逐位置、逐证据 ID 回放一致，回归数 {gate['successful_read_regressions']}。最终代码再次回放新增八例的37条失败及193个成功窗口，与验收结果全部相同：{gate['final_code_read_replay_all_equal']}。

修复开关为 `build_runner(..., safe_read_repair=True)`，默认 False。仅对唯一声明裁剪相交范围；不跨声明、不扩展160行上限。范围不相交、仅有无意义边界、显式 target_line 被裁掉或类型错误时拒绝。没有显式目标语句的请求，仅证明返回的是其所选方法与原范围的有效交集，不能证明模型主观意图正确。

支持 canonical callable ID、限定名/签名、文件、接收者类型、参数数量/类型及精确 CodeQL 调用位置约束。调用位置需要已有静态目标，存在多个目标仍不选择。未知 opaque ID 不按行号猜测。容器 ID 返回声明候选；局部表达式 ID 只在 AST 唯一包围声明可核验时恢复。结构化候选保留文件、类型、签名与行号。

回归覆盖内部/局部/匿名类、继承、重载、同名简称、错误 ID、越界、丢失目标及静态调用位置歧义。完整工程回归 355 passed；1条既有 jsonschema 弃用警告。最初本地 pytest 临时目录权限导致6项 setup error；首次服务器包缺少既有 schema/QL 资源导致7项失败（343通过），补齐资源后350通过；最终增加测试后355通过。所有日志保留，没有模型重跑成本。

通过的是读码工具层正确性与兼容性，尚未测得检测率、请求量或 Token 的真实改善。
''')
    jk=[]
    for filename in ('J-retrieval-diagnosis.json','K-candidate-diagnosis.json'):
        d=load(filename);table=[]
        for target in d['target_summary']:
            deliveries=target['full_reasoning_deliveries']
            table.append(f"| {target['label'][1]}.{target['label'][2]} | {','.join(map(str,target['ranks'])) or '无'} | {int(target['actual_read'])} | {len(deliveries)} |")
        jk.append(f"## {d['key']}\n\n首次失败阶段：`{d['first_failed_stage']}`。零新增源码窗口的 focus turn 为 {d['zero_new_source_turns']}/{d['total_focus_turns']}；该信号不等价于全部推理无用。\n\n| 离线标注方法 | 全集排名 | 实际读取 | 完整 Reasoning 投递次数 |\n| --- | ---: | ---: | ---: |\n"+'\n'.join(table))
    save('J_K_FAILURE_ANALYSIS.md',f'''# J/K 首次失败阶段

{common}

标注只在检测侧 collection 哈希冻结后，由独立离线诊断读取；没有进入规范化层、风险路由或恢复排序。

{chr(10).join(jk)}

J：两个方法在 AST 与完整静态实体池中均存在。JobGroupController.save 排121，进入360条 Discovery 可见清单，但不在Top30；UserController.pageList 是靠后的 AST 补充实体，排719，未进入360条初始输入。Top10/30均0/2，实际0/2。不是源码不存在，也没有证据说明评分或候选输出上限先丢弃它们。冻结探索主要围绕 GLUE 源码存储、触发、Groovy 编译链，多次重复形成 CWE-94 假设。最终18请求、295359 Token，20条 lead 未探索，先受 Token 预算限制；这不证明只修读码就能触达两个遗漏方法。

K：Top10为2/6，Top30为3/6，实际4/6。四个已读方法均通过已配对的真实响应确认进入 Reasoning，源码完整性按 A1 原有 CVE 字符串脱敏规则逐字核对，全部一致；不能归咎于源码只剩摘要。encodeForJSString 的实现调用 Encode.forJavaScriptSource，模型明确要求核查编码器行为、版本和 inline-script 输出上下文；对于配置加载和策略分派，模型看到的是固定资源路径、默认 handler 或过滤分派，未凭名称断言绕过。getFilterRule 到后期才投递一次，activate/getValidDimension 未读。已提出的三个候选（1条94、2条79）均保留，未出现候选上限丢弃，也没有候选在协议或轻量复核中被删掉后导致本次漏检的证据。28请求、276557 Token，达到请求上限；部分返回 JSON 的格式修复请求也计入成本。

两例检索明细、返回新方法/窗口、原始候选事件、响应原文、证据 ID、实际 AST 调用与参数见两个 diagnosis JSON。未以方法名、真实 CWE 或补丁位置生成任何新检测规则。既有通用读码错误可以直接修复；J 的排序/可见性和 K 的依赖/上下文证据缺口，仍不能用零模型回放证明已解决。
''')
    cov='\n'.join(f"| {c['key']} | {c['coverage_proposals']} |" for c in gate['cases'])
    save('COVERAGE_RECOVERY_REPORT.md',f'''# Coverage Recovery：影子建议

{common}

J/K 的连续零新增源码窗口支持尝试低成本覆盖恢复；不支持替换 A1 Discovery 或强制全局 Sink-first。B2 在两个完成的同簇检索 turn 连续没有新窗口时，从未读且有精确 API 敏感效果的位置提出独立目标，排除当前方法及静态直接邻居。按稳定文件/位置顺序选取，每项目最多4条，仅替代未来检索槽，不增加 Prompt 或预算。原始队列及排名不变，均可回退。

| 新增八例 | 未执行建议 |
| --- | ---: |
{cov}

合计 {gate['coverage_proposals']} 条。每条保留触发 trace index、原因、方法、文件、行、源码 SHA、API 与新实体；状态统一 `SHADOW_PROPOSAL_NOT_EXECUTED`。这些是使用冻结末态已读集合排除重复的回顾性建议，并非在线因果回放。零新窗口仅是收益代理，不代表没有新的推理发现。

B0/B1/B2/B3 的原Top10/30覆盖保持原值，J=0/2、0/2，K=2/6、3/6；未执行的建议不计入实际读取或 Candidate Recall。影子策略尚未证明恢复 J/K 标注覆盖，也没有提升 #Detected 的实测结果。B2 仅离线函数和开关，不接入现有模型探索循环。本轮到此停止，不优先投入真实模型预算。
''')
    comp='\n'.join(f"| {c['key']} | {c['read_risk_sites']} | {c['completion_unresolved']} | 0 |" for c in gate['cases'])
    save('CANDIDATE_COMPLETION_REPORT.md',f'''# Candidate Completion：未覆盖 Risk Site

{common}

B3 复用既有 SinkSemanticRouter，只接受 AST 调用与精确 CodeQL 目标坐标的一对一匹配；同一坐标出现多个 AST 调用、目标缺失或歧义时不按名称归类。支持文件资源、真实进程执行、已知 Web 输出和动态代码 API 的已解析敏感效果。保留调用实参、源码 SHA、证据 ID 和确认状态，不把静态关系升级为端到端传播。

| 用例 | 已读且可解析敏感位置 | 未决补全记录 | 新增候选 |
| --- | ---: | ---: | ---: |
{comp}

未被同 CWE 候选源码锚点覆盖的{gate['unresolved_completion_sites']}处保留为 `UNRESOLVED_HYPOTHESIS`。候选覆盖这里仅是位置重叠诊断，不能证明不同机制等价。由于缺少可信输入关联和上下文/防护证据，未强行形成任何新路径。K 中已解析的文件资源访问不是新的 CWE-79 输出证据；Encode.forJavaScriptSource 的调用也不能单靠名称认定为漏洞。

新增候选0；`additional-candidates.json` 独立为空列表，风险记录不是 Benchmark 候选。新增八例的47条保留候选逐字段保留，原始 JSONL 文件只读复用；完整12例58条历史候选和55条原始评分器有效路径未变。没有改标22/94到78，没有因严格 Verification 不通过删除候选，也没有进行任何跨 CWE、跨 Sink 或机制去重。没有输出协议新增实例需要验证，不能把“空新增集合”说成已验证补全能力。

此机制提供的是遗漏风险位置审计，还没有候选质量收益。若后续需要模型分析输入关联，必须单独授权并真实调用；本轮不启动。
''')
    rows=[]
    for c in scorer['checks']:
        if c['subset']!='retained':continue
        m=c['original'];rows.append(f"| {c['key']} | {m['alerts']} | {m['paths']} | {m['tp_paths']} | {m['recall']} | {m['precision']:.6f} | {m['FDR']:.6f} | {m['f1']:.6f} |")
    save('SCORER_DIFFERENTIAL_REPORT.md',f'''# 原始 IRIS 评分器一致性

{common}

参考 `evaluation_pipeline.py` 保持只读，SHA-256 `{scorer['reference_sha256']}`。兼容适配器补回每个路径节点的原始 expression/description；SARIF 消息、候选节点与参考代码均未改写。兼容评分器仅在路径首/尾节点消息含大小写敏感子串 `toString` 或 `println` 时跳过路径；不检查中间节点，不扩展到 print/其他方法，不去重。

全部12例：submitted、retained、strict、target-cwe四组，共48组，原始候选数、有效路径、命中路径、项目Recall、Precision、FDR、F1全部一致。现有独立声明表适配器未变；这是冻结输入有限一致性，不宣称任意 SARIF/Java 程序的全面等价。

| 用例 | 原始候选 | 有效路径 | 命中路径 | Recall | Precision | FDR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
{chr(10).join(rows)}

H：3→2条有效路径；I：9→8，命中路径4→3；J：8→7，仍0命中。修复后的聚合与原始参考保持一致：#Detected=10/12，AvgF1=0.552994，AvgFDR=0.565972，CWE一致命中8/12。这是评分兼容性修复，不是检测效果提升。所有历史兼容分数保持原文件不动，新结果独立保存。
''')
    cost=load('future-probe-cost-reference.json')
    first=cost[0] if cost else None
    save('OPTIMIZATION_DECISION.md',f'''# 零模型决定

1. **哪些故障有直接证据确认？** 37条读码错误；J 的Top30缺失与后部AST实体不可见、预算截断；K 已读源码确实进入Reasoning，但编码器/策略/输出上下文仍有证据缺口，另有2/6方法未读；兼容评分器遗漏首尾消息过滤。没有证据支持 K 的跨分支源码信息孤岛或最终候选被排序/协议/上限删除。
2. **哪些修复通过零模型验证？** Read Repair 恢复22条，8条安全拒绝，7条保持歧义/未找到；22/22源码准确，错误方法0；12例 {gate['historical_successes_checked']} 个历史成功窗口无回归；355项工程回归通过；原始评分器48组差分全一致。历史 {gate['frozen_history_verified_files']} 个文件的冻结哈希检查通过。
3. **哪些仅是待验证假设？** 18条覆盖探索建议和{gate['unresolved_completion_sites']}条补全未决记录。均未执行模型续推，没有新增候选；不能从影子结果推导检测率、F1、FDR或读取召回提升。B2/B3不晋级，不继续扩展。
4. **是否必要进入一次有限真实模型实验？** 不是本轮完成条件。本轮已满足零模型停止规则，保留A1。若下一轮选择验证效率收益，一次受限实验有价值，但尚不能承诺 Benchmark 改善。
5. **最值得验证哪个单一改动？** 仅 B1 Safe Read Repair。复用一个冻结前缀，在最早确定恢复的失败之后续推一次，比较是否接受正确源码、减少重复检索；不叠加 B2/B3，不改 Prompt、候选上限、评分规则或28请求/300000 Token预算。
6. **预估增加多少请求/Token？** 当前实际新增0请求、0 Token。建议未来仅1–2个真实 reasoning 请求，约10000–40000 Token（规划估计，硬上限2请求/40000 Token，超出则停止；若旧前缀剩余预算不足则不执行）。这是可选增量续推而非完整模型对照，不能据此更新12例主指标。历史首个可恢复点下一响应使用量见 `future-probe-cost-reference.json`，仅用于估算，不冒充新成本。
''')
    print(json.dumps({'reports':6,'gate':gate['decision'],'model_requests':0,'model_tokens':0}))


if __name__=='__main__':main()
