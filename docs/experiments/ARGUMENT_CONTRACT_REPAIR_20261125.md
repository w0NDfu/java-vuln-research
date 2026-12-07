# 论证类型契约与有界纠错修复（2026-11-25）

已修复本次真实响应暴露的类型提示和拒收反馈问题。9项定向测试通过，Controller回归合计751项通过、8项沿用原排除；真实模型协议检验1请求、13,060 Token，完整结算。协议检验返回允许的argument:null，没有论证字段类型拒收，但没有验证非空论证生成，也没有建立漏洞检出闭环。

## 问题与改动

前一轮真实020-investigate把applicability_basis返回为数组，且proof.protection缺少effective。原验证器正确拒收，旧诊断却只指到/argument并展开所有证明家族的整个schema；控制器随后结束该任务，没有为论证格式错误提供有界纠正入口。原响应、拒收、费用、冻结和F1=0评分均未修改。

本轮在独立快照 `.codex-transfer/argument-contract-repair-20261125/runtime` 修改4个运行时文件：

- invariant_inference.py：明确applicability_basis必须是字符串，conditions/unknowns必须是数组；effective未知时protection保留null，禁止默认false；证据ID必须逐字使用实际交付值。
- main_assessment_contract.py：向ASSESS/INVESTIGATE显式交付紧凑的argument_field_types，保留原schema。
- argument_repair.py：新增有界字段诊断，选择声明的proof_family分支，定位到具体字段；包括缺失effective的路径与类型。同一假设、生产者证据版本最多一次纠正，记录PENDING/DELIVERED和请求谱系，不作为证据。
- behavior_controller.py：把纠正任务接入原选择、上下文交付和响应事务；格式错误仍拒收，独立合法动作保留。原请求、Token、时间和工具准入继续生效。

没有把数组自动拼成字符串，没有补造effective值，没有改变assessor、proof_obligations、candidate_adapter、原CodeQL查询、预算或模型输出限额。CODE_SHA256.json文件哈希为 `7b255c4c9553c4a670aa7c7e9131777be7c109139ce8604954b0c285f01c75c0`。源码未合入主目录，原仓库既有tracked差异逐字节保留。

新增测试入口tests-v2/test_argument_repair.py，测试配置明确使用当前默认控制器。复用的测试辅助文件和现有fixture身份有记录；未使用benchmark标签生成检测结论。

## 离线验证

9项定向用例覆盖：原数组错误的精确定位、缺失effective诊断且不默认赋值、失败/返回null/合法格式三种纠正路径、只纠正一次、合法动作与状态持久化、未知项和缺口保留、JSON Pointer转义及原硬预算拒绝。均通过。

Controller完整回归执行结果为750通过、1失败、8排除；该失败是打包漏带resume_assessment.py。补齐未改动的历史辅助入口后，原失败用例单独复验1通过。因此当前合计751项通过，9项定向包含其中，不重复相加。不把中途失败或仅收集用例记为通过。

初轮controller-01因漏带run_common.py产生2项收集错误，同样保留原记录。8项原排除为5项合成评分集成和3项已在旧版复现的无效计划fixture；没有宣称全仓所有测试通过。

离线测试在无网络namespace、除独立工作目录外只读的文件系统中运行。凭据、标签、补丁访问禁用；审计没有发现禁止访问。付费请求为0。

## 修复后真实模型检验

实验室入口 `/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/argument-contract-repair-20261125/live_protocol_probe.py`。使用纯合成算术源码、TEST_ONLY的坏论证种子和当前正常Controller纠正任务，随后执行一次真实gpt-6-luna / medium调查请求。没有使用原正例源码、标签或旧账本重置；范围为SYNTHETIC_PROTOCOL_ONLY_NOT_CASE_A_RERUN。

该工程检验独立上限1请求、30,000 Token、240秒。实际1请求、13,060 Token；响应COMPLETE、KNOWN_SETTLED，停止NO_ACTIONABLE_TASKS，无新增未结算费用。纠正反馈记录已DELIVERED。模型返回argument:null，/assessment_commit被接纳；没有/argument格式拒收。

这不是非空applicability_basis或完整论证的实模型成功证据。模型另提的一项gap resolution，其expression只给了源码行内的方法片段，未符合现有整行精确匹配规则，因EXPRESSION_MISMATCH被拒收。该提议未关闭缺口，不能称为原子证据建立成功。

协议驱动有一个已保留的输出完整性问题：零候选时未生成candidates.jsonl，通用检测终局审计报freeze omits required terminal artifacts。没有向已冻结目录补写文件或重做原冻结；内层冻结全部文件哈希核验通过，并另封存包含输入锁、种子、结果及内层冻结的外层协议归档。通用终局审计仍明确FAIL，不能据此宣称检测运行完整通过。本次实际模型响应和账本可以核验，协议格式观察与完整检测终局验收分开报告。

## 费用、产物和未完成项

前一轮原生/实模型续跑后累计333请求、4,372,568已报告Token；本轮协议检验追加1请求、13,060 Token，当前累计334请求、4,385,628已报告Token。历史5请求、115,096 Token未结算预留保持不变。原正例20请求、284,426 Token、约1,096.23秒没有增加或清零。

本轮产物：

- reports/argument-contract-repair-20261125/ARGUMENT_REPAIR_ARTIFACTS.zip：实际执行入口、输入锁、原始测试结果与失败记录、真实响应和账本、内外冻结、标准终局审计失败、FINAL_AUDIT。
- SOURCE_PACKAGE_FINAL.zip：当前修复源码、测试及复现实验入口。
- PATCH.diff、CHANGED_FILES.json、WORKTREE_PRESERVATION.json：相对上轮运行时的4文件差异与原工作树保护证据。
- 前一轮检出与原生证据另见LIVE_NATIVE_MODEL_CONTINUATION_20261125.md及对应LIVE_NATIVE_ARTIFACTS.zip。

仍未完成：原正例13项待办、完整论证与独立复核、同版本新鲜正负控制对、公开基准与留出、跨CWE和全量实验。最新可评分的正例F1仍为0，本轮没有新benchmark评分或检出改善证据。

下一项允许工程任务：完善精确源码引用的字段协议和零候选终局导出，离线复验后再设计有界工程检验；另对原生两跳结果增加可逐段核验的取证，不改变直接证明准入。原正例额度不足时保留冻结，不能通过清账绕过硬预算。
