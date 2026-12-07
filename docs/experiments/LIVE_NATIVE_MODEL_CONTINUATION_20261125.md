# 实模型续跑、原生计划执行与冻结检验（2026-11-25）

本轮已经实际执行两条原生 CodeQL 查询和一次 gpt-6-luna / medium 请求。当前正例零候选，冻结后独立评分 Precision=0、Recall=0、F1=0，检出门禁未通过。运行状态为 CLOSED_BOUNDED_PARTIAL，不能称为端到端检测流程完成或扩大实验的依据。

## 本轮运行及预算

本地独立快照 `.codex-transfer/live-native-resume-20261125`，实验室目录为 `/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/live-native-resume-20261125`。运行时沿用取消固定预留后的代码，CODE_SHA256.json 文件哈希为 `51af995ee8ae1915d7031b5b6887100d5b9b0577538af98451c78d1e3185db5a`，本轮没有更改运行时、CodeQL 查询、证明规则或评分器。

正例原账本19请求、261,496 Token、856.3668066648534秒，完整复制为新检查点的前缀；本轮只增加1请求、22,930 Token。累计20请求、284,426 Token、约1,096.23秒。两个原生查询耗时105.323408548953秒，已计入同一案例1,200秒硬上限，没有转移到免费账外。

模型请求020-investigate实际使用12,934输入Token和9,996输出Token；正常stop，COMPLETE，KNOWN_SETTLED。单请求输出限额12,288不变。无新增未结算请求或Token hold。停止原因为 INSUFFICIENT_TIME_FOR_STAGE；剩余约104秒，低于调查阶段180秒估计加15秒后处理准入要求，剩余15,574 Token也不足以容纳同等请求的完整预留。固定最终阶段预留仍为0；这次停止属于原硬预算保护。

本轮结束后的历史累计为333真实请求、4,372,568已报告Token；另有历史5请求、115,096 Token未结算预留，原样保留。后续其他独立工程检验的费用须单独追加，不能重复相加复制账本或回写此历史结点。

## 原生计划结果

7项已有绑定预览去重为2条原计划，使用CodeQL 2.26.4和绑定数据库的独立只写scratch目录执行。源码、输入数据库和旧冻结均通过前后哈希检查。

| 原计划 | 实际结果 | 检测器接纳 |
|---|---|---|
| Q1，value至output接收点 | OK，1行，depth=1 DATA_DEPENDENCY，73.763秒 | 独立验证生产者收据后注册并交付 |
| Q2，getBytes至write参数 | OK，1行，depth=2 BOUNDED_DATA_REACHABILITY，31.511秒 | COMPOSITE_NOT_DIRECT_PROOF，隔离，不作为直接传播证明 |

Q1作为有冻结信任锚的新LIVE evidence delta，通过原有公开接纳接口进入检测器；没有改写bootstrap证据集标记，没有重标Q2或自动关闭缺口。外部原生阶段的2次执行独立记账；主控制器provider仍未持续配置，所以主控制器自身native_queries=0不能用来否认这2次外部实际执行，也不能据此声称持久原生provider已接通。

## 响应问题与效果边界

模型收到Q1的真实直接依赖，仍明确保留部署可达性、请求者控制、消费者解释和外部防护未知。两项search_source动作使用合法max_results=8，被独立接纳并执行；它们的结果尚有2项待模型交付。

020的argument被严格schema拒收：applicability_basis为数组而契约要求字符串；proof.protection缺少必填effective。原响应和拒收记录保留，未把格式错误改写成有效论证。完整论证0、独立复核0、候选0；尚有13项待办，不能把该有界停机称为探索完成。后续修复在独立argument-contract-repair快照进行，不回写本次冻结。

正例冻结哈希 `565c9a6365ff582a3388154983bad45806d5a2acd50e9d6bf9b4f774abc219fd`。独立评分进程在核验冻结后才读取标签；采用重建的IRIS path/method intersection，不是原作者精确实现。负例复用历史冻结，未与当前正例组成同版本的新鲜控制对。公开基准、额外留出、跨CWE扩大和全量主实验均未启动。

## 验证、产物与下一任务

运行时未变，沿用此前同哈希的742项Controller回归和19项包含在内的专项测试，8项排除有原始记录。本轮新增验证为源码/数据库/查询收据绑定、原生生产者接纳、旧账本前缀、旧/新冻结完整性以及独立评分；不能称为本轮重新执行742项测试。

新增入口为native_stage.py、resume_live.py、finalize_live.py和collect_results.py；原仓库既有tracked改动保持原样。附件位于 `reports/live-native-resume-20261125/LIVE_NATIVE_ARTIFACTS.zip`，含输入锁、原生结果/冻结/账本、模型账本/费用、接纳记录、当前冻结、诊断与评分。源码、数据库、完整响应及详细查询运行日志保留在实验室；凭据未导出。

下一项允许工程任务：修复论证字段类型提示与有界拒收反馈，保留严格schema、unknowns、Proof Gate和原适配器；对两跳原生结果只能新增可审计的逐段取证，不能直接提升为完整证明。原正例额度不足时保持冻结与待办，不能清空账本续跑。
