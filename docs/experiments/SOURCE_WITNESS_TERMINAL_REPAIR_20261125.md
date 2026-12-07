# 源码引用与零候选终局修复（2026-11-25）

本轮已经消除前一轮真实检验中的两处具体阻塞：修复后实模型提交的源码原子事实被原验证器接纳，零候选终局通过通用冻结审计。没有修改证据校验或漏洞证明门禁。完整漏洞论证、正例检出和分层效果验收尚未建立。

## 为什么前一轮仍然不行

前一轮只观察到argument:null格式合规；模型另提的源码事实因expression只引用了整行中的方法片段而被拒收。现有验证器要求整行逐字匹配，但提示没有明确说明这一点。该轮没有建立可接纳的源码原子事实，不能用“没有论证类型错误”代替成功。

另有独立导出缺陷：未配置候选适配器且候选为空时，Controller不写candidates.jsonl；因此真实模型正常返回后，完整性审计仍然失败。这是终局导出缺失，不是模型服务或评分失败。

## 改动文件与边界

独立本地快照 `.codex-transfer/source-witness-terminal-repair-20261125/runtime`；实验室目录 `/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/source-witness-terminal-repair-20261125`。

4个运行时文件相对上轮变更：

- source_witness_contract.py：新增实际交付的整行引用规则和最多3个短行示例。示例只取自当前source_windows，保留原证据ID、绝对行号与整行文本，不引用未读catalog。
- invariant_inference.py：ASSESS/INVESTIGATE明确要求expression使用整行，仅去除首尾空白；方法片段、改写和内部格式重排仍拒绝。
- terminal_artifacts.py：无适配器且候选确实为0时，独占创建空候选文件；已有非空文件、符号链接或非空候选集合均拒绝，保留原输出。
- behavior_controller.py：在当前模型上下文交付引用契约，导出真实空候选集合；输出不一致时记录INCOMPLETE_ERROR，不伪装为检测阴性。

没有改动assessment_contract_v2、InvariantAssessor、Proof Gate、Candidate Adapter、CodeQL查询或模型限额。没有将模型片段自动扩写为整行，也没有放松EXPRESSION_MISMATCH或把源码事实提升为适用性证明。原tracked工作树差异逐字节保留，未合入主源码。

运行时CODE_SHA256.json文件哈希：`9b6028d271f49129d196f454a74a664d4d67346f1afda9bfd1f81b855166381d`。

## 离线验证

12项新增定向测试全部通过，包含：实际默认Controller的正确整行接纳、片段/错ID/错行拒绝、未知项与父缺口保留、引用示例范围/长度限制、零请求零候选终局审计、已有非空输出和符号链接保护、非空候选不能导出为空，以及导出不一致时的错误状态。

完整Controller回归单次执行763通过、8排除；12项专项包含其中，不相加。8项沿用既有排除记录：5项合成评分集成和3项已在旧版复现的无效计划fixture。未宣称全仓测试全部通过。测试执行在无网络namespace、除独立工作目录外只读的文件系统中，模型请求为0。

前三次专项尝试各有1项测试辅助配置错误：审计模块需在独立报告进程加载；TEST_ONLY账本不能冒充真实请求账本；零请求驱动也须提供真实的费用字段与停止原因。均修正测试辅助入口，未放宽审计器。typed-01至03原始失败保留，最终采用typed-04和controller-01。

## 修复后真实模型检验

续用前一轮已结算的合成算术样例检查点和真实账本，不是重置HTTP正例。原合成账本1请求、13,060 Token完整保留为前缀；旧内外冻结均通过哈希核验。工程续检累计上限2请求、60,000 Token、480秒，本轮最多新增1请求，并携带旧活动时间和工具计数。此配置仍低于项目原硬上限。

本轮002-investigate使用gpt-6-luna / medium，实际输入12,057 Token、输出1,561 Token，共13,618 Token，COMPLETE / KNOWN_SETTLED。没有拒收项。模型正确引用完整源码行；/gap_resolutions/0和/assessment_commit均被接纳。

新增建立1项SOURCE_FACT_ESTABLISHED原子事实：`atomic-d02d310c740393eec25ead84002f5d00`。原父缺口继续OPEN；模型明确表示没有可用的授权生产者来建立APPLICABILITY_ESTABLISHED，因此保持未决，argument仍为null。完整论证0、候选0；NO_ACTIONABLE_TASKS不代表漏洞研究闭环完成。

续检累计2真实请求、26,678 Token、66.232秒活动时间；本轮只追加1请求和13,618 Token。新增候选文件为真实0字节，驱动/账本/候选计数/停止原因一致，通用终局artifact_integrity=PASS，费用SETTLED。该PASS仅证明产物完整性，不是效果验收或release gate。

本轮没有调用benchmark评分器，没有读取标签；使用合成样例，不能由此推断HTTP正例检出或召回改善。前一轮已冻结的协议输出缺失问题仍保留为历史FAIL，没有回写。

## 当前效果阻塞与预算

最近一次可评分HTTP正例仍是历史F1=0。其冻结账本20请求、284,426 Token、约1,096.23秒、13项待办没有变化；剩余15,574 Token和约104秒不足启动同规格的下一调查请求。

只读诊断显示其40项未决缺口中29项CRITICAL、8项APPLICABILITY、3项CONTEXT，现有路由均标为EXECUTABLE_INVESTIGATION。这些统计只能证明还有缺口，不能证明所有部署、消费者或契约问题都能由静态查询回答。后续需要区分可静态补查的事实和缺少外部材料的适用性问题，并为两跳原生路径保留逐段可核验证据；不能仅通过取消未知项得到正例。

历史累计现为335真实请求、4,399,246已报告Token；另有历史5请求、115,096 Token未结算预留原样保留。旧账本复制不重复收费统计，HTTP正例预算未重置。

## 产物、未完成项与下一工程任务

附件位于reports/source-witness-terminal-repair-20261125：

- SOURCE_WITNESS_REPAIR_ARTIFACTS.zip：真实响应、账本、前缀继承、冻结、标准终局审计、测试成功/失败、输入锁与FINAL_AUDIT。
- SOURCE_PACKAGE_FINAL.zip：当前修复源码、测试与复现入口resume_protocol.py、finalize_source_repair.py。
- PATCH.diff、CHANGED_FILES.json、WORKTREE_PRESERVATION.json及SHA256SUMS：差异、工作树保护与附件哈希。

原始数据、数据库和凭据留在实验室，凭据未导出。

未完成操作：非空完整漏洞论证及独立复核、当前代码的新鲜正负控制对、公开基准与额外留出、跨CWE及全量实验。不能把763项工程测试、1项源码事实或终局完整性拼接成检出通过。

下一项允许工程任务：诊断实际适用性缺口与生产者能力的对应关系，避免把外部材料问题当成可反复静态检索的问题；对Q2两跳原生结果设计逐段、可定位的生产者见证，不直接改标为直接传播证明。任何新的开发重跑应单独记录版本、预算和费用，保留所有原冻结与累计账本。
