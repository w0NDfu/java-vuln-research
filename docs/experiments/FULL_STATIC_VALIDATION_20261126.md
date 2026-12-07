# 静态检测全流程验证（2026-11-26）

用户指定模型：`gpt-6-luna`。研究范围为授权快照上的静态分析。没有部署、运行目标 Java 或访问目标网络。以下控制样本均为开发诊断样本，不能用于声称留出泛化效果。

## 已完成的本地与工程检查

- 原始工作树 18 个已修改的受跟踪文件保持原样；原始 `git diff --binary` SHA256 为 `93c842e7c5e697e127c6eaccfc830e1dcb0b03dc4fd55659916f1ccdf56e46a0`。
- 本地单元测试：499 passed、2 skipped。
- 第一版无排除全回归先测得 949 passed、2 failed。两项旧 fixture 使用未编译的旧计划；改为当前合法计划，保留原断言。随后完整测试 956 passed，无跳过或排除。
- 第二版专项回归：406 passed。完整回归正在运行，尚不能记为通过。

## 第一版真实模型失败结果

独立运行目录：`/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/full-static-validation-20261126`。

| 样本 | 请求 | Token | 停止原因 | 条件候选 | 独立防护反证 | 验收 |
| --- | ---: | ---: | --- | ---: | ---: | --- |
| HTTP A / attempt02 | 21 | 277985 | MODEL_BUDGET_EXHAUSTED | 0 | 0 | 未通过 |
| HTTP B / attempt02 | 22 | 273303 | NO_ACTIONABLE_TASKS | 0 | 0 | 未通过 |

43 次请求全部结算，没有本轮未结算请求或预算占用。两个输出均冻结后由独立评分进程读取控制标签。正例方法交集评分为零；负例没有独立防护反证，不能凭零输出判通过。严格应用完整论证和原候选计数仍为零，不能以历史专项回放的一个条件候选替代全流程结果。

定位到三个接入缺口：自动静态审阅忽略行为原有的 PROGRAM_QUERY 证据；结构性提交错误没有定向纠正机会；无模型漏洞假设的负例不会进入独立防护检查。

## 第二版有界修复

独立运行目录：`/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/fresh-static-feedback-20261126`。

源码快照 423 文件，清单 SHA256：`917a6caff755a0d4cc018fed85519f4df38e9ffcbab87f81bc6330dbd3c39e6c`。本地与服务器逐项一致。

修改位于 `.codex-transfer/fresh-static-feedback-20261126/runtime/src/java_vuln_research/work1_agent/open_world/`：

- `static_workflow.py`：纳入行为自身关系证据，选择最多两个真实生产者页面；优先交付当前方法实际调用的 JDK 源码契约，最多八份；结构错误最多纠正一次；无漏洞假设时，仅对模型实际提出的属性执行中性源码可证伪检查，单列存储，不伪造漏洞假设。
- `conditional_static.py`：传递提案错误反馈；明确中性检查可返回无候选，实际有效防护由独立审阅确认。
- `behavior_controller.py`：调度和解析中性检查，同时保留严格完整证明状态。
- `tests-v2/test_static_workflow.py`：覆盖行为证据、有限纠正、无漏洞假设负例、语义无候选不重试。

零模型离线诊断从第一版冻结对象构造新上下文，测得 8 条真实关系、8 份绑定 JDK 材料、估算提示 14573 Token。此项仅为上下文诊断，绝非新鲜检测结果。

## 待完成

完成第二版无排除全回归，绑定当前代码清单后，从空状态运行 HTTP 正负例并冻结独立评分。控制验收通过后，再进入公开基准、额外留出及跨 CWE 小规模验证；尚未开展 120 项主实验。

详细检查点、原始失败结果副本和修复差异位于 `reports/full-static-validation-20261126/`。详细原始日志、静态数据库、模型请求审计和冻结产物保留于实验室独立运行目录。


## 第二版冻结失败结果与第三版修复

第二版 HTTP A/B 均已结束并冻结后独立评分，未通过控制验收。

| 样本 | 请求 | Token | 停止原因 | 条件候选 | 独立防护反证 |
| --- | ---: | ---: | --- | ---: | ---: |
| HTTP A / attempt01 | 19 | 289937 | INSUFFICIENT_TIME_FOR_STAGE | 0 | 0 |
| HTTP B / attempt01 | 17 | 280556 | MODEL_BUDGET_EXHAUSTED | 0 | 0 |

36 次请求、570493 Token 全部结算，无本轮未结算或预算占用。A 冻结清单 SHA256 `a74c7ce9e888c420ea72dcf5a41f780338a9e727bfd62c0453e9fab8a5c0f2aa`；B 为 `1c8f346ba0cee6eb90d6eda595d73d2cb5c24cc92544570c6c2ae987d28226ed`。每例归档四份条件提案，未产生独立复核支持。原始真实请求完整保留，不将导入旧状态的诊断算成新鲜检测。

第三版目录：`/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/static-contract-alignment-20261126`。

真实提案暴露了生成与契约冲突：提示要求保留 `all_unresolved_questions`，而根对象禁止该输出；模型还把 clauses 生成为列表、把 claim 生成为字符串、给非防护条款增加 effective，或将 limitations 生成为字符串。现已明确两项输出字段及嵌套字段类型，原始问题仍由宿主归档，不允许以格式修复改变证据。

校验失败新增可定位、去重、有界的 schema 反馈，保留原始错误与原提案哈希。未知防护必须使用整个 protection:null，不能构造 effective:null。仅 schema 纠正不重复携带旧提案步骤和链接；原始源码、关系、依赖材料、所有问题均保持交付。

JDK 目录误将方法体中的同名调用当作声明歧义，导致实际精确签名的 `String.replace(CharSequence,CharSequence)` 与 `OutputStream.write(byte[])` 被排除。现直接使用唯一匹配的 AST 声明名字坐标，不再对整个方法体统计名称；精确参数、完整源码、分发包和成员哈希验证均保留。依赖材料优先当前方法及其真实一跳项目被调方法，最多九份。

第三版代码清单：`2f4b6e5a0ec29bee9fc9c1fb6390b8d17a0c9a53dee3d595605b3a3706c7e9b4`（423 文件）。最终版本专项回归 415 passed。加入 JDK 契约测试后的完整回归曾测得 969 passed（裁减重复反馈前的代码 `9c5914caaa533b97e56f4245aac0076cc32094aa6306f2b47e70dead9812efc5`）；最终代码完整回归 complete02 已实际通过 969 项，无失败、跳过或排除，495.21 秒；当前清单与 JUnit/逐项结果哈希绑定。

冻结真实提示帧的离线诊断（零模型请求）确认：A 初次/纠正提示估算 15349/15681 Token；B 为 15518/15844，均小于 16000。B 的九份依赖材料实际包含 replace 与 write 契约。首轮诊断测得 B 纠正帧超限，已单独保留该失败诊断；裁减重复反馈后的第二轮全部可准入。此项不是新鲜模型检测结果。

截至第三版付费验证前，本次验证前两版共 79 请求、1121781 Token；连同历史账本为 463 次物理请求、6238064 已报告 Token。历史六笔未结算和 141025 Token 占用仍单列保留，不归入本次新请求。第三版 attempt01 仅准备未付费，最终代码的 HTTP A/B attempt02 已从空状态启动，模型为 `gpt-6-luna`。独立负例门槛在这轮付费运行前明确要求有效防护、独立反证、unresolved_critical=[]、candidate.static_gaps=[]；原始反证数与符合此保守门槛的反证数分列。


## 后续实测与当前版本检查点

第三版空状态 HTTP A/B 均实际调用 19 次 `gpt-6-luna`，分别使用 278042/284709 Token，均全部结算且因 MODEL_BUDGET_EXHAUSTED 停止。两例各归档四份提案，条件候选和合格独立反证均为零；冻结后独立评分的两项控制门槛均未通过。冻结清单分别为 `0a4ab823705e68fd86bfcf70175c39628bcdbbdd44fc98cabea24142a2d4443a`、`c3bce4bc20afb14d106a3d42eaf81e33d4ef3d48e4562f1b572e62cce2957271`。

第四版目录为 `static-citation-contract-20261126`，协议 `STATIC_CONDITIONAL_V6`。正式 wire schema 采用可解析的 JSON Schema 局部定义；传输层仅将完整/部分候选送交专用消费器，完整内容仍由消费器严格验证并归档。S/Q/D/R 短引用绑定同一次实际请求，模型材料视图使用短引用，宿主保留可逆映射及完整证据 ID；未知、损坏或跨请求引用不猜测修复。独立复核与分类也使用同一引用机制。生成提示明确按照源码相容的显式条件评估局部链，环境实际成立与否保留为条件，局部缺口仍不可假定。

第四版诊断01：A 一次真实请求、20754 Token；B 零请求。两例均因提示超限而未完成，完整保存。诊断02：A 两次真实请求、43831 Token；B 两次、42831 Token。A 的逐段提案只剩 SDK 引文格式问题；B 返回反证、unresolved_critical=[]，但同一原始 gap_index=0 被重复四次，资格核对拒绝将其计为通过。诊断均明确为冻结对象的工程检查，不能替代空状态检测结果。

SDK 引文问题实测为前导缩进差异和引用已交付的绝对行号前缀，不是内部 Java 文本差异。当前只在 V6 的已验证依赖源码材料中识别这些展示格式；行号、内部字符、源码/归档哈希、SDK 版本和材料交付范围保持校验。错误行号或内部内容改动仍拒绝。

独立复核现在接收原始 candidate.static_gaps 的明确目标表，每个原始索引只能有一个综合消解；格式错误最多一次定向更正。支持与反证都必须通过源绑定消解、全部条件/段检查、有效防护判定及 unresolved_critical=[]。反证标签本身不再生成合格反证。原问题、原响应、无绑定断言及旧 native 缺口保持归档，旧 gap 状态不更改。

当前源码清单 SHA256 为 `bd0118f7f183e71f66ec13f31a2d5bdd597e82035cacd31f72ce104be739270b`，424 文件。专项回归 427 passed；最终完整回归 complete03 正在运行。先前不同代码已分别实测 974/975 项完整回归通过，其证据不替代当前版本验收。当前正在对诊断02的原样真实提案重新调用独立复核，不重新生成提案，也不导入历史请求账本；该阶段仍是诊断。

诊断03之前，本次验证累计 122 次请求、1791948 已报告 Token；连同历史账本为 506 次、6908231 Token。旧六笔未结算与 141025 Token 预算占用仍单列。本轮后续空状态检测会从同例 28 请求、300000 Token、1200 秒中扣除全部诊断的已用请求、已报告 Token 和活动时间，避免重复使用整额预算。

两个公开开发样本仅完成源码、数据库和各16份生产者收据核对，未开始模型检测。额外留出只做了120个源码树的标签无关盘点，11个符合预先声明的工程规模条件；尚未选择最终样本、确认历史曝光或建立检测产物。这些准备均为零模型请求。


## 空状态失败与 V7 续验

上一版本空状态 A/B 均已冻结并独立评分，仍未通过。A 本次新增10请求、156971 Token，stop=INSUFFICIENT_TIME_FOR_STAGE；复核请求实际返回 finish_reason=length、正文为空、reasoning_tokens=8192，费用已结算。B 新增15请求、220752 Token，stop=MODEL_BUDGET_EXHAUSTED；缺失 counterevidence 条款及引文差异使提案未进入合格复核。两例合格候选、反证均为零。诊断中的一条条件候选与反证没有替代空状态结果。

计入该版本全部诊断，A 合计15请求、258832 Token，B 合计18请求、283393 Token，分别在28/300000/1200的原有单例预算内。先前独立运行版本的成本全部保留，不能只报最后一次。当前累计534物理请求、7343040已报告Token；历史6笔未结算及141025 Token占用仍单列。

当前独立运行根为 `static-line-reference-20261126`，代码协议 `STATIC_CONDITIONAL_V7`，424文件清单 SHA256 为 `6be451056a00c957e7adbd228c48aa5787c5dfc90c4ca209497e47ecf5f25690`。本版改用显式行号引用作为合法提交形态，由宿主从当前已交付的源码行恢复精确引文；没有模糊匹配或补造源码。独立复核使用明确的low推理配置，保留8192输出上限；只有已结算且没有最终答案的推理耗尽响应可获得最多一次新复核，未知费用响应不重试。counterevidence 被明确为有界的检查记录，而非必须存在相反事实；仅缺此检查且其他结构完整的提案有一次定向补全机会。

V7 专项434 passed（含行引用、复核配置、已结算/未知费用重试边界及补全调度）；完整回归尚在运行。准备完成的 HTTP A/B attempt01 尚未调用模型。上一版本所有代码、原始响应、冻结清单和失败评分保留。下一步是完成本版全回归后，用指定gpt-6-luna从空状态重跑并冻结评分，仍不部署或执行目标Java。


V7 完整回归 complete01 已测得 988 passed，518.94 秒，无失败、跳过或排除；424 文件源码哈希全部复核一致。OFFLINE_GATE、JUnit、逐项结果已保存于 reports/full-static-validation-20261126/root5-offline。HTTP A/B attempt01 已从空状态启动，模型 gpt-6-luna，独立根 static-line-reference-20261126，每例预算保持28请求/300000 Token/1200秒。运行尚未冻结和评分，不能计为通过。


V7 空状态检测的中间态发现 A/B 完整提案通过结构校验后，复核帧因16000 Token限制未发出请求。对B实际提案的零请求只读复现确认：原帧 ContextSplit；只把与已交付源码整行完全一致的锚点编码为可逆line_ref后，canonical候选逐字往返一致，全部源码、SDK、关系、问题保留，实际wire估算15881 Token、可准入。此项只是工程复现，不是独立复核或检测通过。独立修复根 static-review-compaction-20261126，424文件代码清单 db5011483c597876a9d1932b4f4e05e4bb2f3dd6078545a424841fc6be49cd16；正在跑专项回归。原运行目录代码不变、继续归档，暂未评分。


V7 空状态 HTTP A/B 已全部冻结、核验并独立评分，均未通过。A20请求/290675 Token/916.573秒，MODEL_BUDGET_EXHAUSTED；B16请求/263595 Token/1030.642秒，INSUFFICIENT_TIME_FOR_STAGE。全部已结算，无新增占用；分别6/3份提案，均无合格候选和独立反证。两例有通过宿主校验的提案，但复核未发出，protocol-errors记录16000 Token限制。冻结SHA分别173f1b5fc9da5f7cfd1d2fd98d2a33000c8555a3580ce7e58e27ebfa09c182bd、b71d1a5773df9603e53b7e85ca3711e2aa4d049888a056c9f5465f05f466185f；标签仅在两例冻结核验后由独立评分读取。本次验证累计186次/2781027已报告Token；连历史570次/7897310 Token，旧6笔未结算和141025 Token占用保持单列。新修复专项436 passed，完整回归正在运行。对A冻结提案的零请求实际wire复现为15795 Token、精确候选往返不变且可准入；仍不能当成真实复核或检测通过。


复核压缩修复版已完成436项专项与990项完整回归（523.22秒），无失败/跳过/排除；424文件代码全部哈希一致。全部材料和canonical提案精确往返，SDK展示前缀或部分表达式不做近似修复。OFFLINE_GATE和完整证据已保存于root6-offline。模型gpt-6-luna的HTTP A/B attempt01已从空状态启动；每例仍28请求/300000 Token/1200秒，未导入历史检测对象或账本。结果待冻结与独立评分，120例全量主实验尚未启动。


复核压缩版本轮A第8次实际请求已进入invariant_review，实际wire15945 Token、low推理配置；返回非空JSON，verdict=SUPPORTED_CONDITIONAL、unresolved_critical=[]。但evidence_refs未覆盖提案所有引用，被既有完整性规则拒绝；原始响应与审计保留。这只确认准入和空正文阻塞推进，不能计为合格候选或通过。当前检测仍在继续，尚未冻结/评分。


复核压缩版B第15次实际请求已进入invariant_review，返回REFUTED_WITH_EVIDENCE与unresolved_critical=[]，但源码witness同时提交line_ref和line=<源码文本>，违反正式引用形态，被拒绝；不计为合格反证。新独立根static-review-submission-20261126（424文件，b5183d0d88ca6712bff6a370b3e23111a36cf747178ee5a382f8880160da5721）明确复核必查证据/条件/段清单，确定性漏项最多一次返回同一复核角色，不改写候选、不放宽完整性。专项440 passed；完整回归正在运行。对实际A帧的零请求probe确认首轮15834 Token、带漏项反馈15928，均可准入；不将probe当模型复核。


复核压缩版已全部冻结与独立评分：A18请求/287230 Token/917.355秒，B18请求/286359 Token/978.311秒，均MODEL_BUDGET_EXHAUSTED且0合格候选/反证/完整应用论证。冻结SHA分别ccaa18cf618e7a872f791e71bfd60af39b2b67c64eb488c1ed9098870333b765、e3246084c6fb47f6409ead8044b9402206e3629a24a42e4bb3af950231f68e2d。独立账本核验全部结算、无占用，冻结文件356/300项完整。模型确实返回了支持/反驳正文，但各自缺完整引用或合法行引用形态，不能放行。本次验证闭合运行累计222请求/3354616 Token；连历史606请求/8470899 Token，旧6笔未结算及141025占用仍单列。

新根static-review-validation-20261126（424文件，01d5915f72859d84aa393dff9106f6985e77fb0a7ed336b2d840dc44639427c1）把已收到正文的解码/schema错误纳入同一最多两次复核循环：先保存原响应，再反馈给模型重新提交，不丢弃字段、不本地补证据。第二次仍错误则拒绝，未知费用不重试。此前只覆盖引用/条件/段漏项的中间根static-review-submission-20261126保持完整回归运行，零模型请求；最新根专项回归正在跑。


中间复核提交版已实际测得994 passed（537.32秒），保持零模型调用；该结果不替代最新代码验收。最新复核校验反馈版专项444 passed（36.67秒），完整回归complete01正在运行，期望998项。对两份已冻结实际提案的零请求复现：A首轮15834/纠正15928 Token，B15541/15639，全部准入且canonical提案逐字不变。当前两个HTTP控制只准备、尚未付费；当前唯一运行的完整回归session5612。ACTIVE_CHECKPOINT已重写为无陈旧pending字段的当前状态，旧字段归档于ACTIVE_CHECKPOINT-history-before-root8.json。


最新复核校验反馈版完整回归已测得998 passed（533.05秒），无失败/跳过/排除；444项专项通过。424文件哈希全部匹配01d5915f72859d84aa393dff9106f6985e77fb0a7ed336b2d840dc44639427c1，OFFLINE_GATE与完整JUnit/逐项日志/wire复现保存在root8-offline。原有跟踪差异hash未变。gpt-6-luna HTTP A/B attempt01已从空状态启动，当前代码停止修改，结果仍待冻结/独立评分；每例维持28请求/300000 Token/1200秒。


复核校验反馈版A提前停止：12次/173210 Token/454.546秒，ENGINEERING_ERROR=IndexError，已完整冻结。两次实际复核均返回支持结论，但source_witnesses使用裸字符串S1:16等被旧wire拒绝；外层误按生成schema汇报复核错误，未得到任何错误叶子后issues[0]触发二次异常。这是本次新分支未覆盖的外层异常，未按通过处理。B曾返回完整性有效的UNRESOLVED：候选static_gaps=[]，却将全局archive里的两个native producer-bound问题放入critical；此处是论证范围和生产者证据选择的待排查问题，不能当作已消解。

新根static-review-anchors-20261126，424文件清单5176c2e470cbd366e5a93a4d363bb100543132c18b11b8c3736bbac9176c7114：正式声明只在source_witnesses中接受精确S/D:绝对行号字符串，依旧从当次已交付材料恢复整行、拒绝未知/越界/改写；不改变semantic证据要求。异常汇报区分生成与复核、空叶子有保底，复核失败留为UNRESOLVED_INDEPENDENT_REVIEW而非重写生成。专项新增正/负完整消费及两次schema拒绝不崩溃回归，正在验证。当前代码及未结束B运行保持不变。


上一版已闭合冻结评分：A12次/173210 Token，stop=ENGINEERING_ERROR；B19次/291303 Token/931.375秒，stop=MODEL_BUDGET_EXHAUSTED；两例门槛均未通过。冻结SHA A248239c341810098c9181d3fbe60a8468b8366e71f00a2056bc41ee767f90276，Bfcc36542f4c5868bec167b699e7f5a3286bd32d313b18e34a4a1e0914f4ea1a4。全部结算且独立账本/冻结核验通过。本次闭合版本累计253次/3819129 Token；连历史637次/8935412 Token，旧6笔未结算及141025占用单列。

锚点修复版专项02已通过448项（37.53秒）；专项01的447通过/1失败是新增TEST_ONLY用例调用调度时未指定DATA_INTERPRETER能力，原测试已归档，只修夹具字段，不改断言/runtime。当前完整回归期望1002项。零请求只读复现A原始第12次复核：精确源绑定、完整性和条件支持判定均通过，原提案1个static_gap对应有效消解，额外13条无绑定断言只归档，不消解原始全局/native缺口。原响应/提案/冻结均未改；这不是新鲜检测或新模型调用。当前两例实际帧首轮和两种纠正wire均准入，15684至15799 Token。下一步仍须完整回归后从空状态实测。


2026-11-27续验：锚点/外层异常修复版完整1002 passed（514.90秒），无失败/跳过/排除；专项02为448 passed。424个runtime文件和79个外部测试/入口文件哈希均匹配，原有跟踪差异未变。OFFLINE_GATE及完整证据保存在root9-offline。模型gpt-6-luna HTTP A/B attempt01已从空状态启动，session64679/74498；不导入兼容性probe的旧候选或旧账本，每例仍28请求/300000 Token/1200秒，结果待冻结评分。


本轮锚点版实际复核暴露范围混淆：A候选static_gaps=[]，复核承认handler局部链、URI解码和UTF-8非HTML防护均有源码，却以8个原始全局gap-ID继续UNRESOLVED；B也出现合法复核仍沿用原始native-proof要求。根因待检验的具体修复是单列当前条件静态义务与原始完整应用证明档案，而不是删除问题或宣称native证明成立。

新根static-review-scope-20261127，source02清单a1c55ac895ac0818557c94f2ad666b8c33cf3d122c858144ef3bc582c3817e9e（424文件）：原问题及原criticality/status完整放入original_claim_archive，当前义务仍包括全部条款/传播段/条件/候选static_gap。裸archive-ID最多一次要求解释具体局部缺失；真实局部未知依旧UNRESOLVED。专项451 passed（source01为38.37秒，source02为37.41秒），覆盖档案守恒、仍未决与可支持两种结果、真实局部问题不被强迫重判。source01纠正帧超16000的零请求失败已保留且runtime归档；source02合并重复提示，实际首轮/范围纠正/schema纠正A15791/15910/15901，B15783/15908/15889，全部准入，原提案和原问题不变。最新完整回归期望1005项，session88381；该根零模型请求，A/B仅准备中。


锚点版已冻结并独立评分：A20请求/285091 Token/860.039秒，B19请求/289521 Token/763.650秒，均MODEL_BUDGET_EXHAUSTED且无合格候选/反证。冻结SHA分别d96186246693d685a1a3abc5e78eb27a3373fcd5b563edff2b471a1b389f5579、230b0a13d52172d900a4fe3842cff340336dfaa20162356b143306d7f42a9fc2。独立账本与冻结核验通过，全部结算、无新增占用。本次闭合版本累计292请求/4393741 Token；连历史676请求/9510024 Token，旧6笔未结算及141025占用单列。范围修复版仍在完整回归（最近508项通过），尚未调用模型，不将451项专项或零请求wire准入当验收通过。


范围修复source02完整回归1005 passed（515.44秒），无失败/跳过/排除，451项专项通过。424 runtime与79外部测试/入口哈希一致，OFFLINE_GATE及JUnit/逐项结果和前后wire准入证据已存root10-offline。原有跟踪改动不变。gpt-6-luna HTTP A/B attempt01已从空状态开始，session71620/95822，当前运行代码不改；每例维持28请求/300000 Token/1200秒。尚未冻结评分，未宣称检测通过。


范围修复版已冻结评分：A19请求/280690 Token/810.459秒，保留1条经过独立复核的条件静态候选，4步骤/3传播段，原始1个static_gap有源绑定消解、unresolved_critical=[]；重建IRIS路径/方法交集评分P/R/F1=1，HTTP正例路径门槛通过。这不是已确认部署漏洞，也不代表未知样本表现。分类因ContextSplit为CWE_UNCLASSIFIED。B19请求/284145 Token/888.104秒，无合格反证；其有效纠正提案的复核因携带生成格式反馈而超16000，未发出请求。冻结SHA A99c69518f05fc56de16450b250b5bd99bc116e432c480a6838b2bf2ce4f1358e，Bb8d2af68dc4454abfec6fe4abebc501f40cae415882633d457f6ee3156463a86。两例均全部结算，独立冻结/账本核验通过。

本次闭合版本累计330请求/4958576 Token；连历史714请求/10074859 Token，旧6笔未结算和141025占用单列。下一根static-review-frame-20261127（fc2995b21e6503bfbc7f485ee8e1b8c95de81474c1449f79360b52e7c7930998，424文件）只移出非证据的生成叙述/格式反馈，所有先前问题转入原始档案并有完整上下文哈希；复核的源码/查询/SDK/实体/关系一项不丢。分类用精确锚点和当前候选有绑定证明，原始完整复核与额外无绑定断言只读保留，关系别名投影仍指原关系；静态分类可用无损表编码。实际冻结输入零请求probe：A复核15489/纠正15601、分类14839；B复核15676/纠正15800，均准入，原记录/原问题/原材料不变。专项455 passed（35.41秒），完整1009项正在运行（最近538项通过）。

正例已完成的冻结源论证会按协议复用，只追加实际模型分类检查（新版本该阶段上限2请求/40000 Token/240秒，属于当前版本单例28/300000/1200上限内的子预算），不声称重新生成或新鲜检测；旧成本保留，新请求独立记账。负例按新代码空状态重跑。当前两项均仅准备、零新模型请求。


帧修复版完整1009 passed（527.84秒），无失败/跳过/排除，455项专项通过；424 runtime与79测试/入口hash一致，OFFLINE_GATE/完整证据已存root11-offline。正例复用冻结源论证后追加1次gpt-6-luna分类，实际14850 Token/17.295秒，返回CWE-79，仍明确保留部署、调用者、消费者及外层防护条件，不声称执行/利用。该检查新生成0、新独立复核0，不计新鲜检测，原候选仍为1条。分类独立冻结SHA03d890b9e4d705d48c5885ceeb833b050debeb52c448dadeea34567f652fe0f7；快照一致，费用全结算无占用。通用主工作流auditor返回FAIL（缺主流程终态文件，因为此检查仅分类而未调用主run），该结果原样保留；正进行分类阶段专用审计，不能将其记为新主流程通过。负例已从空状态启动，session87933，尚未冻结评分。


帧修复版已闭合：负例B20次真实请求、290724 Token、909.451秒，MODEL_BUDGET_EXHAUSTED，0合格防护反证。363个冻结文件和独立账本核验PASS，全部结算无占用，冻结SHA4ef2f60ecdab6fc9d89349a5c36ffd552617a6d71d07357b1be94d4c79dd8e98；冻结后独立评分门槛False。A的分类阶段专用审计PASS，核对原源论证血缘、当前源绑定、原样提案/复核、实际1次CWE-79响应及14850 Token；通用主工作流audit的缺终态FAIL原样保留，不把仅分类检查称为主流程或新鲜检测通过。累计本次351次/5264150已报告Token，连历史735次/10380433 Token；旧6笔未结算与141025占用单列。

独立新根static-generation-repair-20261127只把生成纠正的系统提示改为简洁专用提示，预准入与真实调用用同一提示，首轮生成/所有材料/schema/源绑定/独立复核不变。424文件清单07bee43e4d2ae1358e144d4eb85d5b906e5491567698ca186d92632f78fe9382，专项457 passed（36.66秒），完整1011项正在运行。冻结首稿上下文加原样计划纠正反馈的零请求复现：旧提示ContextSplit，新提示15497 Token准入，原问题、源码、schema、父冻结不变；由于失败上下文未落盘，不宣称重建帧逐字等于原失败帧。B准备01在请求前因复制SDK目录的catalog保留旧绝对路径失败，0模型请求，原复制目录已归档；重新在独立根静态生成同版本分析JDK材料后B02准备成功。模型调用仍待完整回归/gate。正例完整源论证与真实分类复用，不重复计新候选或新检测成本。


生成纠正提示修复版完整1011 passed（527.40秒），无失败/跳过/排除，专项457 passed。424 runtime及79测试/入口hash一致，OFFLINE_GATE、JUnit、逐项结果和零请求纠正帧probe均保存root12-offline。gpt-6-luna负例B02已从空状态启动（session70566），不导入旧检测对象/账本；每例维持28请求/300000 Token/1200秒。正例冻结源论证及真实分类复用、不重计候选。当前源码停止修改，模型结果待冻结/独立评分。


生成纠正版B02已闭合：5次/85567 Token/286.016秒，OUTPUT_INCOMPLETE，0候选/反证，冻结SHA2fce886f33b50a6ab3ec7900c60ed08d01a99e27535b63cdddca1980c609a1a5。127冻结文件与独立账本核验PASS，全部结算无占用，冻结后独立评分False。实际第5次纠正请求已发出，交付证据/问题/schema与第4次相同；返回finish_reason=stop完整JSON，但顶层reason为7字符（规范至少8）且witness多出role字段。传输层先检查reason直接停止，消费者没有机会原样归档并给出完整错误反馈；不是上下文或预算耗尽。累计本次356次/5349717 Token，连历史740次/10466000 Token，历史6笔未结算及141025占用单列。

新根static-contract-handoff-20261127，424文件清单68f98c9be4e5f51450e33310e9c1dcd458b42f73ee9a27953e840d060a6e51b3：只将静态investigate的已解析JSON对象交给既有专用消费者；完整schema、原样错误归档、独立复核和最多一次纠正任务保持不变，其余角色及provider/JSON/envelope/费用守卫不变。新增handoff收据不代表语义通过，提示补明reason至少8字符。专项465 passed（40.16秒），包含6类root错误和有效/无效两次纠正调度；完整1019项正在跑。原始第5次实际对象零请求回放：严格消费者拒绝且原样保留，反馈覆盖witness role与/reason错误，0候选；父冻结、源码、原问题不变。probe01错用首轮提示超限，probe02误假定主错误必为reason但前面还有nested witness错误，均保留，probe03检查全部错误后PASS；这三者都0真实请求。旧纠正输入wire准入15508 Token。B01仅准备，未调用模型。


契约分流修复版完整1019 passed（524.41秒），无失败/跳过/排除，专项465 passed。424 runtime/79测试与入口hash一致；gate/JUnit/逐项结果/原始对象拒绝回放/A旧证明当前宿主重核全部保存root13-offline。A原条件候选仍1条，当前重核无新请求或新候选；源候选原有STATIC_GAPS_OPEN由原独立复核的绑定消解覆盖，不称原始全局缺口已解决。gpt-6-luna B01已从空状态启动，session36132；当前代码不再修改，每例28请求/300000 Token/1200秒，待冻结/审计/独立评分，不将运行中成本当零。


同一契约分流任务的代码审查补充发现：传输层允许归档完整JSON对象后，旧completed会先遍历truthy的错误candidate/flow_segments，再清空schema错误反馈的派生步骤，可能导致二次异常。当前真实B仍在只读不变的root13运行，未观察到该分支故障，不将潜在问题称已测得失败。独立root14 static-correction-feedback-shape-20261127（ca3d045d11e9d3033e065eb3b40374b29734b9e93a8a34def0506c95640e5692）只让schema错误的反馈构建不再遍历畸形容器，原始提案/完整错误/哈希仍保留；一次纠正与独立复核上限不变。5项真实调度测试覆盖非空候选list/string、steps字符串、segments对象及成员字符串；专项470 passed（41.78秒），完整1024项正在跑（session49117）。当前源A原样证明/分类再核、实际坏对象严格拒绝回放、15508 Token纠正准入均PASS且0模型请求。root14未发付费请求；root13真实B仍单独记账，不把root13模型结果宣称为root14新鲜检测。


root13真实B的第7次首稿schema仅报candidate.claim类型，第8次真实纠正稿混入witness的line_ref/method_id/role额外字段，仍严格拒绝；新的transport分流没有提前中止，继续普通调度，尚未有合格反证。由实际模型提示检查确认，原line_reference_contract同时并列近似的witness对象与step对象，初轮对root claim缺少显式类型。下一独立根static-generation-shape-guide-20261127（dabc805a1399a43491f6fb2075d5322b7ffdc413954c20b96b0a34af0be5a091）仅明确候选claim字符串/段claim对象、witness偏好裸行引用字符串与step对象、witness禁method_id/role，并用无事实/无证据的类型guide替代相似对象示例；规范schema及严格绑定/拒绝规则保持不变，不改写原响应。文本与偏好调整不新增镜像测试，当前470项专项通过（42.26秒），完整1024项正在运行session43834。实际旧输入加新无证据guide的纠正准入15602 Token，所有源材料/原问题/schema/父冻结不变；不是原失败帧逐字复现或模型成功。实际坏对象仍严格拒绝，A原完成证明重核通过，全为0真实请求。root14只跑离线检查，不发付费请求，旧B根13继续只读原代码运行。


root13 B已闭合：18真实请求/276609 Token/808.226秒，MODEL_BUDGET_EXHAUSTED，无合格反证或候选。首稿candidate.claim对象类型、纠正稿witness混入step字段均严格拒绝；代码已不再在root reason错误处提前终止。第18次才得到通过宿主校验、STATIC_GAPS_OPEN待独立复核的提案，剩余23391 Token不足以准入当前固定复核reservation；未发送复核，不把它计为完整论证或防护证明。冻结SHA98d52df13c0c7ddc9b7c5ff5fc0dc13acf6a89561bf1f6469c27b2d0e99c89a4；329冻结文件/账本独立核验PASS，全部结算无占用，冻结后独立评分False。累计本次374次/5626326 Token，连历史758次/10742609 Token；旧6笔未结算与141025占用单列。

中间root14完整1024 passed（535.16秒）、专项470 passed（41.78秒）、gate和全部hash一致，0付费请求，完整证据root14-offline；该结果不替代当前root15提示改动后的完整测试。root15最近510项通过、无失败，仍待完整结果，不宣称其新提示被真实模型验证。


root15新提示版完整1024 passed（536.31秒），无失败/跳过/排除，专项470 passed（42.26秒），424 runtime/79外部测试及入口hash一致。gate/JUnit/逐项结果、15602 Token零请求准入、坏对象仍严格拒绝回放、A完成论证当前重核、源码AST范围审计已全部保存root15-offline。AST审计确认原有全部函数除context仅替换非证据guide的赋值外均不变，schema/所有校验/其余423文件不变；本次不宣称提示已由模型验证。gpt-6-luna B01已从空状态启动session48621，每例28/300000/1200，当前代码不改，A复用无新请求。原有18项tracked改动diff hash保持93c842e7c5e697e127c6eaccfc830e1dcb0b03dc4fd55659916f1ccdf56e46a0。


root15 B已闭合：19次/282684 Token/673.405秒，MODEL_BUDGET_EXHAUSTED，无合格反证/候选。第4次首稿已通过结构及全部宿主源绑定检查，进入两次真实独立复核，未停在原子或格式提交。第5次复核认可HTML文本节点条件下的实际编码防护，critical=[]，但用SUPPORTED_CONDITIONAL来支持安全措辞的生成句，并漏reviewed_condition_ids中的analysis-api-contracts；宿主要求的是对不安全替代情形的REFUTED判词。第6次泛化反馈没有列缺失ID/判词差异，且回显了10个无绑定previous_indices，复核转而要求实际消费者/部署运行时已观测，并将这些条件写成critical对象而非字符串，故拒绝。冻结fb53dc15fa47141cb9c33229e24ca23fb7a3ee2685954f416276cdbe8778d5d5；334文件/账本独立核验PASS，全结算无占用，冻结后评分False。本次累计393次/5909010 Token，连历史777次/11025293 Token；旧6笔未结算及141025占用单列。

独立root16 static-review-decision-contract-20261127明确复核对象为给定条件下的源局部不安全替代情形，区分支持安全措辞与反驳unsafe alternative；增加VERDICT_GUARD_MISMATCH一次纠正、准确缺失ID差异、schema JSON指针/类型反馈，原始所有数据不改。无绑定断言只在反馈中计数/hash，不回显为必审gap索引，raw复核/原问题全文仍保留。规范schema、事实/证据/原始未知和完整性规则未放宽，实际局部未知仍UNRESOLVED，最多两次复核不变。source01零请求wire15692/15995偏紧，runtime原样归档runtime-source01.zip，0测试/0模型；source02只缩短重复非证据提示，清单b56dac63bd9619665f99ac279bc894592a5f06874c919c20db52f0d593e75400（424文件）。实际已冻结root15首稿的零请求复核首轮15663/纠正15902均准入，准确给出缺analysis-api-contracts与判词差异，源材料/原问题/候选/父冻结均不变；不把模拟当真实复核。

root16专项474 passed（38.72秒），pytest退出0。SSH返回连接重置退出1，已从服务器完整JUnit/退出文件/log及无残留进程恢复确认，没有重跑或冒充通过；完整1028项正在运行session21106，SSH增加keepalive。准备的后续模型启动工具会将有界实验进程的console/PID收据保存在冻结输出之外，避免SSH中断或冻结后stdout写入导致产物变化；尚未启动模型，不是目标Java部署。A原源证明及CWE-79分类继续只读重核复用。


root16 source02完整1028 passed（518.14秒），无失败/跳过/排除，474项专项通过。424 runtime/79测试与入口hash全部一致，gate/JUnit/逐项记录/实帧准入/原始坏对象拒绝/A原证明重核/源码AST审计/SSH恢复收据已存root16-offline。AST审计确认相对root15只有review_existing原有函数及新增两个输入/反馈helper发生变化，生成、schema、证据校验、accept/consume函数保持不变；不是改变接受标准。gpt-6-luna B01已从空状态启动，PID3654802，launch/console位于冻结目录之外，每例28请求/300000 Token/1200秒。进程独立于SSH存活以保存有界实验结果，当前代码不再改动。仍待实际复核和冻结评分，不预报通过。


root16 B已闭合：19次/273975 Token/857.124秒，MODEL_BUDGET_EXHAUSTED，0合格反证/候选，全结算无占用。第8次实际复核已正确按给定HTML文本条件返回REFUTED_WITH_EVIDENCE、全部4条件ID、critical=[]，表明条件与判词口径有实际进展；但另添未声明condition_review/segment_reviews并在其source_witnesses填源码文本。旧实现先递归解析未知字段，尚未校验原始schema就抛Invalid declared source line reference，反馈无指针。第9次仍填alias:源码而非alias:绝对行号，并重新把外部观测未知放入critical，故未过。冻结288e2bfb9d165b2c0feb58ce672c278c8372718cf954c1d7ad34fbffbdf91f33，340文件/账本独立核验PASS，冻结后评分False。累计本次412次/6182985 Token，连历史796次/11299268 Token；历史6笔未结算及141025占用单列。

新独立root17 static-review-wire-submission-20261127先校验原始review response_contract，再解码引用，再进行原有canonical schema与完整性校验。附已交付候选行的真实引用ID索引、允许root字段列表，其他已交付行仍可供反证补查；索引不是证据或判断，不修改/补写模型回复。schema反馈揭示anyOf中的具体pattern位置，初始及纠正任务显式列当前必需gap索引。规范/证据/accept/consume/生成函数AST不变，严格拒绝没有放宽。source01零模型/零测试的旧wire15708/15940已留档；source02清单6bd30472bebe2e144e03e49896914f660ab2fbc605838eae285cb514ce8c7461。root16实际冻结首稿的新复核首轮15469/纠正15637准入，准确指出根部额外字段；源事实、问题、候选及父冻结不变。旧root15条件/判词实帧15725/15946也准入。全部零API。

root17专项01为478 pass/2 fail（43.10秒）：两个旧断言要求解码器ValueError不能覆盖锚点，新流程按预期在原始schema提前拒绝。旧测试源完整归档，仅更新为具体ValidationError anyOf及原字段路径，保留两次拒绝、原响应不改、无无效导出等断言；runtime不变。专项02已480 passed（43.39秒），包括额外字段内非法文本拒绝顺序、4类非法行引用精确反馈、索引仅含已交付行。完整1034项正在运行session72051；B01已准备，当前0付费请求。


root17 source02完整1034 passed（544.27秒），无失败/跳过/排除，专项02为480 passed（43.39秒）。424 runtime/79测试与入口hash一致，原始schema先校验且canonical完整性/接受/生成函数保持不变；gate/JUnit/逐项结果/两种实际冻结帧准入/实际坏对象严格拒绝/A原证明重核/AST审计/旧异常断言归档已存root17-offline。gpt-6-luna B01已空状态启动PID992104，每例28/300000/1200；代码不改，console/PID独立于SSH且位于冻结目录之外。不将wire模拟或已通过单测当独立复核通过，模型结果仍待冻结/评分。原有18项tracked diff hash仍93c842e7c5e697e127c6eaccfc830e1dcb0b03dc4fd55659916f1ccdf56e46a0。


root17 B已闭合：18次/284377 Token/839.548秒，MODEL_BUDGET_EXHAUSTED，0合格反证/候选，327冻结文件和独立账本核验PASS，全结算无占用，冻结后评分False。冻结56ba7a876f2b7437557ce38448bee5b7138fa2ab81f0d41f50aeee0f93d36746。首稿R8放入evidence_refs，旧correctable分类没将其排入一次格式纠正；后续首稿candidate多supplemental_scope_conditions已按既有schema反馈修正到有效提案。第9次真实复核已REFUTED_WITH_EVIDENCE/critical=[]且源判断正确、行引用也改成ID，但protection混合完整子句与简写reason，transport仍对复核根结构提前验证，故专用raw消费者未拿到响应，无纠正机会；原始响应及known usage仍保留。累计本次430次/6467362 Token，连历史814次/11583645 Token；旧6笔未结算及141025占用单列。

root18 static-submission-validation-owner-20261127（5f9ea99159f600cd482f2a758c82720aff53caa629826dd52df3cb7ff99f80dd）把静态GEN和REVIEW都交给各自严格完整schema消费者；transport保留JSON对象/envelope/model/finish/usage守卫，其余角色原校验不变。生成wire仅禁止已本来非法的R关系句柄作证据，触发现有一次schema纠正而不猜R到Q映射。复核schema反馈一次列最多6类独立约束，数组重复错误按计数合并，给出root额外字段和protection混用两个路径；原响应/事实/所有未知未改、canonical接受/消费函数不变、最多2复核不变。新增9项测试（namespace纠正3、GEN/REL namespace1、复核根错误走真实transport4、其他角色保持拒绝1）已489 passed（46.21秒）；当前完整1043项session59209。

root17实际transport拒收的JSON在root18消费者的零API回放：复核15347/纠正15592均准入，同时反馈根部和/protection；不是将旧响应当新合格复核。probe01沿用旧样本segment_reviews断言，而当前root17只有condition_review，源脚本及目录保留；probe02改为实际字段后通过，runtime未改。更早root16实帧15500/15702、root15条件/判词帧15744/15980也准入。GEN新wire+非证据guide准入15679；输出协议元数据刻意变严，源事实/问题/父冻结不变。实际旧坏对象依旧严格拒绝，A原完成证明重核通过。B01仅准备，当前0API。


Root18 source01 completed full offline regression: 1043 passed, zero failed/skipped/deselected, pytest 545.12s (JUnit 545.058s). Focused 489 passed/46.21s. OFFLINE_GATE sealed after all runtime/test hashes and zero-paid-request source-preserving probes passed. B01 gpt-6-luna launched once as PID 2510574 under unchanged caps 28 requests/300000 tokens/1200s/128 tools; launch receipt and console remain outside frozen case directory. No detection claim while model is running. Local evidence: reports/full-static-validation-20261126/root18-offline.


Root18 B01 CLOSED and independently scored after freeze: 18 actual gpt-6-luna requests, 278170 reported tokens, 700.447964s; all usage settled, zero holds. Stop MODEL_BUDGET_EXHAUSTED / CLOSED_BOUNDED_PARTIAL; global exploration not complete. Freeze SHA256 b06b18c47541de6db0d480d403f07e01fca92acbafed88fe875af8b08232bc00; independent audit PASS for all316 frozen files. Two proposals retained for audit: first reached two strict raw-review validation attempts but remained invalid (extra condition_review, then hybrid protection plus runtime questions); unchanged. Second proposal static-conditional-c083cb9c9a1aded39bfb3a31fd16cfe0 from request011-investigate received real request012-invariant_review REFUTED_WITH_EVIDENCE, integrity=true, critical=[], original static_gaps=[], and independent source/graph/request bindings recheck PASS. Negative control gate PASSED: zero retained alerts AND one qualified applied-guard refutation, not zero output alone. No dynamic execution or deployed vulnerability claim. A prior frozen positive still validates on current host (not fresh generation); A source1 + separate classified CWE79, B current qualified guard1. Native complete_arguments stays0. Public/extra-heldout/cross-CWE/main120 remain incomplete. Closed task totals448 requests/6745532tokens; including historical832/11861815tokens; original6 unsettled/141025held remain separately historical. Saved root18-offline and root18-frozen-results.


Current public P1 diagnostic on unchanged root18 runtime completed: 11 actual gpt-6-luna requests,178422reported tokens,1041.265290s,stop INSUFFICIENT_TIME_FOR_STAGE. Three partial proposals, zero qualified candidates/refutations, zero complete application arguments. All usage settled, no holds. Freeze28ae3046b28cae1842051b9259953f6b73ba3885482bcf9fdafbaeb97173f88e; independent652-file accounting/artifact audit PASS. Independent curator opened metadata only after freeze/source verification and exactly matched detector source hash faf19c57af69682333b93b9b87ccf5fc0297d6b05e51eb223075956b47fbd9fe to the labelled buggy commit git archive and one benchmark project row. Both label rows included. Independent frozen all-retained method-intersection P/R/F1=0/0/0; this is a measured diagnostic miss, not a passed public stage. Scorer is reconstructed IRIS/tree-sitter, not exact author evaluator. P1 was already PUBLIC_DEVELOPMENT_DIAGNOSTIC_NOT_UNSEEN_HOLDOUT; no labels, patches or fix positions were given to detector, and no post-scoring model requests were made.

P1 original proposals expose concrete gaps: two package-check paths lack version-bound FilenameUtils.removeExtension material (POM property resolves Commons IO2.7, and exact local2.7 binary/sources are absent); a third configured-replacement path lacks AllowListProperties, formatToString and the alternative implementation windows. One proposal also carries runtime/caller questions in static_gaps, which remains a prompt/consumer-scope issue. These gaps explain rejection of these proposals, not the whole benchmark miss: coverage and scheduling require separate source-bound diagnosis. ps observed process elapsed17:26 and CPU9:50 before closure; this is only a CPU observation, not a function profile. New helper files launch_public_control.py,curate_public_labels_after_freeze.py,audit_extended_exposure.py are process/scoring/operator helpers; original424 runtime and79 test hashes stay unchanged.

Additional holdout readiness audit only: old neutral inventory120trees/11eligible unchanged; recognized binding1347, two eligible exact known-hash matches; extended26related experiment roots/7050recognized files/32941records, no parse errors in extended scan, still only2known hash-matched eligible. Earlier45 malformed binding fixtures were all test tmp paths. Hashless source windows and additional logging layouts remain unaudited; no final unseen selection/model run is claimed. No ground truth or patches read in exposure audits. Operator artifacts in root18-public-readiness, frozen public receipts and score in root18-public-frozen-results. No live model process remains.

Closed validation totals459physical requests/6923954reported tokens; including original history843/12040237. Historical6unsettled and141025held remain separate; all new closed runs settled with no new holds. HTTP controls passed only conditional-static scope (A reused validated frozen proof, B fresh effective guard); public P1 did not pass, P2/extraheldout/cross-CWE/main120 not run. Therefore overall layered validation is NOT PASSED. Next permitted bounded engineering task: offline trace/profile of P1 missing materials and scheduling using frozen raw frames, followed by generic source/dependency material delivery correction, regression and real-model validation before expanding.


Root19 bounded material-delivery repair: isolated static-material-delivery-20261127, current source05 runtime426 manifest84a35f94ab6cbf47e3885e716961d14a93cbc47e47a4006470b4657a42f55aa0. No new model calls yet. Source1/2/3/4 focused regressions500/503/504/505 passed; source05 current513 passed46.85s. Added generic declared Maven source contracts with property-resolved exact project declarations and published checksum + SHA256 binding, per-artifact fair catalogue selection under existing32total/8Maven entries, and unresolved owner/arity lookup explicitly distinct from resolved dispatch. Five declared source archives fetched on Windows and transferred after lab prefetch timed out; incomplete remote helper stopped, transport-recovery receipt preserved, not a completed fetch or safety block. Project/source/query hashes remain unchanged, all16cached producers verified; no target Java execution.

Internal helper delivery now traverses actual CALL/FIELD source dependencies, reads complete AST declarations rather than point metadata, and deduplicates identical source ranges without inventing flow edges. Up to8source windows/240lines and9complete contracts/240lines; omitted material is recorded. Only genuinely new material queues one material follow-up; no new material records exhausted status without paid retry; terminal context/budget failures remain explicitly incomplete and never close semantic gaps. Maven materials additionally require coordinate/version/POM/source-binding attestation at exact quote consumption. Oversized material frames archive routing/storage metadata, retain every source/contract line and all question text, use concise generation instructions and V7 literal line handles; all qualification/evidence checks and16k/28requests/300ktokens/1200s budgets remain.

Actual frozen P1 frame replay: first fixture lacked SourceStore and failed before delivery (preserved); probe02 actually delivered helpers+CommonsIO2.7 but helper frame19476tokens failed16k admission. Source05 probe03 PASS with required formatToString/getAllowList/getSafeCharReplacement and CommonsIO2.7 removeExtension delivered, source/query facts and all original questions unchanged, old parent freeze unchanged. Three admitted frames15439/15556/15556tokens, zero physical model requests. Current-host reused frozen A positive and root18B guard both revalidated without new calls or new candidates.

Full source05 attempt01 failed collection because http_checkpoint.py was omitted from support package. Attempt02 exposed dynamic resume_assessment.py omission, then the exact complete02 test job Python/bwrap processes were stopped for packaging recovery; partial results and failure preserved, no full pass claimed. All local top-level helper scripts plus independent reporting tree are now packaged/bound; original89test/harness file contents unchanged, current168manifest ffdf67ad30b5ecaba8bdb9e62b29fffdf3bd5da61335dc4d670279b173d10856. Original source05 CRLF test-manifest byte hash47deb9e69e99e9bef6977025e25b6afa480e543f59e106adceb92158fb755ab2 is separately audited against tar (an earlier normalized JSON snapshot hash was distinguished). Full complete03 expected1067 is RUNNING. P1attempts01/02/03 are preparation-only0calls; fresh source05attempt04 prepared and awaits passing offline gate before model. Current closed model totals unchanged459/6923954 (with history843/12040237); original6unsettled/141025held remain historical only.


Root19 source05 current full complete04 PASSED1067, zero failures/errors/skips/deselections, pytest559.18s/JUnit559.108s. Prior complete03 completed1001passed+66setup errors164.38s, all due missing identical native trust fixture; exact read-only NATIVE_EVIDENCE_TRUST.json copy d1337c2449402d0834651f3bacf6961475757d2d8e116fff630abeb3dab8199c restored and bound. Current169external script/test/fixture manifest0cff8af225b259726c5d46f7a5adae8790904485179e5a24e5a824049014b944. No runtime or test implementation changed during support/input recovery. OFFLINE_GATE sealed with current code/complete/focus/material replay/reusedA+B/5published source-archive hashes. CommonsIO normalize(1) is available164..206 and removeExtension1099..1127; JDKFile.getCanonicalPath also available. Fair catalogue omitted some other documented encoder APIs under shared cap, explicitly recorded; no claim every library API is covered.

After gate, exactly one fresh public P1attempt04 gpt-6-luna main run launched detached PID812501, unchanged28requests/300000tokens/1200s/128tools. Earlier root19attempts01/02/03 are preparation-only0calls; original root18P1cost preserved separately. Launch receipt MODEL_LAUNCH_P104.json, outside-freeze console driver-console-p1-04.log. Detailed current progress in ACTIVE_CHECKPOINT and monitor-root19.py; local offline receipts root19-offline. Running paid cost must be added on closure, not treated as zero.


Root19 P1attempt04 CLOSED_BOUNDED_PARTIAL/INSUFFICIENT_TIME_FOR_STAGE after10 physical requests/150837reported tokens/1091.275729s; all10settled,0holds. Zero proposals, candidates, refutations and complete application arguments. Freeze68cbf295a2f2d21b86ea79673c92dcc4d1ea0572113d4e79c6105dac348f8a9a, independent audit661files PASS; runtime/test/materials/source bindings unchanged PASS; separate post-freeze score precision/recall/F1 all0. This is a failed public-development diagnostic, not unseen validation. Frozen receipts exported root19-frozen-results. Closed totals469/7074791; including history853/12191074, original historical6unsettled/141025held separate. No current paid process.

Root20 isolated static-property-material-focus-20261127 corrects the actual Root19 static task (not just historical proposal frames): prior unreferenced delivered_sources displaced invariant/property source and transitive fields; static task hit16000token bound before its API call, so no proposal/follow-up was possible. Source01 selects actual invariant/hypothesis refs before behavior and actual dependencies, allows10project windows under unchanged240line cap, follows FIELD dependencies in new-material follow-up, and avoids semantic duplicate source aliases. Source01focused516/48.08s PASS, but exact frozen-task replay still failed:16160tokens factored prompt. Source02archives redundant query routing with hash binding while preserving actual normalized relations, native identity and explicit raw-row coverage limitations; focused517/48.51s PASS, actual replay03still context limit. Failures preserved; no real requests. Source03 also avoids duplicating literal source directories already represented by complete source_windows and exact method/line handle groups. Source03focused/replay pending; source/test manifest83bebccf05118f50039e7db26224b01085c1f3f0f4949709a497e3b0bb236976/fe1dbc7d31b0d127fd0cb96da6151a9dfd09dc53e4209e49c05ffb83dafbe4ce,426runtime/171external files. Frozen A positive and B guard proof revalidated on source03 without calls; initial B checker wrong archive path/verdict wrapper failed then corrected, original frozen proof untouched. Full regression and fresh model gate not yet passed.

Root20source03focused518PASS49.91s; exact frozen Root19 failed task replay05PASS:9project source windows including getter/field definitions,8normalized actual relations,15600wiretokens with lossless encoding roundtrip, noAPI, originalgaprecords/nativegraph/parentfreeze unchanged. Both frozenA/B proofs accepted unchanged on currenthost. Complete03 expected1072 now running under network-isolated tests; newfreshP1attempt03prepared0calls, no launch before full gate. Source/test/failed-probe receipts exported root20-offline. Original18trackedfilediff93c842e7c5e697e127c6eaccfc830e1dcb0b03dc4fd55659916f1ccdf56e46a0 remains unchanged.

Root20 source03 complete03 PASS1072/568.50s (JUnit568.419s),0fail/error/skip/deselection, zeroAPI and network isolation. All426runtime/171external support hashes still match. Additional actual oldP1frames replay04PASS with requiredhelpers+CommonsIO2.7 and unchangedquestions/parentfreeze:15077/15544/15544tokens. OFFLINE_GATE639328f12bf07347fee7721a7b5f80d0da5df05c3d323e1fb944251de0663856 sealed. Exactly one fresh gpt-6-luna P1attempt03 main run launched detached PID3148342; preparedattempts01/02zeroAPI, cap28/300000/1200s/128tools unchanged. MODEL_LAUNCH_P103.json and console outside frozen output; model validation in progress, not passed. Full/probe/launch/input receipts exported root20-offline.
