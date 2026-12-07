# J 给定证据诊断：A / B 实际结果

这是定向证据诊断，不是盲测成绩，不计入正式方法收益。实验室服务器已完成且仅完成两次新的 Reasoning 请求，零重试；没有执行 Discovery、Verification、模型所请求的补证、评分或连接探针。没有改检测架构、提示或候选判定，也没有修改历史运行。

结果是：A 没有候选并要求补证；B 提出一个仍缺危险消费证明的 CWE-94 条件性假设。B 的可观察输出没有引用新增源码窗口，也没有讨论新增的字段存储—页面 HTML 消费机制。本次没有取得该机制被模型实际分析的证据，不能写成有效阴性、漏洞确认或检测增益。

## 两份实际输入的差异

run_id：`j-given-evidence-diagnostic-01`。服务器目录：`/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/j-given-evidence-diagnostic-20261111/run-01/`。

A 固定为历史 `j0077-a1-supplement-01/detection/a1_only/trace.jsonl` 第 60 行、物理请求第 12 次，焦点是 `PermissionInterceptor.preHandle`，保留历史的 CWE-94 假设。历史请求键为 `745c2ac856fecb47c0a7266af3a28749c58e01b23b0dedf4c1a2052b7b196c4c`，已与冻结账本核对。A 原有三个源码窗口为权限拦截器、`LoginService.ifLogin`、`XxlJobUser.getRole`。

B 只向 A 的 `source_evidence` 追加 25 个经本地源码核实的窗口，共 36,522 字节的带行号源码：权限拦截器注册；分组和用户接口及字段存取；DAO/MyBatis 写入与查询；两个页面完整 DataTable 初始化配置及脚本加载；实际随项目加载的 DataTables 取值与 `innerHTML` 写入代码。所有其他上下文原样保留，包括焦点、历史候选摘要、反馈和 `final_for_focus=false`。没有加入研究者判断清单、真实标签、补丁、评分或漏洞答案。文件级和资源窗口没有伪造 Java 方法 ID。

两者使用完全相同的冻结 A1 Reasoning 系统提示、候选接口、`gpt-6.1-sol`、4096 completion 上限和 `json_object` 响应参数；read/connect/write/pool 为 180/15/30/15 秒，重试为 0，共享 1200 秒截止。A 输出没有传给 B。

完整实际输入：[A.request.json](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/A.request.json)、[B.request.json](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/B.request.json)；[实际差异](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/input.diff)、[新增源码及行号](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/added-source.txt)、[来源及截断范围](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/evidence-manifest.json)。

历史 trace 使用 canonical JSON，故这里证明的是历史上下文、提示和参数一致，不声称恢复了旧传输正文的 JSON 键顺序。本次 A/B 实际正文均完整保存。

## 原始输出及 usage

A：[原始模型输出](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/A.output.txt)、[完整 HTTP 响应](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/A.raw-response.json)、[usage 和传输收据](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/A.usage.json)。prompt 11,761、completion 379、total **12,140 Token**；其中 cached 3,844、reasoning 205。HTTP 200，传输耗时 28.423 秒。零候选，三个补证请求：读取已有 JobInfo 方法、搜索 `validPermission`、搜索 `PermissionLimit`；全部未执行。

B：[原始模型输出](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/B.output.txt)、[完整 HTTP 响应](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/B.raw-response.json)、[usage 和传输收据](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/B.usage.json)。prompt 33,727、completion 1,951、total **35,678 Token**；其中 cached 23,413、reasoning 990。HTTP 200，传输耗时 87.454 秒。一个候选，题为 “Authenticated non-admin access may replace persisted executable glue source”；四个补证请求涉及旧 JobCode 方法、`GlueFactory`、`parseClass` 和图邻接；全部未执行。

合计 **2 请求、47,818 已报告 Token**，未知 usage 预留为 0。cached/reasoning 是上述 usage 的子项，不再次相加。费用金额未由提供方报告，不记为零。请求前估算分别为 9,691、29,966，实报分别多 2,449、5,712；估算不充当严格消耗上界。详见[请求账本](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/requests.jsonl)。

## 证据支持对照

判断清单已在发送前单独封存，未进入模型输入。下表仅按冻结源码核对；“未讨论”不等于模型内部没有注意，也不等于源码安全。

| 判断项 | 冻结源码支持及边界 | A 实际输出 | B 实际输出与判定 |
|---|---|---|---|
| 输入与权限 | 拦截器 34–52 行默认需要登录；WebMvcConfig 24 行注册所有路径。分组 save/pageList 无管理员注解；UserController.add 69 行、pageList 50 行要求管理员。 | 正确识别登录及可选管理员守卫；没有证明权限绕过。 | 仍讨论旧 JobCode 的非管理员假设，并明确权限未核实。没有分析新增分组/用户接口权限；不能称未授权访问成立。 |
| 字段存储和取值 | Group.save 71–86 行校验后写入 title；GroupMapper 35–38、60–73 行完成插入及查询。User.add 73–98 行写入 username；UserMapper 22–35、56–68 行查询及插入。两个 pageList 返回数据库对象。搜索参数不是直接反射输出。 | 没有该链的源码，未作该结论。 | 没有讨论新增字段、写库、读库链。旧 JobCode 58/72/77 行确实支持 glueSource 参数→属性赋值→DAO 更新；仅此传播有依据。 |
| 危险消费与上下文 | 两个模板加载本地脚本和 DataTables。group JS 34 行、user JS 30 行指定字段且无文本 renderer；库 11–19 行获取原值，24–25 行写 `innerHTML`，40/146 行支持 data 来源及默认配置。支持 HTML 解释链，JSON 返回本身不是 HTML sink。 | 未识别页面消费；对原焦点认为尚无代码执行证据。 | 没有讨论 DataTables 或 HTML 消费。候选 SINK 为旧 JobCode 77 行 `xxlJobInfoDao.update(exists_jobInfo)`；输出自身承认持久化不等于执行。实际编译/求值未证明。 |
| 限制与清洗 | 所示后端检查是非空、trim、长度等；User username 限 4–20 字符。所示字段 getter/setter 不编码。MyBatis 参数绑定不提供 HTML 编码。完整列配置及库默认值未显示相应文本编码。未穷尽部署级过滤器。 | 未给出该机制的清洗判断。 | 未利用新增守卫与编码证据；只讨论旧授权条件。没有证据可把新增链写成已被有效防护反驳。 |
| 新证据是否被使用 | 25 个新增窗口确实进入 B 的实际请求正文。 | 不适用。 | 候选步骤引用新增 ID **0 个**；仅引用旧拦截器和旧 catalog 中的 JobCode 证据。输出也未描述新增字段/页面/库链，因此**未观察到新增证据被实际用于输出**。 |
| 格式、候选与未知 | 复用原 A1 候选函数离线检查精确引用；接口接纳不判断漏洞真实性。资源窗口没有伪造 Java 方法身份。 | JSON 合法，零候选但要求继续取证：**证据不足，非有效阴性**。 | JSON 合法，一个候选通过原引用/接口校验；不是语义 TP。非管理员跨组、下游执行、部署行为仍 UNKNOWN。未运行 Verification。 |

页面中的实际脚本执行、部署 CSP/浏览器行为、现实攻击者权限及其他用户访问条件，本任务没有动态证明。不能从 `innerHTML` 推出任意 `<script>` 会执行。公开公告和标注没有被用来补齐这些未知。旧 JobCode 引用的[原有源码证据](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/assessment/B-cited-historical-source.json)及[离线校验记录](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/assessment/offline-checks.json)另存。

## 优先结论及归因限制

下一步应优先处理**推理任务表达中的焦点对齐及证据利用**。本次新增的本地源码已经进入实际请求，足以支持对两条存储—HTML 消费链作有条件分析；可观察输出却继续追随原权限/CWE-94 焦点。因此不能继续把这次未分析简单归因于“源码尚未送到模型”。这只是优先诊断方向，本任务没有修改提示、开展后续实验或增加模型裁判。

这一结论有明确限制：固定的历史 A 聚焦权限拦截器，并非存储字段或页面消费；B 保留该焦点和历史候选记忆，同时增加了上下文体积。单次 A/B 不能区分焦点约束、上下文注意与推理能力，更不能证明模型拿到证据也普遍无法识别风险。原候选步骤要求 Java 方法身份，跨资源危险消费的表达能力也是未隔离因素；本次没有观察到模型尝试表达那条链，不能认定它就是失败原因。

本任务以冻结源码支持当前机制，不据此宣称公告、标注与该版本的完整对应已验证；对应关系仍有研究者未知，但本次输出也没有提供证据将它确定为首要阻断点。没有盲测得分、IRIS 成绩或新增命中结论。

源码树运行前后 SHA-256 均为 `e27b93f00c91e274f122db86b8497296653605525623ede2421852becf08d098`。历史主链封存、输入绑定、12 个请求前冻结文件及 25 个检测产物文件的哈希均通过核对；检测输出先封存，研究者核对另存。参见[请求前冻结清单](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/PRE_REQUEST_SHA256SUMS)、[检测封存清单](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/DETECTION_SHA256SUMS)、[请求前判断清单](F:/ForGithub/java-vuln-research/research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01/judgment-checklist.json)。
