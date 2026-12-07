# Round08 独立 OpenWorld 离线验收交接

2026-11-21。依据 `JavaVuln_Round08_OpenWorld_Standalone_Discovery_Codex_20261121.md`，本轮仅实现、审计和离线验收；真实 Pilot 不自动启动。

最终工程修订为 source12。新增17个运行模块和1个测试文件，位于本地独立 `repair/runtime` 快照及实验室新目录；原354个基线文件、原始 Candidate/Verification/IRIS 实现均保持不变。根工作区已有18个受跟踪文件的差异字节不变，未覆盖既有工作。

主要变化：独立 CWE-neutral Controller、假设与任务主键；无需旧 `lane.bridge` 的源码读取及同方法/属性站点聚合；路径/配置/Shell通用机制；有类型程序关系遍历；原生未映射行和收据实际交付；按证据版本刷新slice；active/delta上下文和最终body预算；严格完整论证后分类；候选/复核恢复及未分类结果不重复请求。原生查询每次使用验证过的scratch数据库，防止CodeQL字符串池修改污染输入身份。

完成的验证：

- 完整回归 **743 passed，0 failed/error/skipped**，43.42秒；一条既有jsonschema弃用警告。
- 两份完整冻结源码各8次TEST_ONLY脚本响应，实际关系行进入最终payload；16份body逐一回解和哈希核验，最大prompt估算14312，上限16000。
- 真实禁网CodeQL FIELD_READ_WRITE查询交付12行原始结果及生产者收据；最终prompt估算9839，输入数据库core哈希未变。未映射行不升级成canonical传播证明。
- Curekit原方法体在固定JDK21.0.11/Linux禁网环境复现sibling-prefix反例，仅支持本地契约缺陷线索。
- TEST_ONLY完整路径经原始Adapter/Verification和未修改IRIS parser读取；两项目最终 `--prepare v05` 通过。
- 708个归档清单条目在服务器和本地均通过SHA256校验；本地372个运行/测试文件与实验室一致。

未完成操作：早期原生INTERPROCEDURAL_DATAFLOW查询达到固定120秒超时，失败及其数据库副本已保留，未计为成功。Jenkins权限/框架版本及真实应用安全路径仍缺证据。实际模型请求 **0**；本轮没有真实项目IRIS、precision/recall/F1结果。

交付位置：

- [完整报告](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/delivery/FINAL_REPORT.md)
- [修改清单](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/delivery/CHANGED_FILES.json)
- [补丁](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/delivery/PATCH.diff)
- [验收报告与16项证据](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/delivery/OPEN_WORLD_COMPLETION_REPORT.json)
- [两条未执行的Pilot命令](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/delivery/LIVE_PILOT_COMMANDS.md)
- [完整离线交付包](F:/ForGithub/java-vuln-research/.codex-transfer/round08-standalone-20261121/round08-offline-delivery.zip)

实验室保存目录：`/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/open-world-standalone-round08-20261121/`。大数据库、CPG及失败尝试保留原环境。

代码身份：`34f617253c8177488e5471a14c1f91a58744cf79dde46400c17483f746f37edb`。
交付包SHA256：`145e2a13c429d8b88cdd1f3307a336f3e2fdbb8257138a4fb727518e6d83bbe2`。

下一项允许的实验任务：按照Round08文档§13，另收到明确Pilot启动指令后，生成与源码/代码/模型/项目绑定的授权收据，使用gpt-6-luna/medium按先Curekit后Perfecto顺序运行，各自最多28请求/300k Token/1200秒；冻结候选后由独立过程读取标签评分。不得放宽Unknown、Guard或传播证据门槛。
