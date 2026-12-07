# Round08 Behavior-first 离线工程检查点（2026-11-21）

本次按 `E:/Download/Round08_Behavior_First_OpenWorld_Architecture_Codex_20261121.md` 改造检测对象和调查控制器。当前完成的是可复核的离线工程检查点；**Phase A–E 尚未全部验收，Phase F 未启动，没有新的 Curekit/Perfecto IRIS 成绩。** 本次新增实际模型请求 0、Provider Token 0。

代码保存在本地独立快照：`F:/ForGithub/java-vuln-research/.codex-transfer/behavior-first-20261121/repair/runtime`。未覆盖仓库原有脏工作树和此前冻结结果。服务器独立目录为 `/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/experiments/behavior-first-open-world-20261121`。

代码身份为 `f85d33663cb651d1fb7d4513f721dcb1a4d325df1d71c71ab124aa33d58bcf1d`，绑定 `CODE_SOURCE_revision09_SHA256SUMS` 的 390 个文件。相对历史快照身份 `74fd97802b60c2fa333681b428f637903903f68fa727f07f2b34878b374b5b2c`，20 个文件新增或修改，明细在 `CHANGED_FILES.json`。历史快照逐文件校验未变。

## 已实现的改动

- 默认实验入口切换为 `BehaviorFirstRunController`，实际执行“行为理解→开放词汇不变量→可证伪违反假设→证据调查→独立评估→事后 CWE→原 Adapter”。旧控制器保留用于兼容回归，不再是默认入口。
- 新增独立的 Behavior、Invariant、Violation、Assessment、Classification 状态、版本历史和 ID 引用；保存实际请求上下文、证据页、响应与论证的关联。模型推断不等于项目契约，四类不变量来源分别记录。
- 全项目事实索引收录源码观察与真实静态关系。普通 CFG/CONTROL 归为控制事实，只有 try/catch/finally/throw 才产生相应错误处理观察；不为每个方法默认生成安全假设。跨方法组合必须引用真实语义关系，AST 不作为传播证明。
- 完整动作队列保留全部动作及重复出现记录；`purpose`、`gap_id` 等元数据不混入工具执行参数。Unknown 分为当前论证关键缺口、适用条件、上下文等，模型不能靠声明已解决或删字段移除已有缺口；论证中新出现的 Unknown 同样进入账本。
- frozen 查询 EMPTY/PARTIAL 后改用原生 CodeQL 或源码调查，不将空结果解释为不存在。原生 CodeQL 使用已校验数据库的独立 scratch 副本，进程通过 `bwrap --unshare-net` 隔离网络。
- 上下文超限按源码窗口和查询行页生成子任务；保留未调查范围、关键缺口和完整证据档案，不提升 16,000 Token 上限。单个任务及独立复核超限不会停止整个项目。分页子任务只能调查，不能直接完成需要联合证据的证明。
- 七类独立证明义务覆盖数据/解释器、权限/所有权、状态/并发、API 契约、路径、资源生命周期、错误回退。数据传播仍须真实 DATA_DEPENDENCY；其他类型不伪造污点路径。结构字段完整只表示可独立复核；违反论证和有效防护证伪均须独立复核。
- CWE 只能读取已完成的违反论证。原 Adapter 不能表达的非数据流主张保留完整 Open-World 论证，明确记录不支持，不制造 SOURCE/SINK 以导出。

## 本次测得的验证

| 验证 | 实测结果 | 范围与限制 |
|---|---:|---|
| 完整无模型回归 | **782 passed，0 failed** | 最终代码；包含 754 项既有测试和 28 项新增测试；1 项既有 jsonschema 弃用警告 |
| 原始 Provider 响应回放 | **45 个响应，171 个动作全部保留** | 历史响应用于协议诊断；不是新的检测证据；最终代码重新回放 |
| Curekit 源码准备 | 59 个索引方法、5,254 个事实、**55 个行为** | 不变量和违反假设均为 0，尚未调用模型；覆盖不声明完整 |
| Perfecto 源码准备 | 72 个索引方法、9,400 个事实、**61 个行为** | `INTERPRETER:bash`、`INTERPRETER:cmd.exe` 各 1 个，配置绑定行为 9 个；不变量和违反假设均为 0 |
| 原生查询回退诊断 | **实际 CodeQL query run 1 次，Joern 0 次** | 在 Perfecto 源码上执行 FIELD_READ_WRITE；不是漏洞发现；查询结果仍为 PARTIAL |
| 新证据进入下一轮请求体 | **12 行原始结果，3 页请求体** | 原生执行使用 revision06，保留原始执行/查询/数据库收据；revision09 重新构造并校验请求体，未发模型；原始行及 provenance 均保留 |
| 新控制器闭环 | TEST_ONLY HTTP 固定响应测试通过 | 不走旧 Mechanism Seeder/旧控制器；实际关系在该单元测试中为明确标记的合成关系，不能充当真实项目证明 |
| 原始 IRIS 接口 | 冻结合成候选后，原解析器测试通过 | **仅接口一致性测试，不是 Curekit/Perfecto 实测成绩** |
| 网络事件 | 实验日志只有 OFFLINE guard 安装事件，无 Provider DNS 事件 | Python 审计与原生网络命名空间；不是全系统抓包。测试中的 FakePolicy 和人工请求账本另有说明 |

原始候选核心 SHA-256 保持 `f4bb22a4457742b99ae08ade40c079165ecc75aed8fb0cb483d1a529b7890034`；原始 IRIS SHA-256 保持 `9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404`。未修改评分器或降低原有候选证据门槛。

## 尚未完成及验收状态

`PHASE_GATES.json` 将 A、B 标为 PASS；C、E 已通过离线结构/接口测试，但未宣称全面验收；D 为 INCOMPLETE。真实模型入口检查同一代码身份的 A–E 全部 PASS，因此本检查点不能启动 live。

1. 确定性反例尚未接入新的不变量调查循环。需要将实际执行的 fixture、精确源码/方法体哈希、环境、预期与实际结果作为不可伪造的工具收据交付；不能由模型填写一个布尔值代替。
2. 权限、状态、API、路径、生命周期及错误回退仍需分别验证真实源码和原生关系支持的正例、反例与缺证据情况。当前七类缺证据拒绝测试、权限结构复核拒绝测试不构成这些类型的完整语义验收。
3. 分页后的联合证明证据重新组装仍需完成验收。当前保留全部待处理子任务，禁止用局部页直接完成联合证明；超大单行或不可拆分的联合证明仍会明确保留为 CONTEXT_LIMIT_UNRESOLVED。
4. 框架权限解释仍需有版本绑定的语义证据；现有注解、方法名和变量名不建立攻击者权限。没有版本或业务材料的条件保持未知。
5. Curekit helper 的局部契约反例不能自动升级为应用漏洞；Perfecto 的配置到 `bash -c` 链仍需逐段传播、控制、防护及配置权限证据。当前 55/61 个行为记录不是已完成调查或漏洞数。
6. 新架构尚未执行真实 `gpt-6-luna` / `medium` Pilot、候选冻结、独立项目评分。历史 Round08 分数没有并入本次数据。

下一项允许执行的有界工程任务：接入源码/环境绑定的确定性反例工具及收据，并完成 Phase D 的真实非数据流正例与反例验收；随后验证联合证据重组和 C/E，满足 A–E 后才按既有预算执行 Curekit→Perfecto。

## 保存的交接产物

- 本地代码：`.codex-transfer/behavior-first-20261121/repair/runtime/`；测试：`repair/tests/test_behavior_first.py`。
- `behavior-first-offline-checkpoint.zip`：代码、补丁、最终日志/XML、回放队列、源码准备、原生查询/请求体证据及哈希清单。原始数据库、缓存、凭据和历史模型响应不打包。
- `VALIDATION_RESULTS.json`、`NETWORK_AUDIT.json`、`CHANGED_FILES.json`、`PHASE_GATES.json`、`HISTORICAL_PROVIDER_PACKET_INDEX.json`。
- `tests/full-behavior09.log` / `.xml`、`PHASE_A_REPLAY_RESULTS-final09.json`、`NATIVE_FALLBACK_RECEIPT-v09.json`。
- `prepare/pair-project-A-v03/`、`prepare/pair-project-B-v03/`、`native-delivery-v09/`、标记 TEST_ONLY 的端到端测试产物。
- 本地保留此前失败的日志和 revision01–08 源码包；没有把失败尝试标为通过。
