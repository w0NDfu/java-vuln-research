# Discovery V2 Preflight Repair-02 预算修订

2026-11-11。状态 **PREPARED_ONLY**。真实模型请求 **0 次、0 Token**，授权请求数 **0**。

独立修复快照完成 556 项工程回归，其中 23 项为新增修复回归。六例静态输入均通过 A0/A5 实际构建入口核对。
六例各执行了连续三次相同库存查询，实际工具执行次数为 1、0、0，第三次动作后 Worker 停止，第四次模型请求数为 0。
六例的隔离副本各执行源码、关系导出、语义图篡改和错误候选来源检查，共 24 项，全部触发不可恢复的完整性中止。

| 样本 | 四 Worker 首轮保守预留 | A5 A1 种子首请求预留 | 80,000 Mapping 准入 |
| --- | ---: | ---: | --- |
| J | 64,888 | 77,401 | 可准入 |
| K | 61,130 | 23,249 | 可准入 |
| D | 61,572 | 26,747 | 可准入 |
| M | 61,051 | 66,460 | 可准入 |
| negative_http | 60,446 | 7,818 | 可准入 |
| negative_fixed | 60,550 | 6,353 | 可准入 |

四 Worker 共用 65,000 Token 探索池。首轮请求采用完整 UTF-8 字节数加 4,096 completion 和 512 余量保守准入。
启动上下文使用共享 Schema 定义、分区名称表和两个初始语义入口。Schema 可无损还原为原工具合约，四 Worker 安全 Prompt 和原 A1 Prompt 均保留。
A1 请求复用原估算器，对实际序列化消息使用 o200k_base 加 20% 或至少 512 的余量及 completion 预留。
缺少该编码器时回退至 UTF-8 字节上界。实际 usage 单独结算。首次预留和离线合成 usage 均单独记录。

用户允许超过原额度后，选用 80,000 / 65,000 / 55,000 / 15,000 的阶段分配。
A0/A5 每例每臂均为 215,000 Token。该数值是本次为容纳最大种子请求并保留其他阶段额度所选的具体配置。
六例完整入口模拟均已实际准入 A1 种子首请求及四 Worker 首轮。后续请求继续受阶段和全局上限约束，拒绝记录保留。
每臂仍为 28 次请求、128 次工具调用、1,200 秒，单请求 completion 上限 4,096，自动重试为 0。
请求计划的工程准入门槛按逐例模拟结果记录，真实请求授权仍为 0。检测结论、误报率和 FDR/F1 均未测。

源码不可用属于可恢复工具结果。SOURCE_HASH_MISMATCH、STATIC_GRAPH_MISMATCH 和 EVIDENCE_PROVENANCE_INVALID 会保存前后哈希并中止全局运行。
中止后保持原失败状态，候选输出隔离，评分资格为 false，后续调度、提交和自动重试均被阻止。
失败传输保留预留成本和未结算状态。Verification 与 Rescan 使用独立额度，后者不能借用前者。

固定参数 ProcessBuilder 夹具沿用空静态导出，两臂均无 native report、SARIF 或 CodeQL 数据库。其他五例核对原生报告及上游 SARIF、BQRS 和查询收据。
A1 实际读取 canonical report 和关系导出，上游 SARIF 的哈希作为输入来源证明保存。
六例融合回放完整保留 21 条历史 A1 候选。历史候选仅用于离线保全检查。
旧 preflight-01 的 12 项收据和原 329 个代码文件重新校验通过。旧快照、查询和评分器按只读方式复用。

原 150K 计划 preflight-02 的 43 项交付文件重新校验通过。本轮另存为 preflight-03。

实验室快照位于 `/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/discovery-v2-repair02-20261111/run-03`，详细图、源码副本、逐次账本和模拟响应位于 `/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/discovery-v2-repair02-20261111/run-03/offline-final`。
此目录提供修复代码、输入一致性证明、六例准入报告、重复停止记录、完整性停止记录、工程日志、请求计划和 SHA256SUMS。
工程日志中的一条 jsonschema 弃用警告沿用既有依赖。
