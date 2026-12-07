# Verification 超时接线修复

上次 `j0077-a1-supplement-01` 的增量 Verification 调用仍使用冻结 A1 的 urllib 路径，`run_dag` 默认读取等待为 120 秒。之前独立检查成功使用的 OpenAI SDK 180 秒配置没有接到该路径。这是上次运行的传输接线遗漏。历史日志只有合并后的“无法连接或超时”错误，无法据此确定服务端内部原因或追认该请求在 180 秒内必然成功。

修复后，`run_dag` 对 OpenLux 使用 `OpenLuxChatPolicy`，默认 read/connect/write/pool 分别为 180/15/30/15 秒，SDK `max_retries=0`，外层调度的传输尝试上限为 1。Discovery、主链 Reasoning、主链 Verification、补读 Reasoning 和补读 Verification 使用同一实现。显式 `--timeout` 保留为调用者的读取参数。补读单独时间限额及剩余时间裁剪继续生效。

原有模型请求消息构造和响应字段校验由共用函数复用。候选接口、Reasoning 提示与判定和原 Verification 规则不变。增量准入日志新增剩余秒数和实际读取等待。失败日志新增 SDK 异常及底层异常类别、等待时间、有效超时、零重试状态，usage 未知时继续保留请求预留。日志排除原始异常正文，避免回显凭据。

本地回归 365 项通过、2 项跳过。服务器独立快照 `verification-timeout-fix-01` 的回归为 318 项通过、1 项跳过，12.35 秒，1 条既有 jsonschema 弃用警告。服务器唯一跳过项需要本地原 IRIS 参考文件，与本次传输验收无关。新增回归覆盖实际 CLI 各角色接线、SDK 有效超时和零重试、剩余时间约束，以及失败请求的未结算预留。

服务器修复代码清单包含 251 个文件，SHA-256 为 `08ff100c3e597e18af4762da3aff028a5af6f032878f1033c55491ea2b294c8d`。相对上次实验快照修改 5 个文件，即 SDK 传输入口、CLI 接线、补读失败记账、测试及依赖声明。上次实验的代码和检测封存重新校验通过。

本次真实模型请求为 0。旧的增量提议仍为 `VERIFICATION_INCOMPLETE`，6,452 Token 未结算预留保持原值。本轮结论为传输接线修复及离线验收完成，尚无该候选的新 Verification 响应。

服务器目录为 `/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/fasttrack-a1-source-supplement-20261111/verification-timeout-fix-01/`。本地收据保存在 `research/next_stage/results/fasttrack-a1-source-supplement-20261111/verification-timeout-fix-01/`。
