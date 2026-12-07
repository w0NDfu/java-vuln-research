# 十臂自动资源获取触发审计

十个臂共 **88 次物理 Reasoning 请求**。自动补证臂进入资源获取函数 **46 次**，覆盖 **20 个主焦点方法**。资源窗口构造和实际请求中的新增资源窗口均为 **0**。

| 样本 | 实验臂 | 物理 Reasoning 请求 | 进入获取函数 | 主焦点方法 | 传入获取函数的全部不同 Java 方法 | 构造窗口 | 进入实际请求的新增窗口 |
|---|---|---:|---:|---:|---:|---:|---:|
| pool_0003 | interface_only | 14 | 0 | 0 | 0 | 0 | 0 |
| pool_0003 | automatic_resources | 14 | 15 | 7 | 17 | 0 | 0 |
| pool_0019 | interface_only | 12 | 0 | 0 | 0 | 0 | 0 |
| pool_0019 | automatic_resources | 14 | 15 | 6 | 14 | 0 | 0 |
| pool_0026 | interface_only | 4 | 0 | 0 | 0 | 0 | 0 |
| pool_0026 | automatic_resources | 5 | 5 | 2 | 6 | 0 | 0 |
| pool_0030 | interface_only | 1 | 0 | 0 | 0 | 0 | 0 |
| pool_0030 | automatic_resources | 2 | 2 | 1 | 3 | 0 | 0 |
| J-0077 | interface_only | 11 | 0 | 0 | 0 | 0 | 0 |
| J-0077 | automatic_resources | 11 | 9 | 4 | 11 | 0 | 0 |
| **合计** | | **88** | **46** | **20** | **51** | **0** | **0** |

Java 方法按每臂的方法 ID 去重。主焦点取 `focus.method_id`，全部输入方法取每次触发的 `java_roots`。物理请求以账本的 `request_started` 为准，包含超时和重试。资源获取次数取实际触发事件，排除共享读取预算耗尽时的旁路。本批无该旁路记录。请求发送前已产生的触发，以及复用同一模型输入的物理重试，解释了两列在逐臂层面不一致。

| 检查项 | 十臂合计与记录边界 |
|---|---|
| Mapper 解析 | 专属结果记录 0 条，成功、失败、歧义各 0 条可辨认记录。索引内部未单独记录的过滤和失败次数不可判定。 |
| View 解析 | 专属结果记录 0 条，成功、失败、歧义各 0 条可辨认记录。 |
| 脚本解析 | 0 个由轨迹证实已找到的真实脚本文件。没有 `SCRIPT_SRC` 结果。 |
| 窗口构造 | `window_reads`、资源归档条目及送交请求准入的窗口均为 0。 |
| 窗口准入 | 共享读取预算旁路 0 次，窗口缓存命中 0 次，未见具体窗口因预算、重复或上限跳过的记录。三个原因的窗口级总数未分别落盘。 |
| 模型送达 | 物理请求正文中资源窗口为 0，确认送达账本也为 0。 |

46 次触发各留下 1 条 `PROJECT_REFERENCE / UNKNOWN`，原因为 `No reference in the supported static subset was resolved.`。这是包级结果，不能拆记为 Mapper 或 View 失败。

十臂均通过各自的 `SHA256SUMS` 校验。逐请求明细包含服务器上的原 `trace.jsonl` 与 `requests.jsonl` 路径、行号、请求键、物理发送序号、Java 根的文件和行范围，以及触发事件与模型输入的关联。 [逐请求和文件明细](F:/ForGithub/java-vuln-research/research/next_stage/results/a1-cross-resource-v5-20261112/paired-final/resource-trigger-audit.json)
