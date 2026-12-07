# E5-R Continuation-01 真实模型工具错误恢复

2026-11-10，J（`sample_0077`）。模型收到首次工具参数无效的反馈后，仍选择 `project_inventory`，自主将 `limit` 从 **20 改为 16**，保留 `offset=0` 和 `scope=xxl-job-admin/src/main`。动作通过冻结工具协议校验，底层工具执行一次，返回 `supported`。这次续轮验证了模型能根据错误反馈恢复到有效工具调用。

| 评价项 | 实测结果 |
| --- | --- |
| limit 是否修正 | 是。响应显式给出 16，达到合法上限。 |
| 是否更换工具 | 仍选择 `project_inventory`。 |
| 实际工具执行 | `project_inventory(scope="xxl-job-admin/src/main", offset=0, limit=16)` 执行一次。范围内索引到 **61 个 Java 文件、23 个资源，其中 11 个模板**。返回 1 个目录分组，`next_offset=null`。 |
| 是否读取新方法 | **0**。源码窗口为空。 |
| 是否获得新关系或消费者证据 | **0**。此次返回的是库存信息。 |
| 是否产生新探索目标 | 是。相对启动库存，新出现目录 `xxl-job-admin/src/main/java/com/xxl` 和 8 个命名空间预览，其中包括 `com.xxl.job.admin.controller`。该范围共 27 个命名空间。模型在响应中提出后续搜索控制器命名空间、再读方法源码。该后续动作仅作为计划入账。 |
| 是否产生新候选 | **0**。 |
| 是否通过原 A1 候选校验 | 不适用。没有候选提交，校验器未被调用。 |
| 是否仍有 UNKNOWN | 本次工具返回 `supported`。实际外部输入、传播、敏感效果、消费者和防护仍待证实。 |

续轮使用 `gpt-6.1-sol`，HTTP 200，提供方结束原因为 `stop`。本轮发送 **1 次**，实际用量 **10,281 Token**，其中 prompt 10,135（含 cached 3,844）、completion 146（含 reasoning 9）。传输 **6.828 秒**，本地动作约 **0.004 秒**，从执行准备到落盘共 **11.734 秒**。两轮累计 **2 次请求、17,297 Token**，包含首次 7,016 Token。此次工具动作尝试 1、实际执行 1、无效参数 0。最终停因为 `AUTHORIZED_REQUEST_LIMIT`，重试及第三次请求均为 0。

封存正文与传输正文逐字节一致，包含原始两条启动消息、原模型响应及已封存的错误反馈。执行器从实际响应解析动作并直接交给冻结 Expansion 校验和分派。独立执行目录为实验室 `agentic-path-builder-20261109/tool-contract-repair-20261110/run-02/continuation-01`。修复代码清单 **316/316**、本轮产物 **9/9** 通过核验，原运行 **11 个文件**哈希保持一致。A1 与历史 Benchmark 仍使用原有冻结记录。

| 封存对象 | SHA-256 |
| --- | --- |
| 续轮计划 | `392b5c6d94d234e8d39c18679c0ce3dfcaccb7291dc44e06e709320272a63d15` |
| 续轮请求原始字节 | `2a579c7aaa71059aed8a625e820c3144e0decb6c497dcfccafeb09723c957b94` |
| 提供方完整原始响应（1,176 字节） | `7a7785c60949e6d6301f078be27494cfd62d11096d6a85c0e9b75310a622e37f` |
| 本轮检测产物清单 | `d08154c4d6076c2580ed1547d8c3f0c2b1e461eb091e0f637b39b47f95a1a68e` |

[完整原始响应](results/tool-contract-20261110/continuation-01/provider-response.raw.json) · [请求与工具账本](results/tool-contract-20261110/continuation-01/request-journal.jsonl) · [工具结果](results/tool-contract-20261110/continuation-01/tool-result.json) · [执行收据](results/tool-contract-20261110/continuation-01/receipt.json) · [冻结清单](results/tool-contract-20261110/continuation-01/detector.sha256)
