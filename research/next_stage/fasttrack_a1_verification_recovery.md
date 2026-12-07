# J/0077 增量候选的 Verification 恢复结果

用户明确要求直接验证后，在实验室追加执行了一次原 A1 Verification。HTTP 200 返回，用时 69.193 秒，报告 usage 为 8,294 Token。实际 SDK 收据记录 read/connect/write/pool 为 180/15/30/15 秒，自动重试为 0。完整输入与上次封存的 Verification 输入逐项一致，候选 ID 为 `bcand-fea5bcacc1ddf89fb91f7179`。

原 A1 判定为 `RETAIN_UNCONFIRMED`。其理由为，`logFile` 参数直接进入追加模式的 FileOutputStream，源码未展示打开前的路径约束；但不可信主体控制该参数，以及路径实际逃逸预期目录的条件尚未建立。当前状态为保留待确认候选，语义确认数量为 0。

本次仅发出 1 次 Verification，新增主链和 Reasoning 请求均为 0。旧主链、旧增量超时状态和旧评分保持原始封存。恢复版本保存为独立的 `recovered-detection/`，其中原 9 个候选逐字节保留，追加 1 个通过原保留规则的新路径。总数为 10，每 CWE 数量和总容量均符合原协议。

| 原 IRIS 评分 | a1_only | 恢复后的 a1_plus |
| --- | ---: | ---: |
| 保留候选 | 9 | 10 |
| 计分路径 | 7 | 8 |
| #Detected | 0 | 0 |
| FDR | 1.0 | 1.0 |
| F1 | 0 | 0 |
| 新增位置命中 | — | 0 |
| 新增 CWE 一致命中 | — | 0 |
| 目标源码覆盖 | 0/2 | 0/2 |
| 语义确认 | 0 | 0 |

恢复结果先封存，再用 SHA-256 固定的原 IRIS 评分器独立评分。本次完成了新增候选的原 Verification，新增路径 1 条，J 基准命中仍为 0。

| 费用范围 | 请求 | 已报告 Token | 未结算预留 |
| --- | ---: | ---: | ---: |
| 原 A1 主链 | 20 | 293,038 | 0 |
| 最初补读及超时 Verification | 2 | 7,236 | 6,452 |
| 本次追加 Verification | 1 | 8,294 | 0 |
| 全部合计 | 23 | 308,568 | 6,452 |

增量费用合计为 15,530 已报告 Token，加 6,452 旧未结算预留，共占用 21,982，仍在原 48,000 增量 Token 额度内。追加请求由本次用户指令授权，原“一次补读、一次 Verification”历史执行未被改写。旧失败请求的 usage 仍未知，没有用新响应抵销旧费用。

服务器目录为 `/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/fasttrack-a1-source-supplement-20261111/verification-recovery-01/`。其中 `requests.jsonl` 为这次独立请求、响应及实际传输参数，`result.json` 保存原 Verification 判定，`recovered-detection/` 保存恢复后的双输出，`scoring/` 保存原评分产物。

本地收据位于 `research/next_stage/results/fasttrack-a1-source-supplement-20261111/verification-recovery-01/`。
