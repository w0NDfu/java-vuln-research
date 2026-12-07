# Discovery V2 第一轮真实模型对照

2026-11-10。状态 **`STOPPED_AT_PREFLIGHT`**。冻结代码存在会影响对照有效性和强制停止条件的缺陷，第一阶段在发出模型请求前暂停。真实请求 **0 次**，Token **0**，模型费用 **0**。

## 启动门槛

1. **冻结调度器在持续重复查询时继续请求。** `ReactiveExpansionAgent._act` 将相同工具和参数返回为 `cached_observation`，`run_workers` 仍会调度下一轮。无网络复现使用相同的 `project_inventory(limit=1)`，共得到 10 次本地替身响应，其中 6 次是重复缓存观察，底层工具实际执行 4 次。CWE-22 和 CWE-78 各出现连续三次相同查询。调度最终用尽探索阶段请求槽位，四个 Worker 都未标为结束。这与要求的持续重复即停止不符。 [缓存处理](expansion_agent/react.py) · [调度器](discovery_v2/workers/__init__.py) · [离线复现账本](results/discovery-v2-pilot-20261110/preflight-01/offline-repeat-check/requests.jsonl)
2. **A0 的静态输入交接与冻结 FastTrack A1 运行有差异。** V2 入口调用原 `build_runner` 时传入 `static_graph`，缺少 `static_report`。历史 J、K 和 HTTP 负对照的 A1 运行均记录了与本次核验结果相同的 native report SHA-256。A5 将 native report 用于语义映射，其内部 A1 种子流也经过同一个缺少 `static_report` 的调用点。报告缺失在本轮对预测的具体影响未实测。 [运行入口](discovery_v2/runtime.py) · [输入核验收据](results/discovery-v2-pilot-20261110/preflight-01/preflight.json)

源码证据校验失败的停止语义也需要独立验收。现有候选适配器发现源码哈希变化会抛出 `ValueError`，Worker 将其写为 `invalid_or_unavailable` 后仍可被继续调度。本次核验的冻结源码没有出现哈希变化。 [候选适配器](candidate_fusion/a1_adapter.py) · [Worker 异常处理](discovery_v2/workers/__init__.py)

## 冻结与预算核验

核验通过 **329 个代码文件、37 个冻结检测文件、六例源码、六份 Project Semantic Graph、六份模型计划**。五个 CodeQL 数据库均已完成，源码根目录与实验输入相符。预检为每库记录了按排序后的相对路径和逐文件 SHA-256 计算的树指纹。固定参数进程对照沿用原封存的空静态导出，该夹具没有 CodeQL 数据库。K 的自动契约证据逐项核对了项目调用点文件及归档哈希。

| 对象 | SHA-256 |
| --- | --- |
| 原 A1 实现 | `f4bb22a4457742b99ae08ade40c079165ecc75aed8fb0cb483d1a529b7890034` |
| Discovery V2 代码清单 | `4b95d67f9066ce4a0ce9c2a0be37da915f30148c9ee486941d8282b0cd40148d` |
| CodeQL 查询 | `82348bcd6ca495b6a5fe2ca164988b9c02febe30209f8616aae5847aafd4cbb3` |
| 六例冻结检测清单 | `f24ed6422369720ec3a0b339bb98e596ebbf8be809e7b0c2e176d97a6e6eb6e8` |
| Tool Schema | `5461e38052c0c4a8bb25d6137bf64c787dea5ad74207534d0479c33eb54a3235` |
| 原始 IRIS 参考评分器 | `9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404` |

模型配置核对为 `gpt-6.1-sol`、每次最多 4,096 completion Token、单次等待上限 120 秒。原 A1 三个角色及四个 Worker 的 Prompt SHA-256、六例的数据库和语义图哈希均收在预检收据。预检从已封存的源码和静态产物取数。J 目标排名、标注及 K 的人工补证与历史候选未进入请求。 [预检收据](results/discovery-v2-pilot-20261110/preflight-01/preflight.json)

建议的 150,000 Token 若按已封存的阶段比例缩放，A5 探索池为 **52,500 Token**。四个 Worker 的首轮保守准入预留在四例均超过这一额度。下表使用封存的首轮请求估算，属于准入预留，实际模型用量为 0。预检收据同时记录原 300,000 Token 冻结配置和 150,000 Token 下的准入差额。

| 第一阶段样本 | A5 四 Worker 首轮预留 | 150,000 Token 同比例下的探索池 |
| --- | ---: | ---: |
| HTTP HTML 文本编码负对照 | 72,798 | 52,500 |
| 固定参数 ProcessBuilder 负对照 | 69,818 | 52,500 |
| J / sample_0077 | 98,960 | 52,500 |
| K / sample_0087 | 76,858 | 52,500 |

## 第一阶段逐例结果

| 样本 | A0 | A5 | 真实请求 / Token |
| --- | --- | --- | ---: |
| HTTP HTML 文本编码负对照 | 未运行 | 未运行 | 0 / 0 |
| 固定参数 ProcessBuilder 负对照 | 未运行 | 未运行 | 0 / 0 |
| J / sample_0077 | 未运行 | 未运行 | 0 / 0 |
| K / sample_0087 | 未运行 | 未运行 | 0 / 0 |

CWE-22、78、79、94 的真实 Worker 启动均为 **0**。离线替身的重复查询记录只用于复现调度缺陷，两个负对照的检测结论仍未测。逐例真实工具调用、运行耗时、新读方法、新关系、新消费者、候选与验证结果均为未测。J 的低顺位方法覆盖变化未测。K 的自动依赖契约完成冻结核验，模型是否发现消费者仍未测。

两配置均没有本轮模型检测产物可供原 IRIS 评分器评估。**#Detected、AvgFDR、AvgF1、CWE 一致命中、候选总数、新增候选、位置命中、语义 TP、UNCONFIRMED 和错误 CWE 候选均未测**。当前结果无法判断 Discovery V2 的召回或 FDR/F1 是否改善，完整消融的第二阶段准入条件尚未满足。

实验室预检位于 `agentic-path-builder-20261109/discovery-v2-pilot-20261110/preflight-01`。收据 SHA-256 为 `b0195b4112c15558bcb54e7ae160d31b545dc836a75cd6bfaa856588787079f6`，本地副本的 12 项预检产物通过清单校验。以上发现作为独立修复的验收依据。 [冻结清单](results/discovery-v2-pilot-20261110/preflight-01/SHA256SUMS)
