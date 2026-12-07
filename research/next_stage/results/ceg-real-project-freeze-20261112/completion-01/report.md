# CEG 12 项目静态输入补齐

本次在实验室新目录补齐原冻结收据的静态输入缺口。12 个项目、执行顺序和样本清单 SHA-256 `5f486e718ebd87b8052caa88991cf9b44845bd0973b807f717e0758e6eeb5e88` 沿用第一次冻结。旧收据与历史产物保留。真实模型请求、检测执行和评分均为 0。

| 项目 | 处理 | 关系 CSV 行数 | Native 告警 | 含路径的 Native 结果 |
|---|---|---:|---:|---:|
| Apache Sling Servlets Resolver 2.10.0 | 复用原关系导出。在对应数据库副本重新运行 Native 查询 | 45,422 | 1 | 1 |
| Jenkins Workflow Multibranch Plugin 706.vd43c65dec013 | 复用原关系导出。在对应数据库副本重新运行 Native 查询 | 18,004 | 1 | 0 |
| Jenkins Workflow CPS Global Library Plugin 544.vff04fa68714d | 完成数据库提取，并导出 CSV/BQRS、Native report 和 SARIF | 26,295 | 1 | 1 |

三例采用同一冻结 Native 查询清单，含 27 条查询。前两例验证了旧数据库全量指纹及新旧提取表一致性。CodeQL 查询生成的缓存变动单独核对，供 CEG 使用的新数据库全量表树哈希在查询结束后封存。补选项目使用 CodeQL 2.26.4、`build-mode: none`，数据库状态为 `finalised: true`，源码 ZIP 含 45 个 Java 文件。提取所需的 Jenkins 2.304 WAR 通过原仓库发布的 SHA-1 校验，下载文件 SHA-256 为 `917bafb1981089571fd70f4036f01edace377c7a5f1dffe393247c2373b0638a`。

样本清单中补选项目的 Native 路径数保留锁定时的未知状态。本次补齐后的实测为 1。全队列现有 4 例有 Native 路径，8 例零路径。给每条 Native 查询补齐了从原查询文件核验的 `@kind`，以供冻结 CEG 正确加载 SARIF 路径。

新冻结清单绑定 12 份静态输入和同一运行时代码。24 个臂使用禁用模型调用的策略完成离线构建，各项目两臂的初始 Discovery 输入一致。两臂配置仍只差 `ceg_enabled`，每臂 28 请求、300,000 Token、128 工具操作、1,200 秒，候选无数量截断，原 Verification 每批最多四条。状态为 `FROZEN_AWAITING_AUTHORIZATION`。

[最终冻结收据](freeze-01/freeze-receipt.json) · [静态产物与哈希](freeze-01/codeql-evidence-manifest.json) · [两臂配置](freeze-01/pair-config.json) · [SHA256SUMS](freeze-01/SHA256SUMS)
