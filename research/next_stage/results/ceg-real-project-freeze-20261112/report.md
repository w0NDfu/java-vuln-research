# CWE-Bench-Java Real-Project CEG 配对冻结

12 个真实项目的名单和两臂配置已锁定。每类 3 例，共 24 个计划臂。真实模型请求、检测运行和评分均为 **0**。启动状态为 **BLOCKED_STATIC_INPUTS**，名单保持固定。

## 数据集身份

使用作者仓库提交 `afe0ebd0adc237abb46255f9cd479b1d71819136` 的原始发布。项目表和构建表各 120 行，项目表的 CWE-22/78/79/94 分布为 55/13/31/21。实验室项目表字节不同，限定到 slug、仓库、版本、漏洞提交、CWE 的投影有 13 个非入选 ID 与发布版不同。全部入选 ID 的投影一致，冻结以原发布为准。名单哈希生成后，仅核对 `fix_info.csv` 的 `project_slug` 列，12 例都有构建和修复表身份记录。检测输入清单不包含这些标签表、项目 slug 或 CWE 分层。 [作者发布](https://github.com/iris-sast/cwe-bench-java/tree/afe0ebd0adc237abb46255f9cd479b1d71819136/data) · [数据集收据](dataset-receipt.json)

## 固定名单

| CWE | 内部追踪 | GitHub 项目 | 漏洞版本 | 原始 project_slug | Native 路径结果 |
|---|---|---|---|---|---:|
| 22 | pool_0030 | codehaus-plexus/plexus-archiver | 3.5 | `codehaus-plexus__plexus-archiver_CVE-2018-1002200_3.5` | 0 |
| 22 | pool_0032 | whitesource/CureKit | 1.1.3 | `whitesource__curekit_CVE-2022-23082_1.1.3` | 0 |
| 22 | pool_0055 | apache/sling-org-apache-sling-servlets-resolver | 2.10.0 | `apache__sling-org-apache-sling-servlets-resolver_CVE-2024-23673_2.10.0` | 1 |
| 78 | pool_0061 | jenkinsci/workflow-cps-global-lib-plugin | 544.vff04fa68714d | `jenkinsci__workflow-cps-global-lib-plugin_CVE-2022-25174_544.vff04fa68714d` | UNKNOWN |
| 78 | pool_0062 | jenkinsci/workflow-multibranch-plugin | 706.vd43c65dec013 | `jenkinsci__workflow-multibranch-plugin_CVE-2022-25175_706.vd43c65dec013` | 0 |
| 78 | pool_0064 | codehaus-plexus/plexus-utils | 3.0.15 | `codehaus-plexus__plexus-utils_CVE-2017-1000487_3.0.15` | 1 |
| 79 | pool_0077 | xuxueli/xxl-job | 2.2.0 | `xuxueli__xxl-job_CVE-2020-29204_2.2.0` | 0 |
| 79 | pool_0081 | nahsra/antisamy | 1.6.5 | `nahsra__antisamy_CVE-2022-28367_1.6.5` | 0 |
| 79 | pool_0087 | apache/sling-org-apache-sling-xss | 1.0.8 | `apache__sling-org-apache-sling-xss_CVE-2016-5394_1.0.8` | 0 |
| 94 | pool_0106 | spring-cloud/spring-cloud-gateway | 3.0.6 | `spring-cloud__spring-cloud-gateway_CVE-2022-22947_3.0.6` | 0 |
| 94 | pool_0111 | apache/commons-text | 1.9 | `asf__commons-text_CVE-2022-42889_1.9` | 0 |
| 94 | pool_0114 | xerial/sqlite-jdbc | 3.41.2.1 | `xerial__sqlite-jdbc_CVE-2023-32697_3.41.2.1` | 1 |

Native 路径结果数按 SARIF 中具有非空 thread-flow 位置的 result 计数，覆盖已运行规则。CWE-79 的三例已有产物均为零。11 个已有完整静态输入的样本中，3 个有路径，8 个零路径。全部保留在固定名单内。

按用户确认的方案保留原队列的 11 例，移出 CWE-94 的 cron-utils，补入一个 CWE-78 项目。CWE-94 优先保留有路径的 sqlite-jdbc，其余按直接调用与局部值流记录数之和排序。cron-utils 为 8,761，低于 spring-cloud-gateway 的 11,219 和 commons-text 的 22,251。四个已有准备目录的额外 CWE-78 均无完成的数据库或 Native 收据，原发布构建记录均成功。按生产 Java 行数排序，workflow-cps-global-lib-plugin 的 2,952 行最少，其余为 3,421、6,212 和 12,605 行。

本次补选和移出使用静态产物、源码身份与规模。原十二例继承自曾用目标标签筛选 CodeQL 缺口的历史队列，其中 J 也用于过开发诊断，因此本次固定名单属于历史队列上的成对比较。 [选择规则](selection-policy.json) · [项目清单及漏洞提交、源码哈希](samples.json)

## 两臂配置

A 和 B 都从冻结 FastTrack A1 构建，先安装无数量上限的候选适配器，再安装同一个混合证据接口。两臂关闭自动资源补证，采用同一份系统提示、同一静态输入、模型、验证逻辑和原 IRIS。配置唯一差异是 `ceg_enabled`。B 在 Reasoning 正文附加固定上限的事实包和随包说明，使用原冻结的事实排序、缓存和精确引用校验。单焦点最多 8 条事实或 12,000 字节，Native 路径最多 8 个位置。调用、可能分派、局部值流、同字段读写及 CFG 后继分别保留原有语义。

每臂上限为 28 次模型请求、300,000 Token、128 次工具操作、1,200 秒，单请求 completion 4,096 Token。模型为 `gpt-6.1-sol`，读取/连接/写入/池超时 180/15/30/15 秒，客户端及调度重试均为 0。候选总量和每 CWE 配额均为 `null`。冻结 A1 验证代码对完整候选档案按四条分批，受同一臂资源余量约束。按 CWE 和数字 ID 升序、逐项目 A 再 B。运行时若没有实际事实送达，仍保留该项目，并记录无处理暴露。 [两臂配置](pair-config.json) · [运行时哈希](runtime-files.json) · [固定系统提示](system-prompts.json)

## 静态输入与启动阻塞

- 12 个冻结源码树与原始漏洞提交归档逐项核对。11 例的数据库表树、数据库元数据与源码 ZIP、关系 CSV/BQRS、Native report/SARIF、查询及执行收据均已绑定。大图样本的两臂配置使用相同的完整 CSV，避开把历史导航投影视为完整 CEG 事实源。数据库哈希指 `db-java` 表树，加上源码归档和元数据各自的哈希。
- `pool_0061` 的实验室 CodeQL 2.26.4 目录仍为 `finalised: false`，缺少 `db-java`、`src.zip`、关系 CSV、Native report 与 SARIF。原发布的成功构建记录不能为当前数据库提供完成证明。
- `pool_0055` 和 `pool_0062` 的历史关系 CSV 与 Native SARIF 绑定同一源码哈希，但其生产数据库表树哈希不同。两套产物都已独立记录。冻结 CEG 当前将同一数据库指纹写到 CSV 和 SARIF 事实的来源字段，因而现有组合尚无法为这两例保证精确的 Native 数据库归因。

本次工作只冻结身份、选择、输入和配置。未构建新数据库、执行新查询或改动检测器。评分仅可在未来检测产物封存后，由独立流程读取标签。 [输入与数据库收据](input-audit.json) · [无标签检测输入清单](detector-inputs.json) · [CEG 产物清单](codeql-evidence-manifest.json) · [冻结校验收据](freeze-receipt.json)
