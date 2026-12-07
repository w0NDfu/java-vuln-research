# FastTrack A1-Selective-CEG 最终实验报告

12 个真实项目均已完成恢复、候选验证、封存和原 IRIS 评分。模型为 gpt-6-luna，最高 8 并发。全部 12 例的 Selective-CEG 位置命中为 **6/12**，历史 A1 为 **9/12**，正式 Full-Facts 为 **3/12**。Selective-CEG 相对历史 A1 新增命中 0，丢失命中 3。完整 CodeQL 事实被主动请求和实际送达的数量均为 0。

J-0077 经用户明确授权参加此次运行，作为开发案例单列。其余 11 例为主结果，同时保留全 12 例汇总。

## 汇总结果

| 全 12 例 | 原 IRIS #Detected | Macro F1 | Macro FDR（仅有路径项目） | FDR 分母 | 计分路径 | 位置与 CWE 一致项目 |
|---|---:|---:|---:|---:|---:|---:|
| 历史冻结 A1 | 9/12 | 0.399 | 71.1% | 12 | 80 | 6/12 |
| 历史正式 Full-Facts | 3/12 | 0.250 | 62.5% | 8 | 12 | 1/12 |
| Selective-CEG，含已授权恢复 | 6/12 | 0.299 | 77.6% | 12 | 69 | 5/12 |

Full-Facts 的四个零路径项目继续保留在 12 例检测分母中，其 FDR 记为未定义。没有对其填写有利的 FDR。两个超预算补发批次及补发新增路径均未加入正式 Full-Facts 结果。

| 主结果，除 J 外 11 例 | #Detected | Macro F1 | Macro FDR | FDR 分母 | 计分路径 | CWE 一致项目 |
|---|---:|---:|---:|---:|---:|---:|
| 历史冻结 A1 | 9/11 | 0.435 | 68.4% | 11 | 70 | 6/11 |
| 历史正式 Full-Facts | 3/11 | 0.273 | 57.1% | 7 | 10 | 1/11 |
| Selective-CEG | 6/11 | 0.326 | 75.6% | 11 | 63 | 5/11 |

J-0077 三种方法均未命中。其历史 A1、Full-Facts、本次 Selective-CEG 的原 IRIS 计分路径分别为 10、2、6，Macro F1 均为 0，FDR 均为 100%。

## 逐项目检测与验证

所有表内运行状态均为 COMPLETE，未完成验证候选为 0。原 Verification 只接受 REJECTED 或 RETAIN_UNCONFIRMED，本轮语义确认数为 0。

| 真实项目 | 漏洞版本 | 历史 A1 命中 | Selective 命中 | Selective CWE 一致 | 计分路径 | FDR | F1 | 接纳/保留候选 | 验证结果（保留/拒绝） |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| codehaus-plexus/plexus-archiver | 3.5 | 1 | 1 | 1 | 9 | 33.3% | 0.800 | 9/9 | 9/0 |
| whitesource/CureKit | 1.1.3 | 1 | 1 | 1 | 3 | 66.7% | 0.500 | 4/4 | 4/0 |
| apache/sling-org-apache-sling-servlets-resolver | 2.10.0 | 1 | 0 | 0 | 6 | 100.0% | 0.000 | 6/6 | 6/0 |
| jenkinsci/workflow-cps-global-lib-plugin | 544.vff04fa68714d | 1 | 1 | 0 | 7 | 42.9% | 0.727 | 8/7 | 7/1 |
| jenkinsci/workflow-multibranch-plugin | 706.vd43c65dec013 | 1 | 0 | 0 | 3 | 100.0% | 0.000 | 3/3 | 3/0 |
| codehaus-plexus/plexus-utils | 3.0.15 | 1 | 1 | 1 | 4 | 75.0% | 0.400 | 6/6 | 6/0 |
| xuxueli/xxl-job（开发） | 2.2.0 | 0 | 0 | 0 | 6 | 100.0% | 0.000 | 7/7 | 7/0 |
| nahsra/antisamy | 1.6.5 | 0 | 0 | 0 | 7 | 100.0% | 0.000 | 8/8 | 8/0 |
| apache/sling-org-apache-sling-xss | 1.0.8 | 0 | 0 | 0 | 2 | 100.0% | 0.000 | 2/2 | 2/0 |
| spring-cloud/spring-cloud-gateway | 3.0.6 | 1 | 1 | 1 | 4 | 75.0% | 0.400 | 4/4 | 4/0 |
| apache/commons-text | 1.9 | 1 | 1 | 1 | 13 | 38.5% | 0.762 | 15/15 | 15/0 |
| xerial/sqlite-jdbc | 3.41.2.1 | 1 | 0 | 0 | 5 | 100.0% | 0.000 | 5/5 | 5/0 |

相对历史 A1，丢失命中的项目为 Apache Sling Servlets Resolver、Jenkins Workflow Multibranch Plugin、sqlite-jdbc。其余原有 6 个命中保留，新增命中 0。Antisamy、Apache Sling XSS 和开发案例 xxl-job 两次均未命中。每个路径的位置匹配及 CWE 一致匹配名单保存在原评分 JSON 中。

共记录原始提议 125 次，通过原候选接口的新候选 77 个，端点重复 42 次，另有 6 次候选协议拒绝。最终保留 76 个候选，其中 69 条进入原 IRIS 计分，其余沿用原评分器的忽略规则。原 IRIS 路径命中仍只作为位置指标报告。

## 请求、成本与额度

| 真实项目 | 总实际请求 | 已报告 Token | 未知 usage 预留 | 验证请求 | A1 恢复工具计数 / 含原阶段操作上界 | 累计执行秒 |
|---|---:|---:|---:|---:|---:|---:|
| codehaus-plexus/plexus-archiver | 22 | 275,502 | 0 | 3 | 46/83 | 240.0 |
| whitesource/CureKit | 27 | 173,734 | 0 | 1 | 38/62 | 181.2 |
| apache/sling-org-apache-sling-servlets-resolver | 21 | 280,096 | 0 | 2 | 41/87 | 206.9 |
| jenkinsci/workflow-cps-global-lib-plugin | 27 | 227,416 | 0 | 3 | 54/101 | 241.3 |
| jenkinsci/workflow-multibranch-plugin | 27 | 174,204 | 0 | 2 | 45/89 | 176.9 |
| codehaus-plexus/plexus-utils | 24 | 274,711 | 0 | 3 | 44/93 | 267.4 |
| xuxueli/xxl-job | 26 | 276,476 | 0 | 2 | 54/103 | 247.4 |
| nahsra/antisamy | 27 | 250,838 | 0 | 3 | 44/89 | 237.6 |
| apache/sling-org-apache-sling-xss | 27 | 201,630 | 20,892 | 1 | 45/68 | 210.0 |
| spring-cloud/spring-cloud-gateway | 25 | 241,749 | 19,918 | 1 | 49/62 | 220.7 |
| apache/commons-text | 22 | 244,972 | 18,386 | 4 | 30/36 | 252.1 |
| xerial/sqlite-jdbc | 25 | 255,988 | 14,669 | 2 | 47/50 | 245.4 |

全批实际请求 **300** 次，已报告 **2,877,316 Token**，旧中断请求的未知 usage 预留 **73,865 Token** 持续保留。恢复阶段新增 153 次真实请求，其中包含 4 个已授权的中断请求重发和最后 2 次原 Verification，新增传输失败为 0。成功响应 296 次，旧中断请求 4 次。重发成功的 usage 没有替换原中断请求的未知成本。

历史 A1 的实际请求为 325 次、2,837,013 Token，正式 Full-Facts 为 55 次、2,478,401 Token。本次恢复到了接近历史 A1 的请求数量，已报告 Token 高约 1.4%，并另有未知费用。提供方未返回可用的货币费用字段，美元或人民币总金额均为 UNKNOWN。Token 已据 usage 单独披露。

每例实际请求均不超过 28，已报告 usage 加未知预留均不超过 300,000，累计执行时间均低于 1,200 秒。工具表同时列出恢复逻辑工具计数，以及把原中断阶段和整个恢复重建阶段全部操作相加的上界；该上界最高 103，仍低于 128。离线核验另有恢复状态重建读取，不进入模型请求数。

## CEG 的实际利用

300 次物理请求中，有 141 次携带事实目录，其中 137 次取得响应，4 次为旧中断请求。每个请求的目录条目、类型数量、焦点、原始实际请求文件和 SHA-256 已逐项导出到 evidence-utilization.json。目录采用固定类型优先级及原记录顺序，每页 12 条，目录大小不参与风险评分。

| 检查项 | 实测 |
|---|---:|
| 模型请求目录分页 | 0 |
| 模型请求 fact_id | 0 |
| 模型请求 path_id | 0 |
| 模型请求原始记录身份 | 0 |
| 完整事实返回 | 0 |
| 完整事实进入成功模型请求 | 0 |
| 完整 Native Path 获取 | 0 |
| 候选 fact_refs | 0 |
| 事实引用验证通过 | 0 |
| 事实引用验证拒绝 | 0 |
| 被完整事实触发的后续源码请求 | 0 |

CEG 输入归因估算合计 325,972 Token，另有 11,331 Token 的 CEG 未知预留。两者均已包含在上述总账内，每例子预算在 30,000 以内。目录和已发送内容的重复发送逐请求收费，缓存不会免除模型上下文费用。完整事实和 Native Path 在离线测试中可取得并保持全部节点，本轮模型未选择展开它们，因此没有可归因到某类完整事实的检测收益证据。

## 修复、恢复与执行限制

初始 Selective-CEG 存在一个接线错误。CEG 子预算耗尽后，下一焦点的日志读取已移除的目录字段，触发 KeyError。初始 12 例全部按 PARTIAL 保留，147 次物理请求和所有费用原样留存。用户随后授权恢复 12 例并允许重发四个在途中断请求各一次。

恢复快照仅修正目录关闭后的日志访问。离线逐请求核验后复用 131 条成功 Discovery/Reasoning 响应，并按相同候选及精确源码证据复用 35 条已完成的原 Verification 判定。原 12 次验证请求仍计入实际费用。所有原请求、已报告 usage、未知预留、剩余请求数和已用时间继续计入冻结上限。

sqlite-jdbc 在一次协议纠正请求被预算保护拒绝后，原停止状态同时阻止了已有候选验证。其余量足够原验证，随后只对既有五个候选执行两个四条以内的原 Verification 批次，新增 12,996 Token，全部保留待确认。最终评分使用这份已验证封存产物。恢复阶段的中间评分也单独保留，未覆盖。验证补齐没有使用评分反馈、目标位置或标签生成输入。

本轮前的实验室完整工程回归为 371 项通过、20 项跳过。新缺陷修复后的本地针对性检查 14 项通过，实验室 CEG 检查 7 项通过。原测试未覆盖跨焦点子预算耗尽分支，该分支已加入回归。每个实际请求、原始响应、usage、解析日志、工具结果和候选均保留在实验室各封存目录。

## 结论与有效性

本轮请求数量和验证闭环恢复到了接近历史 A1 的水平，但 Selective-CEG 的检出和 F1 均低于历史 A1，FDR 更高。它比正式 Full-Facts 多命中 3 个项目，仍未保住历史 A1 的全部命中。由于完整事实没有被请求和送达，观察到的行为主要包括目录暴露、原 A1 调查以及预算保护调度，不能将结果归因到完整 CodeQL 程序事实的利用。

本轮没有形成支持 Selective-CEG 晋升的检测收益，正式基线继续保留 FastTrack A1。额外已报告 Token 和未知费用未换来相对历史 A1 的新增命中。

比较采用历史基线，运行时间不同，使用相同 gpt-6-luna 模型标识但没有提供方不可变模型权重版本。资源上限、候选容量、原验证和原 IRIS 相同，本轮额外包含目录及验证预算调度。运行经过共享缺陷修复、付费响应复用和一次验证补齐，相关阶段及成本均单独披露。继承的固定小队列和 J 开发案例已有历史研究接触，结果适用范围限于本次清单。

## 产物

- 最终逐项目评分与历史比较在 final-01/offline-scoring/summary.json。
- 全部 300 次实际请求的事实目录与来源索引在 final-01/evidence-utilization.json。
- 最终配置、源码/数据库/查询绑定在 final-01/config.json、samples.json、runtime-files.json。
- 最终运行状态与累计预算在 final-01/batch-summary.json、completion-receipt.json。
- sqlite-jdbc 原验证补齐收据在 final-01/verification-completion/。
- 实验室最终输入绑定目录为 /home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/a1-selective-ceg-20261112/final-01。
- 实际原始运行、消息及工具轨迹在同级 run-01、recovery-02 和 verification-completion-01 中保留。

本次已完成全部检测、最终验证、独立评分和报告，后续运行停止。
