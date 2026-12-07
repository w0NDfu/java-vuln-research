# E4-R：自动契约补证的单请求真实模型验证

日期：2026-11-10。**已执行唯一授权请求，新增 1 条通过冻结 A1 校验的条件候选，状态为 UNCONFIRMED。** 与同断点原 A1 的 0 条新增候选相比，本次观察到候选生成行为变化；没有证明实际漏洞成立、稳定检测提升或新增 Benchmark 命中。

本轮未修改 A1 或系统提示词，未启用 B1/E5/Rescan，未运行其他样本，未执行模型建议的工具循环，未读取评分标签、补丁或标注方法。当前授权已消耗完毕，完成后停止。

## 1. 执行前检查与授权

执行的是上轮封存的 `real-model-plan/request.json` 原始字节。当前任务明确要求执行该封存单请求，并限定 1 次新请求、40,000 Token、4096 completion Token；本轮据此记录授权依据，未复用先前 B1 或 E1 的授权。发送命令另外使用显式单请求开关，admission 记录保存该依据及脚本哈希。

| 检查项 | 结果 |
| --- | --- |
| 请求正文 | 与 plan 和本地/服务器冻结副本逐字节一致，未重新序列化后发送 |
| 自动证据来源 | 来自冻结自动契约包；5 个源码窗口逐一与源码 JAR 的精确文件、范围和全文哈希核对 |
| 依赖版本 | POM 声明和二进制 Maven 元数据均为 `org.owasp.encoder:encoder:1.1.1` |
| 二进制/源码归档 | SHA-256 和原 checksum 文件均一致；冻结恢复结果记录 22 个实现类的字节码比较通过 |
| 历史前缀 | 17 个真实历史响应；逐条核对上下文/系统提示词生成的请求键、响应和 usage，合计 163,311 Token |
| 原系统提示词 | 与冻结 A1 `PROMPTS['reasoning']` 完全一致；原 user context 仅增加已封存的自动依赖证据字段 |
| 预算 | 单请求 admission 估算 17,654；硬授权最多 40,000；含前缀最多 18 请求、203,311 Token，低于 28/300,000 |
| 目的地址 | `https://api.openlux.ai/v1/chat/completions`；模型 `gpt-6.1-sol` |
| E1 对照 | 原请求账本、超时记录和 C/D 校验记录通过哈希核验，仅作比较，不作为本轮模型输入 |

原封存目录没有名为 `SHA256SUMS` 的文件，实际使用 `detector.sha256`、`implementation-budget-final.sha256` 及原 E1 冻结清单。本轮在验证上述清单后，**在独立 E4-R 审计目录新建** `SHA256SUMS`；没有伪称它是历史文件，也没有修改原计划或正文。

关键哈希：

- 请求正文：`d90dce223dcb94326d208a55509aadb4e6e72022015ca4427717fdf914074583`。
- 本轮请求键：`aded45ea7fd8942c26d58055632a83da3c129d1f73eb837c050116365108bdcd`。
- 原 A1 对照请求键：`0244db8ce1b97836a535f1a4b98c3967e45fc7f3e224ebf213c1947ee197c857`。
- 系统提示词：`90dd6c0de0cbf87af8123a6a3304545c5fa995cab8d3a308456fe84921d87a7b`。
- 历史 trace：`0f6226497e718c88c28630696d50683dc142d1c058d36d124f9f48e267056aca`。
- 原 A1 请求账本：`02ac2b018ef7ce80fead7c074f7e54127f269cd708bc9a4345665a70d744436a`。
- Encoder 二进制：`45195faeb11e5ab6251da4f0f19f06748ab340f3477d2a5eef73bdf8a867c74d`。
- Encoder 源码 JAR：`ba1a78bc05d178997bafb807f771efed55a283652e379ba35be1a29b61948c49`。
- 当前项目源码树：`89b170ec4955d4b292b4016b5065a0672d77bb5f8eb2dd445d14dfc3a8dc6b7b`。

没有打开/解析 E1 C/D 人工请求正文来构造本轮输入。其文件可以属于整体只读哈希验证，但没有从中提取内容。自动包中的文档和实现与 JAR 原文一致；与人工补证涉及同一库事实，不等于复制人工补证文本。

## 2. 实际请求与成本

| 项目 | 实测 |
| --- | ---: |
| 新真实模型请求 | **1** |
| Prompt Token | 20,389 |
| Completion Token | 889，其中 reasoning Token 311 |
| 实际总 Token | **21,278** |
| 耗时 | **21.735 秒** |
| HTTP / finish reason | 200 / `stop` |
| 重试 / 后续探索工具调用 | **0 / 0** |
| 含历史前缀逻辑请求 / Token | **18 / 184,589** |

原始响应 SHA-256：`7c3637d428be89a85a5e22913322ce83b60e1296b09f36c043f940a46079b6d8`。

实际 Token 比 admission 估算多 **3,624**，仍低于明确授权的 40,000。报告使用 provider 实报，不用估算替代实耗，也不从总量中减掉 cached Token。没有增加预算或因估算偏差重跑。凭据仅由既有配置提供，不进入正文或公开账本。

传输保护的 3 项独立测试全部通过，使用假 opener，真实模型成本为 0：正文原字节发送且执行目录独占、超时持久化后不重试、篡改拒绝及禁止重定向。真实执行账本只有一个 `request_started`。没有运行全部样本回归或其他模型实验。

## 3. 候选变化与冻结 A1 校验

原断点之前保留 **2 条原候选、14 个源码窗口**。本轮新增草稿 1 条，通过冻结 A1 的原候选协议、方法/源码范围、表达式和上限校验：

`bcand-d16dd01b59223354b5505762`，`CWE-79`，**ACCEPTED_UNCONFIRMED**。

路径锚点均位于 `src/main/java/org/apache/sling/xss/impl/XSSAPIImpl.java`：

| 行号 | 模型角色 | 精确源码依据 |
| --- | --- | --- |
| 225 | SOURCE | `String token` |
| 230 | PROPAGATION | `String literal = token.substring(1, token.length() - 1);` |
| 231 | PROPAGATION | `encodeForJSString(literal)` |
| 415 | SINK | `Encode.forJavaScriptSource(source)` |

该文件 SHA-256 为 `cca99b56418edae4d0391dbc8f3e231846380c82d024508897cccce8de392a29`。已有 CodeQL CSV 还记录了 **231:28 → 414:19** 的 `CODEQL_CALL`，支持项目内调用关联；没有把该调用边升级为外部输入到 Web 输出的完整传播链。

校验器实际加载自冻结 `comparison-02/code/src/java_vuln_research/work1_agent/fasttrack.py`，使用冻结 r12 实现。模型输出 `requests=[]`、`leads=[]`，没有执行任何补查。原候选保持不变；新候选只保存于独立 E4-R 输出。

## 4. 自动证据使用及语义审查

| 要求 | 本次观察 |
| --- | --- |
| 是否使用自动契约 | **是**。`effect_reason` 明确依据依赖源码文档指出 Source 编码不适用于 HTML 嵌入，并结合 SOURCE 的 slash 处理差异 |
| Source / Block 差异 | 在本次关闭脚本边界问题上理解正确：SOURCE 不采用 script block 的 slash 处理；没有声称一种编码适用于所有上下文 |
| HTML Script Element / JS 字符串 | 明确将 closing-script 序列描述为可能影响外层 HTML delimiter，条件是结果被插入 inline script，而非仅考虑 JS 字符串引号 |
| 输入来源 | **UNKNOWN**。公开方法参数不是攻击者控制的证明；模型将不可信输入作为成立条件，并明确未验证 |
| 真实消费者 | **UNKNOWN**。模型明确没有实际调用者、HTML rendering sink 或 inline-script 使用证据 |
| 源码候选 | 4 个源码锚点准确，项目内调用有静态支持 |
| A1 校验 | 通过；仍为 **UNCONFIRMED** |
| 未证实传播边 | 外部不可信输入 → 参数，以及编码返回值 → 生产 inline HTML script/浏览器消费，均未证实 |
| CWE 类型 | CWE-79 与所述条件性 HTML 效果假设一致；没有强制改标旧候选，但真实 CWE 是否成立仍未定，不能报告“已确认正确命中” |

自动契约 evidence ID 为 `contract-6f077a748c7c5e8fb99d9a58`。模型实质使用了该证据的事实，但新增候选的 `evidence_refs` **没有显式列出此 contract ID**，只引用两个原项目源码窗口；未替模型补填引用或修改候选。

**重要边界：最后一个 SINK 锚点是编码转换调用，并不是已观察到的 Web 输出操作。** 原 A1 接受有条件的源码假设，因此协议通过不等于真实 Sink、完整漏洞链或语义 TP。返回值如何进入 HTML、实际输入信任边界，以及部署时依赖 mediation 均保持未决。项目内 substring/实参传递有依据，不能据此补造两端缺失的边。

## 5. 与原 A1、E1-C/D 的比较

| 配置 | 补证来源 | 新候选 | A1 校验 | 成功请求 Token | 成功请求耗时 |
| --- | --- | ---: | --- | ---: | ---: |
| 原 A1 同断点 | 无新增库契约，精确复用历史响应 | 0 | 无新增 | 13,098，历史成本 | 本轮未重测 |
| E1-C | 人工版本契约与观察 | 1 | UNCONFIRMED | 18,843 | 17.069 秒 |
| E1-D 成功重试 | 人工补证加显式证据缺口 | 1 | UNCONFIRMED | 20,113 | 73.621 秒 |
| **E4-R** | **自动版本化文档、实现及工厂证据** | **1** | **UNCONFIRMED** | **21,278** | **21.735 秒** |

E1-D 在成功重试之前还有一次 120.975 秒超时，实际 Token 未知、保守预留 20,119；不能只用成功尝试代表它的总成本。含超时的 D 等待为 194.596 秒，实报加未知预留为 40,232 Token。本轮没有重试。

E4-R 比 C 成功请求多 2,435 Token，比 D 成功请求多 1,165；不能宣称自动恢复降低了本次模型 Token 成本。自动化的收益在于替代人工定位版本化事实，不是该单次输入更短。

C 的源码路径从 230 行开始，D 从 414 行开始；E4-R 从 225 行开始，经 substring 和项目调用到同一个 415 行编码边界。因此候选 ID 不同，但三者围绕同一个条件性上下文风险机制，**不能相加为三个独立漏洞**。E4-R 也没有形成比 E1 更完整的生产 HTML 消费链。

新响应由本轮真实请求获得，未复用 C/D 或其他实验臂响应。一次观察表明自动补证可以在该断点改变原 A1 的候选生成行为，方向与 E1-C/D 相同；单次随机模型输出不足以证明稳定因果效应或整体检测提升。

## 6. 产物、哈希与停止状态

服务器独立目录：

`/home/dcj/java_vuln_work1/vecho-reproduction/agentic-path-builder-20261109/a1-e4-r-20261110/run-01`

本地原始结果：[results/e4-r-20261110](results/e4-r-20261110)。关键文件：

- `run-01/preflight.json`、`run-01/SHA256SUMS`：全部预检及新建审计清单。
- `run-01/sealed-input/`：原封正文、原 plan、自动 Evidence Package 的逐字节副本。
- `run-01/execution/request-journal.jsonl`、`provider-response.json`、`execution.json`、`SHA256SUMS`：一次真实发送、原始响应和实耗。
- `run-01/candidate-audit.json`、`candidate-check/trace.jsonl`：冻结 A1 原校验结果。
- `run-01/semantic-audit.json`：有源码/静态支持的局部关系与仍缺失的两端传播边。
- `run-01/E1-comparison.json`：原 C/D 校验记录及完整成功/超时账本，不含人工请求正文。
- `final-receipt.json`、`SHA256SUMS.final`：执行后历史完整性及最终审计冻结。

本轮新增实现只涉及独立执行/审计脚本和假传输测试，没有修改 A1、原评分器或旧封存请求。**未评分这条候选，未更新历史 12 例成绩，未计入正式 Benchmark。** 本次 1 次请求授权已用尽，后续模型授权余额为 0；不启动 E5，也不自动重复 E4。
