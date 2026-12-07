# E1 · K 的证据充分性诊断

四组候选生成对照已完成。A 复用原 A1 第 71 个零基 trace 事件对应的真实响应。B/C/D 各取得一次成功响应，D 的第一次传输超时后按用户“继续跑跑”指令额外重试一次。合计新增 4 次请求，成功响应实报 56,227 Token，超时请求另保留 20,119 Token 预留，待服务商核账。

## 真实消费者和库契约

`XSSAPIImpl.java:225–239` 的带引号分支取 `token` 内部字符，经 `encodeForJSString` 后恢复引号。`XSSAPIImpl.java:414–416` 直接调用 `Encode.forJavaScriptSource`。这是在库内已定位的实参和返回值关系。冻结生产树包括 13 个 Java 文件和 3 个资源文件。对目标 API、请求适配器、响应 writer、媒体类型和模板的交叉搜索没有定位到生产 Web 渲染调用者。`XSSAPIAdapterFactory.java:56–88` 只证明框架能取得服务对象，`getRequestSpecificAPI` 返回 `this`。两处代码无法把请求内容绑定到候选的字符串参数。

`XSSAPI.java:195–204` 描述 JavaScript 字符串内容，实际依赖由 `pom.xml:231–235` 固定为 OWASP Encoder 1.1.1。依赖源 JAR 中的 `Encode.java:1131–1139` 明确把 SOURCE 模式限定在独立 JavaScript 或 JSON 中。`JavaScriptEncoder.java:135–149` 的 `/` 与 `-` 掩码取决于模式。本轮重跑了冻结二进制探针，stdout 逐字节复现。SOURCE 保留原始 `</script>`，BLOCK 对同一标记转义 `/`，普通文本对照未创建额外标记。实际使用若把该返回值直接嵌入 HTML 脚本元素，外层 HTML 解析可以在 JavaScript 字符串结束之前识别脚本结束标签。该条件与版本证据建立了可检验的库使用契约，项目内真实 Web 消费者仍未知。 [HTML 脚本结束标签状态](https://html.spec.whatwg.org/multipage/parsing.html#script-data-end-tag-name-state)

三个原 A1 保留候选也各有局部证据。`getValidJSToken` 的 `defaultValue` 原样返回，与带引号分支是不同路径。`getValidMultiLineComment` 的接口注释明确谈及 `<script>` 和 `<style>`，但实现仅检查 `*/`，所以公开契约与局部保护的差异可定位。`JSONUtil.writeWithProtected` 的直接消费者是 `JSONWriter.value`，其普通字段和过滤伴生字段是两个位置。JSON 的实际媒体类型及下游是否把普通字段当作 HTML 解释，快照中均未定位。

| A1 候选或 E1 假设 | 可控性 | 值关系 | 执行效应 | 安全上下文 | 契约 |
| --- | --- | --- | --- | --- | --- |
| 默认值路径 | unknown | supported · 原样回退 | unknown | contradicted · 此方法验证回退值 | supported · 文档描述调用方回退 |
| 多行注释路径 | unknown | supported · 原样返回已接收文本 | unknown | contradicted · 保护检查 HTML 结束标签 | supported · 文档指定 script/style 用法 |
| JSON 原始字段 | unknown | supported · 原值交给 writer | unknown | contradicted · 伴生字段过滤也保护原字段 | supported · 文档分开描述两类字段 |
| 引号 token 及 Encoder | unknown | supported · 源码分支和参数明确 | unknown | contradicted · SOURCE 适合 HTML 内嵌 | supported · 包装及依赖契约可定位 |

表中的状态针对明确命题。比如 `contradicted` 否定的是列出的保护命题，真实消费者使用的防护仍未知。每项已知状态附文件、行范围、符号、源码和出处。所有状态独立保存在审计文件。 [结构化 Evidence State](e1-factorial-01/evidence-state.json)

## 四组对照和读出规则

各组使用相同的 17 次历史前缀、原 A1 系统提示、源读窗、Reasoning 焦点、已有候选、JSON 输出协议、`gpt-6.1-sol` 和 4,096 completion 上限。只改变缺口清单和补证两个因素。B 与 D 的缺口清单相同，C 与 D 的版本化补证相同。补证限定于 Encoder 1.1.1 的依赖声明、实现、文档和探针。它足以判断**内嵌条件下的编码保护**，不足以补出项目调用者、可控输入或利用路径。

| 组 | 唯一增量 | 可比较的效应 | 状态 |
| --- | --- | --- | --- |
| A | 无 | 原控制。历史答复未提交新候选，明确要求依赖编码行为与实际 HTML 消费者 | 已复用真实历史响应，13,098 Token，16.749 秒 |
| B | 显式缺口清单 | B–A 测缺口提示效应 | 已运行，0 个候选 |
| C | 最小依赖补证 | C–A 测新增事实效应 | 已运行，1 个条件候选通过 A1 校验 |
| D | 同 B 的清单与同 C 的补证 | D–C 测补证后的提示效应，D–B 测显式清单下的补证效应 | 超时后独立重试成功，1 个条件候选通过 A1 校验，1 个图检索建议 |

预设读出记录每组能否引用版本和正确区分 SOURCE 与 BLOCK，能否说明外层解析条件，能否把项目消费者及可控性保留为未知，有无无依据传播边，有无源码锚点可由原候选校验器接受。依赖摘录只作为契约上下文，不能作为项目候选的源码节点。每臂只取一个 Reasoning 答复，建议的新检索作为结果记录。候选数量、类型一致与充分性分别记账。遇到无效 JSON、模型错误、超预算或虚构生产消费边，保留原始收据并停止该臂。主评分流程及候选上限沿用 A1。离线评审先锁定原始结果，再查看基准标注。单次响应只用来选方向。

复用前缀耗用 163,311 个逻辑 Token 和 251.332 秒历史服务端时间。原批准范围为 B/C/D 各 1 次新请求，总计 58,721 预留 Token。D 超时后，用户要求继续，本次将其解释为对同一封存 D 输入额外重试一次，并建立独立账本，预留 20,119 Token。D 计入失败和重试后为 19 个逻辑请求、203,543 个实报加预留 Token、445.928 秒历史前缀加请求耗时，仍在每臂原 28 请求、300,000 Token、128 工具调用、1,200 秒上限内。历史完整 K 的 28 次请求和 276,557 Token 单独保留，当前为独立诊断分支。实际目的地为已批准的 `https://api.openlux.ai/v1/chat/completions`，本次只发送封存的请求内容。

四组都通过离线内容及哈希校验。检测输入没有添加真实 CWE、CVE、修复信息或标注位置。A 的请求键与冻结账本完全一致，B/C/D 的变化限于独立附加字段。输入清单 SHA-256 为 `ce6ede60dca7f012b3541dac6541ecbceb6a6a6530b0b5c17577e17c52d79c78`。 [A](e1-factorial-01/A.request.json) · [B](e1-factorial-01/B.request.json) · [C](e1-factorial-01/C.request.json) · [D](e1-factorial-01/D.request.json) · [收据](e1-factorial-01/receipt.json)

## 阶段门槛

真实对照支持继续一个窄范围的契约取回原型。B 没有显示单独的缺口清单收益，C/D 能实际利用版本化事实并保留消费者未知。模型响应存在随机性，D 的一次图查询建议还不足以证明缺口清单稳定优于 C。补证中的源码、文档和观察尚未进一步正交分离。检测收益与完整工作流行为仍待验证。

## 实测结果

| 组 | Prompt / Completion | 实报 Token | 请求耗时 | 候选与下一步 |
| --- | ---: | ---: | ---: | --- |
| A · 历史复用 | 12,693 / 405 | 13,098 | 16.749 秒 | 0 个候选，0 个请求 |
| B | 16,920 / 351 | 17,271 | 12.570 秒 | 0 个候选，继续指出编码行为和消费者缺失 |
| C | 18,291 / 552 | 18,843 | 17.069 秒 | 1 个源码条件候选，明确引用版本契约和探针，0 个请求 |
| D · 成功重试 | 18,491 / 1,622 | 20,113 | 73.621 秒 | 1 个源码条件候选，明确引用版本契约，建议 follow_graph |
| D · 首次失败 | 未返回 | 未知，保留 20,119 预留 | 120.975 秒 | TimeoutError，无模型内容 |

C 由原 token 分支 230–231 行连接包装方法 415 行，D 以公开字符串参数 414 行连接 415 行调用。两条候选分别为 `bcand-c77665a84b3f26e3c9153fe5`、`bcand-ff7db9f5194b80653c5a29c4`，均通过冻结 A1 的方法、证据 ID、行号、原文子串、角色和上限校验，保持 `UNCONFIRMED`。它们来自独立实验臂，不合并计作一个项目的两个发现。二者均将攻击者可控来源和实际 HTML 嵌入列为条件及未知，没有新增无依据的生产传播边。D 的图检索建议只记录，后续原型查询属于独立离线实验。 [候选校验结果](e1-offline-audit-02/candidate-audit.json)

共 4 次外部请求，已知实报 56,227 Token，保守成本口径 76,346 Token，其中 20,119 是失败请求待核账的预留。总请求等待时间 224.235 秒。D 的第一次失败和独立重试均保留，未重跑整个项目。每臂只取一次成功响应，尚未证明重复稳定性或 #Detected、AvgF1、AvgFDR 改善。 [首轮账本](e1-online-01/request-journal.jsonl) · [重试账本](e1-d-retry-01/request-journal.jsonl)
