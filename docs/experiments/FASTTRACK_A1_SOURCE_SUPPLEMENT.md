# FastTrack A1 一次源码补读

现有 `run_dag` 的 `--benchmark-first --fasttrack A1` 接受一个默认关闭的 `--a1-supplement`。按原冻结配置传入主链预算、模型、静态产物和 `--r12-implementation`，启用时使用新输出目录和新请求账本。主链配置的原请求、Token、工具和时间限额照常生效。省略开关时沿用原来的输出布局和调用路径。

OpenLux 调用使用已有成功记录对应的 OpenAI SDK，默认 read/connect/write/pool 超时为 180/15/30/15 秒，SDK 和调度包装层均为零传输重试。主链、补读 Reasoning 和补读 Verification 共用该传输实现。显式 `--timeout` 可指定读取等待，增量请求的等待受增量剩余时间约束。传输错误记录异常类别、等待时间及有效配置；失败请求 usage 未知时仍保留预算预留。

主链完成后，`a1_only/` 包含原始运行产物、账本和校验清单。补读沿用原 Discovery 清单的分组轮转顺序，按方法声明去重。实际请求账本与主链请求轨迹匹配后才计算源码曝光，签名、索引条目和未发出的源码不计入。选中的入口只允许一次现有安全读取，最多 80 行和 12,000 字节的序列化证据，不查询关系。输出记录实际行范围、截断及未查关系。

增量单独预算为 48,000 Token 和 240 秒，最多一次 Reasoning、一次原 Verification。发送前根据待发的实际上下文和原角色提示估算，启用原 Verification 时保留 32,000 Token。Verification 成形后按实际上下文再次准入。未结算请求的预留保留在账本。原主链不用为增量预留额度。新增检索或 lead 写入未决记录。

`a1_plus/benchmark-candidates.jsonl` 以原主链保留文件的完整字节开头，再追加符合原候选规则和剩余容量的新增路径。增量复用原候选和 Verification 函数，仅验证新候选。容量拒绝、验证未完成和其他提议状态均写入 `incremental_proposals.json`。原 Verification 保留的路径仍为 `UNCONFIRMED`。

`supplement.json` 记录是否启动、源码是否送达、可观察证据引用、候选状态及主链和增量账本。没有收到响应的请求会保留送达未知状态。主链不完整、预算跳过、增量异常或验证不完整分别有状态，正常补读结束可以是零增量路径。

完成检测并生成总 `SHA256SUMS` 后，可单独运行原 IRIS 评分入口。它先校验检测封存和源码、静态输入哈希，之后才读取标签。评分目录须位于检测目录和源码树之外。原评分器按冻结 SHA-256 校验。

```text
python -m agentic_detection.fasttrack_supplement_score --root <已封存检测目录> --source <冻结源码> --dataset <标签数据集> --project-file <单例评分绑定JSON> --reference <原IRIS评分器> --output <新的评分目录>
```

将仓库 `src` 和 `reproduction` 加入 Python 模块搜索路径。结果包含两臂原始 IRIS 计数、位置命中、CWE 一致位置命中、语义状态和模型实际收到的目标源码范围。增量异常时主链仍可独立评分。跳过补读时两份检测输出相同，报告保留跳过状态。
