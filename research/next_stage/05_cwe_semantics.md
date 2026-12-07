# CWE 语义校验离线诊断

已实现默认只产生诊断的 cwe_diagnostic，使用五维 Evidence State 和机制类型检查可控输入、实际消费、被破坏的安全条件与源码锚点。已知状态必须有证据，缺口未闭合返回 type_unresolved。该组件依赖输入状态的准确性，尚未实现从任意源码自动证明全部条件。

| CWE | 必须能核实的区分依据 |
| --- | --- |
| CWE-22 | 输入影响路径，且有证据违反预期目录或路径边界 |
| CWE-78 | 实际启动系统进程，且外部输入影响命令或参数的解释 |
| CWE-79 | 实际 Web 消费者、解释上下文和缺失或不适用的中和机制 |
| CWE-94 | 可控输入影响代码语法或代码解释行为 |

K 的三个历史候选和一个编码假设共四个对象均返回 type_unresolved，共同缺口为 controllability 与 execution_effect。局部编码关系和接口契约已有依据，实际外部输入与生产消费位置仍未知。E1 C/D 的条件候选通过 A1 较宽的源码假设协议，诊断组件的未决状态单独保存，不直接删除候选。 [四项诊断](e2-e3-offline-01/cwe-diagnosis.json)

D 的 FilePath 操作和 M 的原生加载仍不足以直接决定漏洞类型。D/M 尚未形成与 K 同样完整的五维状态，本轮只复用已知缺口。回归确认 System.load、Runtime.exec 及无实际消费者的 Web 上下文单独出现时不会产生确定类型。 [原型](evidence_retrieval.py) · [回归](test_evidence_retrieval.py)
