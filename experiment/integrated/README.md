# R2 Explorer 与最新代码

两份代码分别放在独立目录中，各自携带运行依赖：

| 目录 | 内容 | 入口 |
| --- | --- | --- |
| [r2_explorer/](r2_explorer/README.md) | R2 Explorer、执行调度、HECV Investigator 协作及原始候选核心 | `runtime/src/java_vuln_research/work1_agent/r2_hecv_run.py` |
| [latest/](latest/README.md) | 最新 Root21／BehaviorFirst 整理版 | `run.py` |

两条调用链独立保留，没有把旧 R2 调度和新 BehaviorFirst 调度混接。两个目录均包含各自所需的源码、查询、模式及依赖说明，不通过导入另一个目录来运行。

本次只在本地归置代码，未修改原有 `experiment/` 入口、归档或服务器代码，没有调用模型。服务器 `current/` 仍对应原来的 Root21 整理版，尚未同步这里新增的双目录布局。

## 离线检查

在仓库根目录执行：

```powershell
python experiment/integrated/r2_explorer/run.py selfcheck
python experiment/integrated/latest/run.py selfcheck
```

代码归置与导入检查不代表检测效果通过。最新分支仍保留22项验证失败及已有模型操作中止；R2 分支没有在本次重新完成端到端验收。完整历史情况见 [最新分支实验报告](latest/EXPERIMENT_REPORT.md)。
