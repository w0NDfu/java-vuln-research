# 最新 Root21／BehaviorFirst 代码

这里独立存放最新整理版代码，复制自原 experiment/ 当前运行版本。原主流程、输入配置、模型操作中止及预算保持不变。R2 Explorer 独立存放在相邻的 [r2_explorer/](../r2_explorer/README.md) 目录中。

## 主要代码

- [统一入口](run.py)
- [主控制器](runtime/src/java_vuln_research/work1_agent/open_world/behavior_controller.py)
- [性质推断](runtime/src/java_vuln_research/work1_agent/open_world/invariant_inference.py)
- [调查调度](runtime/src/java_vuln_research/work1_agent/open_world/investigation_planner.py)
- [条件静态论证](runtime/src/java_vuln_research/work1_agent/open_world/conditional_static.py)
- [完整实验报告](EXPERIMENT_REPORT.md)

runtime/src/ 包含本入口所需的141个项目模块，还包含原始候选适配核心、查询、模式及上下文编码。

## 使用

在本目录执行：

```powershell
python -m pip install -r requirements.txt
python run.py selfcheck
```

config.p1.lab.json 仍指向实验室的只读静态输入。本地导入检查不要求复制数据；preflight 和 initialize 需要配置中的实际输入可用。初始化输出目录必须放在代码目录之外：

```text
python run.py preflight --config config.p1.lab.json
python run.py initialize --config config.p1.lab.json --output <新建的外部输出目录>
```

当前仍有22项验证失败，P1 的 F1 为0，模型运行保留 BLOCKED_FOR_HUMAN_REVIEW。复制到新目录没有解除这些状态。该双目录布局本次只在本地建立，未同步到服务器。
