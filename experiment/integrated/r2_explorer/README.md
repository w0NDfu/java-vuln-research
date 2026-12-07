# R2 Explorer

这里保留 R2 Explorer 与 HECV Investigator 的独立协作实现，来自归档中的完整 R2 分支。原算法、提示、候选接纳和预算代码保持原样。

## 主要代码

- [R2 运行入口](runtime/src/java_vuln_research/work1_agent/r2_hecv_run.py)：构建 Explorer、Investigator、历史账本与执行控制器。
- [Explorer 调度](runtime/src/java_vuln_research/work1_agent/a1_execution.py)：`ExecutionController`。
- [原始探索推理](runtime/src/java_vuln_research/work1_agent/benchmark.py)：`BenchmarkRun.explore`。
- [HECV 协作](runtime/src/java_vuln_research/work1_agent/r2_hecv.py)：`PeerController`。
- [原始候选核心](runtime/frozen-r12-benchmark.py)：保留原实现与身份。

`runtime/src/` 中包含这条入口所需的50个项目模块，`runtime/` 同时包含查询、模式、提示及上下文编码。输入数据、历史 SQLite 账本、静态导出和版本绑定依赖材料仍由原接口通过参数提供，不复制到源码目录。

## 检查入口

在本目录运行：

```powershell
python -m pip install -r requirements.txt
python run.py selfcheck
python run.py help
```

`selfcheck` 检查本目录的源码导入及原始探索核心加载；`help` 展示原 R2 命令行参数，两者均不调用模型。实际 R2 运行函数仍保留在原模块中，本次没有启动它。

本分支保留历史预算语义，没有自动套用最新 Root21 分支的参数。原实验的模型操作中止及未完成验收仍需处理；本次归置不新增模型授权、不重置账本，也不宣称历史分支已重新验收。
