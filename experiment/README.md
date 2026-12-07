# Java 静态漏洞检测实验

这里是唯一的日常实验代码入口。完整情况见 [实验报告](EXPERIMENT_REPORT.md)。

当前代码可以导入、核验静态输入和初始化控制器。效果验收状态为 **未通过**：全文件验证仍有 22 项失败，最新公开样本 P1 的 F1 为 0；真实模型复核与补查操作保留原安全中止状态。

## 目录

```text
experiment/
  run.py                    统一入口
  requirements.txt          固定的运行依赖
  config.p1.lab.json        已有 P1 静态输入的位置与身份
  STATUS.json               当前开发状态与预算
  README.md
  EXPERIMENT_REPORT.md
  runtime/                  当前主流程及必要资源
  _build.json               内部版本记录
```

历史分支、一次性诊断脚本、边界测试副本、详细校验表和运行证据已经归档。日常修改只针对本目录；仓库其他已有研究源码和 Git 改动保留。

## 本地

Python 3.10 或更高版本，在仓库根目录运行：

```powershell
python -m pip install -r experiment/requirements.txt
python experiment/run.py selfcheck
```

`config.p1.lab.json` 指向实验室已有数据；本地导入检查不要求复制整个数据集。新增项目配置只能包含当前源码、合法静态产物及运行配置，不得加入真实 CWE、补丁或标注位置。

## 实验室

代码目录：`/home/dcj/java_vuln_work1/fasttrack-open-world-20261120/current`。

```bash
cd /home/dcj/java_vuln_work1/fasttrack-open-world-20261120/current
PY=/home/dcj/java_vuln_work1/vecho-reproduction/.venv/bin/python
$PY -B run.py selfcheck
$PY -B run.py preflight
```

需要检查控制器能否完整初始化时，输出目录必须新建且放在代码目录之外：

```bash
$PY -B run.py initialize --output ../runs/my-initialization-check
```

该命令不调用模型、不执行完整检测、不生成漏洞检出结论。数据、数据库、静态导出和依赖材料继续按只读方式复用。

`run` 保留实际主流程入口，遵循 `STATUS.json` 中既有的验证状态、模型操作中止和预算；目前不启动付费检测。本次整理不会把测试失败或中止状态改成通过。

## 维护

本地代码是修改源，实验室执行同一份代码。运行结果统一放到实验室 `runs/`，不写回代码目录。历史实验位于实验室 `archive/`；原路径保留兼容链接，使旧收据和冻结数据仍能定位。

本地回滚归档：`F:\ForGithub\java-vuln-research-archive\20261127`。旧实验报告、测试和校验记录可从该目录恢复。内部源码与产物身份校验仍用于防止混用不同修订；详细校验清单不再堆放在日常代码区。
