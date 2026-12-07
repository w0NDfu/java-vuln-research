# 独立自动重跑收据

本目录对应服务器 `discovery-v2-r1-20261111/run-02`。上一批 `run-01` 的结果和费用不混入本批指标。六项均已封存为 PARTIAL，原因均为请求读取超时。权威离线统计为 `remote-metadata-02/batch-01/scoring-02/results.json`，并附 `final-audit-02.json` 和 `model-request-accounting-02.json`。第一版汇总保留，不用其中“完整配对”标记判断实验完成。

授权依据为操作者在首批服务器重启及封存故障披露后明确要求“自动重跑”。本批最多六项完整运行、168 模型请求、1,290,000 新增 Token；每运行 215,000 Token、28 请求、128 工具执行、1,200 秒、completion 4,096，传输重试为 0。未因授权自动扩大样本或循环重跑。

新增封存修复在独立目录 `research/next_stage/discovery_v2_r1_rerun/`；原 R1 的 349 文件保持不变。检测协议及 Worker 安全策略未修改。
