# OpenLux 连接诊断及客户端修正

本次为独立连接检查，非检测实验。未修改已冻结的 BASE/V2-R1 配置、代码快照、请求账本或历史费用。

## 已确认事实

- 官方令牌页给出的 OpenAI 兼容 Base URL 为 `https://api.openlux.ai/v1`，与原配置一致。
- 实验室服务器保存的 Key 与控制台中已启用的令牌匹配；令牌仍有额度，没有模型或 IP 限制。
- 从同一实验室服务器，携带同一 Key 调用 `GET /v1/models`，3.18 秒返回 HTTP 200；328 个可用模型中包含 `gpt-6.1-sol`。
- 两次短超时生成检查分别在 45.69 秒、46.51 秒读取超时，没有收到完整结果，usage 未知。控制台存在对应的非流式模型通道错误记录，显示约 90 秒处理时间。
- 保持 Key、Base URL、模型及提示不变，将客户端读取等待改为 180 秒后，98.33 秒返回 HTTP 200、`OK`、`finish_reason=stop`。实际报告 usage 为 prompt 4,227、completion 5、total 4,232，其中缓存读取 3,861。请求 ID 为 `0eee5326-9981-48a5-9fcc-839ed742258e`。

因此可确认鉴权、地址、模型名和基本网络连接正常。45 秒不足以覆盖当前通道的实测非流式响应等待时间。平台日志同时存在更长的失败和成功请求，不能据单次成功保证所有上游请求稳定，也不能推定历史 120 秒超时均可恢复。

## 修正

独立脚本 `research/next_stage/openlux_connection_check.py` 使用已有 OpenAI SDK，默认读取超时 180 秒、连接超时 15 秒、写入/连接池等待分别 30/15 秒，`max_retries=0`。每次只发送一个检查请求，输出上限 128 completion Token。只有实际得到 `OK` 和正常停止才报告生成检查成功；超时保留 usage 未知，不报告零成本。另支持不生成内容的 `--models-only`。

```python
client = OpenAI(
    api_key=existing_key,
    base_url="https://api.openlux.ai/v1",
    timeout=httpx.Timeout(180.0, connect=15.0, write=30.0, pool=15.0),
    max_retries=0,
)
```

运行示例，密钥从现有环境或指定 `.env` 读取，不出现在命令行中：

```text
python research/next_stage/openlux_connection_check.py --env-file /path/to/existing.env
```

语法解析与 `--help` 检查通过。保存后的脚本实际运行一次，63.52 秒返回 HTTP 200、`OK`、`finish_reason=stop`；usage 为 prompt 5,711、completion 5、total 5,716，缓存读取 3,844，请求 ID 为 `3326f577-8b2f-4028-821d-d688118675d6`。本次定位与脚本验证两次成功生成共报告 9,948 Token；侧对话先前两次短超时请求的 usage 仍未知，没有按零成本处理。

实际脚本验证收据单独保存在 `results/openlux-connection-20261111/side-01/check-01.json`，原始服务端副本位于实验室 `/home/dcj/java_vuln_work1/vecho-reproduction/openlux-connection-20261111/side-01/`。

接入依据为 [OpenLux 官方入门说明](https://doc.openlux.ai/en/tutorials/00-intro)、[令牌接入页](https://www.openlux.ai/console/token) 和 [调用日志](https://www.openlux.ai/console/log)。未更换模型、路由分组、Key 或账户设置。
