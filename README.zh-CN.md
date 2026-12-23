# OMC QwenWork OAuth

将 **千问办公（QwenWork）** 接入 [Oh My CPA](https://github.com/WizisCool/oh-my-cpa) 或支持原生插件的 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)。无需额外独立服务，也不包含自定义插件 UI，所有登录与额度均原生呈现于管理面板。

[English](README.md) · [简体中文](README.zh-CN.md)

## 特性

- **PKCE OAuth 设备码登录**：浏览器完成授权后自动轮询并在宿主目录落盘凭证。
- **支持凭证文件导入**：支持在 OMC / CPA 面板直接导入 QwenWork OAuth 凭证 JSON；在 Windows 上也兼容 `auth_kind: "local"` 本机客户端登录态导入。
- **动态模型发现**：按账号实时拉取千问办公当前开放的模型目录（内置 15 分钟缓存；`qwenwork` 静态兜底 15 个模型，`qwenwork-intl` 静态兜底 3 个路由档位：`qwork-auto`、`qwork-advanced`、`qwork-ultimate`）。
- **OpenAI 兼容模型执行**：支持流式 SSE 与非流式 Chat Completions，内置 2 小时 MaaS 临时票缓存与 401/403 自动重换票重试。
- **标准化额度展示**：通过原生 `quota_provider` 接口输出套餐层级、总可用积分摘要以及每日 / 月度 / 其他积分分桶与精确重置时间。
- **无自定义插件 UI**：仅提供内嵌静态图标与公开 `omc.json` 多语言声明，无额外管理面暴露。

## 配置示例

```yaml
plugins:
  enabled: true
  configs:
    omc-qwenwork-oauth:
      enabled: true
      # model_prefix: "qwenwork" # 可选前缀；留空则直接暴露原始模型 ID
      # auth_dir: ""           # 可选，Windows 千问办公客户端目录（仅本机导入模式使用）
      # base_url: ""           # 可选，覆盖换票返回的 MaaS HTTPS 地址
      # allowed_hosts: []      # 可选，附加受信任的 HTTPS 域名白名单
```

## 登录与导入

### OAuth 设备码登录（推荐）

1. 在面板的 **OAuth 管理** 中选择 **QwenWork**（国内站 `gateway.qwenwork.cn`）或 **QwenWork Intl**（国际站 `gateway.qwenwork.ai`）；
2. 在浏览器打开授权链接并完成账号登录；
3. 浏览器提示打开 `qwenwork-cn://`（国内站）或 `qwenwork://`（国际站）时直接取消即可，面板会自动完成轮询并保存 `qwenwork-<uid>.json` 或 `qwenwork-intl-<uid>.json`。

### 凭证文件导入

可在面板中直接导入已有的 `qwenwork-*.json` 或 `qwenwork-intl-*.json` OAuth 凭证文件。国内版 Windows 用户也可以导入包含 `"auth_kind": "local"` 与 `"auth_dir"` 的 `qwenwork-local.json`，实时读取本机千问办公登录态，不复制文件也不轮换 refresh token（`qwenwork-intl` 不支持 `local` 导入）。

## 额度展示

- **企业 / 团队共享池**：在本地化月度窗口（`30d`）下展示共享池剩余比例与到期时间，并在描述中以三段式清晰标明团队剩余、团队总额与个人已用（`Team <剩余> left · Total <总额> · Self <已用> used`）。
- **个人版钱包**：按 `daily`、`30d`、`Extra` 分桶展示每日、月度及其他积分进度与精确重置时间；钱包接口不可用时自动降级展示账户总额摘要。
- **只读安全**：额度查询绝不触发静默刷新，上游失败时绝不伪造满额或零额。

## 开发与构建

请参阅 [CONTRIBUTING.md](CONTRIBUTING.md) 了解测试、构建与发布流程，参阅 [AGENTS.md](AGENTS.md) 了解仓库约定。

## 致谢

感谢 [magpie-community/plugins](https://github.com/magpie-community/plugins/tree/main/packages/qoder) 的贡献者。本插件在刷新令牌时保留团队身份、按账号动态获取模型列表和处理 Kimi 工具调用方面，参考了该项目的千问办公实现。

## 许可

[MIT](LICENSE)。第三方许可声明见 [NOTICE.md](NOTICE.md)。
