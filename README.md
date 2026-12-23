# OMC QwenWork OAuth

Sign in to your QwenWork account from [Oh My CPA](https://github.com/WizisCool/oh-my-cpa) or a plugin-enabled [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) installation. No separate proxy service or custom plugin UI is required.

[English](README.md) · [简体中文](README.zh-CN.md)

## Features

- **PKCE OAuth device login**: Authorize in your browser and automatically persist credentials in the host auth store.
- **Credential file import**: Import existing QwenWork OAuth JSON files (or optional Windows desktop client local state) directly through the panel's credential import flow.
- **Live model discovery**: Fetches each account's active QwenWork model catalog dynamically (with a 15-minute cache; static fallback catalogs are 15 models for `qwenwork` and 3 routing tiers for `qwenwork-intl`: `qwork-auto`, `qwork-advanced`, `qwork-ultimate`).
- **OpenAI-compatible execution**: Streaming SSE and non-streaming Chat Completions with automatic 2-hour MaaS session ticket caching and single-retry renewal on 401/403.
- **Normalized quota display**: Plan tier, available/total credit summary, and Daily / Monthly / Other credit progress buckets with exact reset times in the native panel.
- **No custom plugin UI**: Exposes only embedded static icons and the public `omc.json` declaration.

## Configuration

```yaml
plugins:
  enabled: true
  configs:
    omc-qwenwork-oauth:
      enabled: true
      # model_prefix: "qwenwork" # optional prefix; leave empty to expose unprefixed model IDs
      # auth_dir: ""           # optional Windows QwenWork desktop data dir
      # base_url: ""           # optional HTTPS MaaS base URL override
      # allowed_hosts: []      # optional additional trusted HTTPS hostnames
```

## Sign in

### OAuth (Recommended)

1. Open **OAuth Management** in your panel and choose **QwenWork** (`gateway.qwenwork.cn`) or **QwenWork Intl** (`gateway.qwenwork.ai`).
2. Open the authorization link in your browser and complete sign-in.
3. If the browser prompts to open `qwenwork-cn://` (CN) or `qwenwork://` (Intl), you can cancel it; the panel finishes polling automatically and saves `qwenwork-<uid>.json` or `qwenwork-intl-<uid>.json`.

### Credential File Import

You can import an existing `qwenwork-*.json` or `qwenwork-intl-*.json` OAuth credential file directly in your panel. For CN accounts on Windows, you can also import a `qwenwork-local.json` file with `"auth_kind": "local"` and `"auth_dir"` pointing to `%APPDATA%\QwenWorkCN` to read the local desktop login without rotating its refresh token (`local` import is not supported for `qwenwork-intl`).

## Quota

- **Enterprise / team shared pools**: Displays the shared pool remaining ratio under the localized monthly window (`30d`) with a three-part description (`Team <remaining> left · Total <total> · Self <used> used`) and the plan's renewal date.
- **Personal plans**: Reports `Daily` (`daily`), `Monthly` (`30d`), and `Extra` wallet buckets with exact reset times derived from `active_wallets` and plan metadata. Falls back to account summary metrics if the wallet endpoint is unavailable.
- **Read-only**: Quota fetches never trigger token refresh and never fabricate full or empty quota on upstream errors.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development, tests and builds, and [AGENTS.md](AGENTS.md) for repository conventions.

## Acknowledgments

Thanks to the [magpie-community/plugins](https://github.com/magpie-community/plugins/tree/main/packages/qoder) contributors. Their QwenWork implementation served as the reference for preserving team identity during token refresh, discovering models per account, and handling Kimi tool calls.

## License

[MIT](LICENSE). Third-party notices: [NOTICE.md](NOTICE.md).
