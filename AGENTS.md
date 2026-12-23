# AGENTS.md

## Scope and purpose

OMC QwenWork OAuth provides QwenWork authentication, OpenAI-compatible execution, and normalized quota display for Oh My CPA and CLIProxyAPI. Keep deployment addresses, local paths, real credentials, and instance records out of this repository.

## Language and documentation

- English is the default for source code, comments, tests, and documentation. Chinese documentation belongs in `*.zh-CN.md` and localized entries in `go/assets/omc.json`.
- Keep `README.md` and `README.zh-CN.md` aligned and user-facing.

## Required contracts

- **Identity**: Display name `OMC QwenWork OAuth`; plugin/artifact ID `omc-qwenwork-oauth`; provider identifiers `qwenwork` and `qwenwork-intl`.
- **No custom plugin UI**: `management_api` serves only static embedded assets under `/v0/resource/plugins/omc-qwenwork-oauth/` (`logo.png`, `qwenwork.svg`, `omc.json`). Static handlers must never access credentials or the network.
- **Host transport & security**: Route upstream HTTP and SSE through CPA host callbacks (`host.http.do`, `host.http.do_stream`). Enforce HTTPS, trusted domain allowlists, and non-private DNS resolution via `HostPolicy`. Never echo upstream bodies or tokens in error messages.
- **Quota**: `quota.fetch` is strictly read-only (never calls refresh), never fabricates full or empty quota on upstream failure, and updates observed peak baselines atomically under a mutex.
- **Versioning**: Keep `go/dispatch.go`'s `pluginVersion` and `go/assets/omc.json`'s `plugin_version` equal as exact `X.Y.Z`.

## Verification

```sh
(cd go && go mod download)
make test vet
(cd go && GOPROXY=off GOSUMDB=off go test -race -count=1 ./...)
make package
```
