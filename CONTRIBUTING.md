# Contributing

## Prerequisites

- Go 1.27+ with CGO enabled (`gcc` / `clang` / `mingw-w64` for Windows cross-builds)
- Python 3.10+

## Local Verification

```sh
cd go && go mod download && cd ..
make test vet
(cd go && GOPROXY=off GOSUMDB=off go test -race -count=1 ./...)
make package
```

`make build` automatically runs `.github/scripts/smoke-native.py` when building for the host platform, verifying C ABI initialization, registration metadata, embedded logo/SVG/descriptor resources, and zero host callbacks during static reads.

## Release Versioning

Update `pluginVersion` in `go/dispatch.go` and `plugin_version` in `go/assets/omc.json` together to the exact `X.Y.Z` release version, then tag `vX.Y.Z`.
