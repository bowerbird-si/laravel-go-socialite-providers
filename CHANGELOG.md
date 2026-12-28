# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-socialite-providers v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-socialite-providers@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-socialite-providers v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-socialite-providers v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-socialite-providers@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-socialite-providers v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-14

Requires Go 1.27 and `go.laravel.com` v0.3.0 (for the `laravelsocialite` adapter package).

### Added

- Zero-dependency pure-Go core package (`github.com/bowerbird-si/laravel-go-socialite-providers`, builds on `GOARCH=386`):
  - Extensible `Manager` with built-in resolution for 11 social login drivers (`google`, `github`, `slack`, `slack-openid`, `facebook`, `azure`, `okta`, `gitlab`, `twitch`, `discord`, and `twitter`) plus custom `Extend` factories.
  - OAuth 2.0 engine (`OAuth2Provider`) with CSPRNG 256-bit CSRF `state` and constant-time pre-I/O verification, PKCE `S256` defaults with RFC 7636 verifier validation, scope deduplication, strict extension parameter checks blocking reserved OAuth keys and PHP form-variable aliases, and refresh-token exchange (`RefreshToken`).
  - OAuth 1.0a engine (`OAuth1Provider`, `twitter`) with RFC 5849 HMAC-SHA1 signing (excluding `oauth_signature` from URI and explicit params), exact `oauth_callback_confirmed=true` enforcement, streaming linear form-body parsing, constant-time `oauth_token` binding, and unconditional stored-token clearing.
  - Hardened pure-Go `HTTPTransport` with package-owned TLS 1.2+ connection pool isolated from `http.DefaultTransport`, per-owner transport settings, HTTPS-only defaults, disabled redirects and auto-decompression, connect/request timeouts, 1 MiB response body cap, and fixed-category secret-free transport errors.
  - Redacted `Secret` and diagnostic formatting (`String`, `GoString`, `Format`, `LogValue`, `MarshalJSON`) across all secret-bearing types and provider values/pointers.
- Laravel for Go v0.3.0 adapter (`github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite`):
  - `Package`, `Config` (including `*_APP_ID`/`*_APP_SECRET` and `<DRIVER>_*` environment loading with `"false"` sentinel handling), `BuildManagerForEnv` and `Package.Register` enforcing `APP_ENV=testing` for insecure/test transports, and context helpers (`ManagerFrom`, `OAuth2From`, `OAuth1From`, `DriverFrom`, `ConfigFrom`).
- 50 PHP 8.4 conformance fixtures (synced from `bowerbird-si/laravel-rust-socialite-providers`), 3 Go fuzz targets with committed corpora, user documentation under `docs/`, and `design/threat-model.md`.
