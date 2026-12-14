# laravel-go-socialite-providers

Go port of `socialiteproviders/manager` v4.10.0 and `laravel/socialite` v5.33.0 with 11 built-in OAuth 2.0 and OAuth 1.0a social login drivers.

The root `socialiteproviders` package uses only the Go standard library and provides the OAuth 2.0 and OAuth 1.0a engines, `Manager`, and hardened `HTTPTransport`. The `laravelsocialite` package integrates with Laravel for Go `v0.3.0`, verified against 50 PHP 8.4 fixtures.

Community package, not affiliated with Laravel.

## Start here

| If you want to… | Read |
| --- | --- |
| Install the module, configure environment variables, and run your first sign-in flow | [Getting started](getting-started.md) |

## Guides and recipes

| If you want to… | Read |
| --- | --- |
| Compare all 11 built-in drivers, default scopes, PKCE defaults, and options | [Built-in drivers](drivers.md) |
| Follow end-to-end recipes for OAuth 2.0, OAuth 1.0a, enterprise logout, extensions, and tests | [Cookbook](cookbook.md) |

## Security and troubleshooting

| If you want to… | Read |
| --- | --- |
| Review CSRF, PKCE, URL validation, transport limits, and application obligations | [Security](security.md) |
| Diagnose sentinel errors, `"false"` env sentinels, protocol mismatches, and PKCE failures | [Troubleshooting](troubleshooting.md) |

## Migration

| If you want to… | Read |
| --- | --- |
| Map `socialiteproviders/manager` and `laravel/socialite` calls and PHP differences to Go | [Migrating from PHP](migrating-from-php.md) |

## Packages and design documents

- `github.com/bowerbird-si/laravel-go-socialite-providers` (`package socialiteproviders`): framework-free pure-Go core with zero third-party dependencies (`Manager`, `OAuth2Provider`, `OAuth1Provider`, all 11 built-in driver builders, `HTTPTransport`, and `Secret`).
- `github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite`: thin Laravel for Go `v0.3.0` package (`New`, `Config`, `ManagerFrom`, `DriverFrom`, `OAuth2From`, `OAuth1From`).
- For full OpenID Connect discovery, JWKS caching, and ID token JWT signature verification, see [`laravel-go-oidc`](https://oss.bowerbird.si/go-oidc/).
- Specification, threat analysis, and parity tracking live in [design/SPEC.md](../design/SPEC.md), [design/threat-model.md](../design/threat-model.md), [parity.toml](../parity.toml), and [SECURITY.md](../SECURITY.md).
