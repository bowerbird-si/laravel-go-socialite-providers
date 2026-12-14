# Specification: `laravel-go-socialite-providers`

## Purpose

`laravel-go-socialite-providers` is a Go port of
[`socialiteproviders/manager`](https://github.com/SocialiteProviders/Manager) (`4.10.0`, commit
`65ad770276875682e246e5435566146bf0baebf2`) together with 11 built-in social login drivers
grounded in [`laravel/socialite`](https://github.com/laravel/socialite) (`v5.33.0`, commit
`8032bb1fa9d74aae54438f216e4d45db90d27ea9`) and
[`SocialiteProviders/Providers`](https://github.com/SocialiteProviders/Providers) (commit
`2f88b1ccfb044b7c9507dde3346247c584cd0481`).

All three upstream projects are MIT-licensed. Their verbatim licence notices are kept in `NOTICE`.

## Architecture

The Go module `github.com/bowerbird-si/laravel-go-socialite-providers` splits into two packages:

1. **Core package (`package socialiteproviders`, module root):** framework-free pure Go using only
   the Go standard library (zero third-party dependencies, builds cleanly on `GOARCH=386`):
   - Normalized `SocialUser`, redacted and clearable `Secret`, `ProviderCredentials`,
     `OAuth2Authorization`, `OAuth2Token`, `OAuth1RequestToken`, `OAuth1Authorization`,
     `DriverConfig`, and sentinel/typed errors (`errors.Is` / `errors.As`).
   - Pluggable `Transport` interface (`TransportFunc`) and hardened default `HTTPTransport`
     backed by `net/http` and `crypto/tls` (TLS 1.2+, HTTPS-only by default, redirects disabled,
     automatic gzip decompression disabled, connect and request timeouts, 1 MiB streaming body cap).
   - OAuth 2.0 (RFC 6749 + RFC 7636 PKCE `S256`) engine (`OAuth2Provider`, `OAuth2Spec`).
   - OAuth 1.0a (RFC 5849 HMAC-SHA1) engine (`OAuth1Provider`, `OAuth1Spec`).
   - All 11 built-in drivers: `google`, `github`, `slack`, `slack-openid`, `facebook`, `azure`,
     `okta`, `gitlab`, `twitch`, `discord`, and OAuth 1.0a `twitter`.
   - Thread-safe, extensible `Manager` with `Configure`, `Extend`, `Driver`, `OAuth2`, `OAuth1`,
     and `ActiveDrivers`.
2. **Laravel for Go adapter (`package laravelsocialite`, `laravelsocialite/`):** thin adapter on
   `go.laravel.com v0.3.0`:
   - `Config` loading standard and BookStack-compatible environment variables (`APP_URL`,
     `<DRIVER>_APP_ID`/`<DRIVER>_CLIENT_ID`, `<DRIVER>_APP_SECRET`/`<DRIVER>_CLIENT_SECRET`,
     `<DRIVER>_REDIRECT_URI`, plus driver-specific variables).
   - `Package` implementing `laravel.Package`, registering the per-application `Manager` service,
     enforcing `APP_ENV=testing` for marked test transports or insecure HTTP, and supporting
     `Extend` and custom transports.
   - Context accessors `ManagerFrom`, `ConfigFrom`, `DriverFrom`, `OAuth2From`, `OAuth1From`.

## Driver Matrix

| Driver | Protocol | Authorization URL | Token URL | Userinfo URL | Default scopes (sep) | Default PKCE |
| --- | --- | --- | --- | --- | --- | --- |
| `google` | OAuth 2.0 | `https://accounts.google.com/o/oauth2/auth` | `https://www.googleapis.com/oauth2/v4/token` | `https://www.googleapis.com/oauth2/v3/userinfo?prettyPrint=false` | `openid profile email` (` `) | On (`S256`) |
| `github` | OAuth 2.0 | `https://github.com/login/oauth/authorize` | `https://github.com/login/oauth/access_token` | `https://api.github.com/user` (+ `/user/emails` fallback) | `user:email` (`,`) | On (`S256`) |
| `slack` | OAuth 2.0 | `https://slack.com/oauth/v2/authorize` | `https://slack.com/api/oauth.v2.access` | `https://slack.com/api/users.identity` | `identity.basic,identity.email,identity.team,identity.avatar` (`,`, in `user_scope`) | Off (opt-in) |
| `slack-openid` | OAuth 2.0 | `https://slack.com/openid/connect/authorize` | `https://slack.com/api/openid.connect.token` | `https://slack.com/api/openid.connect.userInfo` | `openid email profile` (` `) | On (`S256`) |
| `facebook` | OAuth 2.0 | `https://www.facebook.com/v23.0/dialog/oauth` | `https://graph.facebook.com/v23.0/oauth/access_token` | `https://graph.facebook.com/v23.0/me` (+ `fields`, `appsecret_proof`) | `email` (`,`) | Off (opt-in) |
| `azure` | OAuth 2.0 | `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize` | `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` | `https://graph.microsoft.com/v1.0/me` | `User.Read` (` `) | On (`S256`) |
| `okta` | OAuth 2.0 | `{base_url}/oauth2/{auth_server_id/}v1/authorize` | `{base_url}/oauth2/{auth_server_id/}v1/token` | `{base_url}/oauth2/{auth_server_id/}v1/userinfo` | `openid profile email` (` `) | On (`S256`) |
| `gitlab` | OAuth 2.0 | `{instance_uri}oauth/authorize` | `{instance_uri}oauth/token` | `{instance_uri}api/v4/user` | `read_user` (` `) | On (`S256`) |
| `twitch` | OAuth 2.0 | `https://id.twitch.tv/oauth2/authorize` | `https://id.twitch.tv/oauth2/token` | `https://api.twitch.tv/helix/users` (`Client-Id` header) | `user:read:email` (` `) | Off (opt-in) |
| `discord` | OAuth 2.0 | `https://discord.com/api/oauth2/authorize` | `https://discord.com/api/oauth2/token` | `https://discord.com/api/users/@me` | `identify email` (` `) | On (`S256`) |
| `twitter` | OAuth 1.0a | `https://api.twitter.com/oauth/authenticate` | `https://api.twitter.com/oauth/request_token` / `access_token` | `https://api.twitter.com/1.1/account/verify_credentials.json?include_email=true` | N/A | N/A |

## Shared Fixtures

All 50 PHP 8.4 conformance fixtures are synced verbatim from the fixture owner
`bowerbird-si/laravel-rust-socialite-providers` into `testdata/conformance/` via `scripts/kit parity sync`.

The full threat analysis is in [`threat-model.md`](threat-model.md).
