# Security

Trust boundaries, cryptographic defaults, HTTP transport hardening, and application obligations when using `laravel-go-socialite-providers`.

## What the package enforces

- **CSRF `state` protection:** `OAuth2Provider.AuthorizationRequest` generates a 256-bit `crypto/rand` `state` token unless `.Stateless()` is explicitly called. `ExchangeCode` checks state before any other input or I/O, compares `callbackState` and `expectedState` with `crypto/subtle.ConstantTimeCompare` (`ConstantTimeEqual`), and rejects empty, missing, or mismatched values with `ErrStateMismatch`.
- **PKCE `S256`:** Enabled by default on `google`, `github`, `slack-openid`, `azure`, `okta`, `gitlab`, `discord`, and `StandardOAuth2Spec` (configurable via `.PKCE(bool)`). Generates a 64-byte CSPRNG verifier and sends `code_challenge_method=S256`. Caller-supplied verifiers must match RFC 7636 Section 4.1 (43 to 128 characters of `[A-Za-z0-9-._~]`, `ErrInvalidPKCEVerifier`).
- **OAuth 1.0a RFC 5849 hardening (`twitter`):** Generates a CSPRNG `oauth_nonce`, requires exact `oauth_callback_confirmed=true` (`ErrCallbackNotConfirmed`), rejects token responses with repeated parameters, malformed percent-encoding, non-UTF-8 raw or decoded bytes, or more than 64 parameters in O(n) time, excludes `oauth_signature` from both explicit and URI query parameters during signing, binds callback `oauth_token` in constant time (`ErrStateMismatch`), and clears the stored `*OAuth1RequestToken` on every return path.
- **Reserved protocol parameters:** `WithParam`, `WithParams`, and existing queries on custom `AuthURL` values reject `client_id`, `client_secret`, `redirect_uri`, `response_type`, `state`, `code_challenge`, `code_challenge_method`, `code`, `code_verifier`, and `grant_type` (case-insensitively) with `ErrReservedParameter`. Custom `AuthURL` values also reject fragments, duplicate query keys, and collisions with generated parameters.
- **Strict URL and path-segment validation:** Requires an explicit `://` delimiter and rejects non-HTTPS schemes, embedded userinfo, query strings, fragments, backslashes, ASCII control characters, and `.` / `..` / percent-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`) across the complete raw path on `okta.base_url`, `gitlab.instance_uri`, and `azure.graph_url`. Accepts only `[A-Za-z0-9._-]` (1 to 128 bytes, no `..`) for `azure.tenant`, `okta.auth_server_id`, `facebook.graph_version`, and Discord CDN avatar segments.
- **Hardened pure-Go HTTP transport:** `HTTPTransport` checks every request URL on every `Send` call (`https://` only by default; `AllowInsecureHTTPForTesting` is test-only and rejected by `laravelsocialite` outside `APP_ENV=testing`), disables redirects (`http.ErrUseLastResponse`), disables automatic gzip decompression, enforces TLS 1.2+ with certificate verification, applies connect (10 s) and request (30 s) timeouts, and caps response bodies at 1 MiB (`*ResponseTooLargeError`).
- **Secret-free errors:** Error strings never contain request URLs (Facebook Graph URLs carry `access_token` and `appsecret_proof`), JSON input bytes, or provider-controlled HTTP error bodies. `*HTTPStatusError` exposes only `StatusCode` and a locally defined `Category`.
- **Secret redaction and clearing:** `Secret`, `HTTPRequest`, `HTTPResponse`, `SocialUser`, `MappedProfile`, `ProviderCredentials`, `DriverConfig`, `OAuth2Authorization`, `OAuth2Token`, `OAuth1RequestToken`, `OAuth1Authorization`, `OAuth2Provider`, `OAuth1Provider`, `Manager`, and `laravelsocialite.Config` redact secrets and raw provider/option values across `String`, `GoString`, `Format`, `LogValue`, and `MarshalJSON`. Temporary request, response, and signing buffers are cleared via `clear(...)` on exit paths.
- **Explicit `EmailVerified` and non-empty IDs:** `SocialUser.EmailVerified` is populated only from explicit provider claims (`google`, `okta`, `slack-openid`, `discord`) and is `nil` otherwise. Empty or whitespace-only user IDs fail with `ErrInvalidUserResponse`.

## What the application must still do

- **Store `State`, `PKCEVerifier`, and `OAuth1RequestToken` in an atomic server-side session** behind an `HttpOnly`, `Secure`, `SameSite=Lax` cookie, and delete them from the session before calling `ExchangeCode` or `UserFromCallback` regardless of outcome. Do not use stateless client-side cookies for one-time transaction state.
- **Regenerate the session identifier** after completing social sign-in to prevent session fixation.
- **Key accounts on `(driver, user.ID)`, not on email.** Link to an existing account by email only when `user.EmailVerified != nil && *user.EmailVerified` from a trusted provider. For Azure multi-tenant apps, pin `tenant` or inspect tenant claims in `user.Raw`; for Slack, key on workspace/team ID and user ID together.
- **Keep the default HTTPS transport in production** and never log `Secret.Value()`, `SocialUser.TokenValue()`, or raw request URLs from a custom `Transport`.
- **Rate-limit** login redirect and callback routes at the HTTP layer.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md) for private disclosure instructions and [design/threat-model.md](../design/threat-model.md) for the full threat analysis.

## Next steps

- Review driver defaults and `EmailVerified` guarantees in [Built-in drivers](drivers.md).
- Copy safe session-handling and offline testing patterns from the [Cookbook](cookbook.md).
- Diagnose error sentinels in [Troubleshooting](troubleshooting.md).
