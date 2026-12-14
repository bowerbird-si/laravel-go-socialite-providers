# Troubleshooting

Diagnose sentinel errors, `"false"` environment sentinels, OAuth protocol mismatches, PKCE callback failures, URL rejections, and `EmailVerified`.

## Sentinel error reference

Match categories with `errors.Is` and inspect structured details with `errors.As`:

| Sentinel / type | Trigger | Typical fix |
| --- | --- | --- |
| `ErrUnknownDriver` | Requested driver is neither one of the 11 built-ins nor registered via `Extend`. | Check spelling (`slack-openid`, not `slack_openid`) or register the custom driver first. |
| `ErrDriverNotConfigured` | Registered driver lacks credentials (or env vars were set to `"false"`). | Set `<DRIVER>_APP_ID`/`_APP_SECRET` (or `_CLIENT_ID`/`_CLIENT_SECRET`) and `APP_URL` or `_REDIRECT_URI`. |
| `ErrProtocolMismatch` (`*ProtocolMismatchError`) | Called `OAuth2("twitter")` or `OAuth1("google")`. | Use `OAuth1("twitter")` for Twitter and `OAuth2(...)` for the 10 OAuth 2.0 drivers. |
| `ErrInvalidConfig` | Missing `ClientID`, `ClientSecret`, required option (`OKTA_BASE_URL`), or test transport outside `APP_ENV=testing`. | Supply required credentials/options or run tests with `APP_ENV=testing`. |
| `ErrInvalidURL` | Non-HTTPS base URL, embedded userinfo, query/fragment, `..` traversal, or disallowed segment characters. | Pass a clean `https://` origin and `[A-Za-z0-9._-]` tenant/server/version segments. |
| `ErrReservedParameter` | Passed a reserved OAuth key (`state`, `redirect_uri`, `code_challenge`, etc.) to `WithParam`/`WithParams`. | Remove reserved keys from custom params; use `RedirectURL`, `PKCE`, or `Scopes`. |
| `ErrStateMismatch` | Callback `state` (OAuth 2.0) or `oauth_token` (OAuth 1.0a) missing, empty, or mismatched. | Store state in an atomic `SameSite=Lax` server-side session and consume it once on callback. |
| `ErrMissingPKCEVerifier` | PKCE is enabled, but an empty `pkceVerifier` was passed to `ExchangeCode`. | Store `auth.PKCEVerifier.Value()` alongside `auth.State.Value()`, or call `.PKCE(false)`. |
| `ErrInvalidPKCEVerifier` | `code_verifier` is outside 43–128 chars or contains characters outside `[A-Za-z0-9-._~]`. | Persist `auth.PKCEVerifier.Value()` verbatim without trimming or re-encoding. |
| `ErrMissingOAuth1Verifier` | OAuth 1.0a callback omitted `oauth_token` or `oauth_verifier`. | Confirm the user authorized the app and both callback query parameters are read. |
| `ErrCallbackNotConfirmed` | OAuth 1.0a request-token response did not return `oauth_callback_confirmed=true`. | Check the registered callback URL in the Twitter app configuration. |
| `ErrHTTPStatus` (`*HTTPStatusError`) | Upstream provider returned a non-2xx HTTP status (reports status and category only). | Verify client credentials, exact redirect URI match, code expiration, or provider rate limits. |
| `ErrTransport` | DNS, TLS, timeout (10 s connect / 30 s request), or invalid header rejected by `HTTPTransport`. | Verify canonical `https://` endpoints without 3xx redirects; use a stub `Transport` in tests. |
| `ErrResponseTooLarge` (`*ResponseTooLargeError`) | Upstream response exceeded the 1 MiB body limit. | Check for a misconfigured endpoint returning a large HTML page. |
| `ErrInvalidTokenResponse` | Malformed token JSON/form payload, missing `access_token`, or invalid/repeated OAuth 1.0a fields. | Check the token endpoint URL and response format. |
| `ErrInvalidUserResponse` | Malformed userinfo JSON, missing Twitch `data[0]`, or empty user `ID`. | Confirm requested scopes grant identity access (`openid`, `identify`, `read_user`). |

## Common symptoms and fixes

### `ErrDriverNotConfigured` even though environment variables are set

- **Cause:** `laravelsocialite.ConfigFromEnv` treats empty strings and `"false"` (case-insensitive) as unconfigured for credentials and redirect URIs. Also, if neither `<DRIVER>_REDIRECT_URI` nor `APP_URL` is set, no callback URI can be derived.
- **Fix:** Provide non-empty `<DRIVER>_APP_ID` and `<DRIVER>_APP_SECRET` (or `_CLIENT_ID` / `_CLIENT_SECRET`) plus `APP_URL` or `<DRIVER>_REDIRECT_URI`. Inspect `manager.ActiveDrivers()` to list loaded drivers.

### `ErrProtocolMismatch` when resolving Twitter

- **Cause:** Twitter uses OAuth 1.0a while the other 10 built-in drivers use OAuth 2.0.
- **Fix:** Use `manager.OAuth1("twitter")` or `laravelsocialite.OAuth1From(ctx, "twitter")`, or branch on `driver.IsOAuth2()` / `driver.IsOAuth1()`.

### `ErrMissingPKCEVerifier` or `ErrStateMismatch` on callback

- **Cause:** Seven OAuth 2.0 drivers (`google`, `github`, `slack-openid`, `azure`, `okta`, `gitlab`, `discord`) enable PKCE `S256` by default. Dropping `auth.PKCEVerifier` causes `ErrMissingPKCEVerifier`. Using a `SameSite=Strict` session cookie drops the session cookie on the cross-site redirect back, causing `ErrStateMismatch`.
- **Fix:** Persist both `auth.State.Value()` and `auth.PKCEVerifier.Value()` in an atomic server-side session behind a `SameSite=Lax` cookie, and remove both before calling `ExchangeCode`.

### `ErrInvalidConfig` when using a mock transport in tests

- **Cause:** `laravelsocialite.Package.Register` blocks `AllowInsecureHTTPForTesting` and transports reporting `IsSocialiteTestFake() == true` unless `APP_ENV=testing`.
- **Fix:** Set `APP_ENV=testing` in test environment options.

### `user.EmailVerified` is `nil`

- **Cause:** `SocialUser.EmailVerified` is populated only from explicit provider claims (`google`, `okta`, `slack-openid`, `discord`).
- **Fix:** Key accounts on `(driver, trusted issuer/instance, user.ID)` rather than on email or `(driver, user.ID)` alone. Even when `user.EmailVerified != nil && *user.EmailVerified`, only auto-link by email when the provider is authoritative for that mailbox domain, or require proof of the existing local account or fresh mailbox ownership verification. See [Security](security.md).

### `UserFromToken` returns `ErrHTTPStatus` on a JWT ID token

- **Cause:** `UserFromToken` always treats its input as an OAuth 2.0 access token and calls the userinfo endpoint.
- **Fix:** Pass an access token to `UserFromToken`, or use [`laravel-go-oidc`](https://oss.bowerbird.si/go-oidc/) for JWT ID token verification.

## Next steps

- Review all 11 drivers in [Built-in drivers](drivers.md).
- Copy tested flows from the [Cookbook](cookbook.md).
- Read transport and session requirements in [Security](security.md).
