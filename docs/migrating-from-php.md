# Migrating from PHP

Side-by-side API equivalents for `socialiteproviders/manager` and `laravel/socialite`, plus every deliberate difference recorded in `parity.toml`.

## API mapping

| PHP (`socialiteproviders/manager` & `laravel/socialite`) | Go (`laravel-go-socialite-providers`) |
| --- | --- |
| `Socialite::driver('google')` | `manager.Driver("google")` or `manager.OAuth2("google")` (or `laravelsocialite.OAuth2From(ctx, "google")`) |
| `Socialite::driver('twitter')` | `manager.OAuth1("twitter")` (or `laravelsocialite.OAuth1From(ctx, "twitter")`) |
| `Event::listen(SocialiteWasCalled::class, ...)` + `extendSocialite(...)` | `cfg.Extend("name", factory)` in `laravelsocialite.New(...)` or `manager.Extend("name", factory)` |
| `$driver->scopes(['a'])->setScopes(['b'])` | `provider.Scopes("a").SetScopes("b")` |
| `$driver->with(['prompt' => 'select_account'])` | `provider.WithParam("prompt", "select_account")` |
| `$driver->stateless()` | `provider.Stateless()` |
| `$driver->enablePKCE()` | `provider.EnablePKCE()` or `provider.PKCE(bool)` |
| `$driver->redirect()` | `provider.AuthorizationRequest()` (OAuth 2.0) or `provider.RequestToken(ctx)` (OAuth 1.0a) |
| `$driver->user()` | `provider.ExchangeCode(ctx, code, cbState, expectedState, verifier)` (OAuth 2.0) or `provider.UserFromCallback(ctx, tok, ver, &stored)` (OAuth 1.0a) |
| `$driver->userFromToken($token)` | `provider.UserFromToken(ctx, token)` |
| `$driver->userFromTokenAndSecret($tok, $sec)` | `provider.UserFromTokenAndSecret(ctx, tok, sec)` |
| `$driver->refreshToken($refresh)` | `provider.RefreshToken(ctx, refresh)` |
| `$user->getId()`, `getNickname()`, `getName()`, `getEmail()`, `getAvatar()` | `user.ID`, `user.Nickname`, `user.Name`, `user.Email`, `user.Avatar` |
| `$user->token`, `$user->tokenSecret`, `$user->refreshToken` | Redacted `Secret` fields `user.Token`, `user.TokenSecret`, `user.RefreshToken`; plaintext helpers `user.TokenValue()`, `user.TokenSecretValue()`, `user.RefreshTokenValue()` |
| `$user->getRaw()` | `user.Raw` (`map[string]any`, original provider JSON) |
| `$user->email_verified` (Okta only) | `user.EmailVerified` (`*bool`, available on every driver) |
| `$driver->setHttpClient($guzzle)` | `provider.WithTransport(tr)` or `cfg.Transport = tr` |

## Before and after (OAuth 2.0)

In PHP:

```php
// Start login
return Socialite::driver('google')
    ->with(['prompt' => 'select_account'])
    ->redirect();

// Callback
$user = Socialite::driver('google')->user();
```

In Go:

```go
// Start login
google, err := laravelsocialite.OAuth2From(ctx, "google")
if err != nil {
	return err
}
auth, err := google.AuthorizationRequest()
if err != nil {
	return err
}
// Save auth.State.Value() and auth.PKCEVerifier.Value() in an atomic server-side session,
// then redirect the browser to auth.URL.

// Callback: consume both values from the session first so they are used at most once.
expectedState := session.Pull("oauth_state")
verifier := session.Pull("oauth_verifier")
user, err := google.ExchangeCode(ctx, code, callbackState, expectedState, verifier)
```

## Deliberate differences from PHP

Every row marked `diverged` in [`parity.toml`](../parity.toml) is listed here:

1. **Explicit state hand-off and default PKCE `S256` (`explicit-state-and-pkce-defaults`):**
   `AuthorizationRequest` and `RequestToken` return explicit `OAuth2Authorization` and `OAuth1Authorization` values with OS CSPRNG `state` and default PKCE `S256` on supporting drivers (`google`, `github`, `slack-openid`, `azure`, `okta`, `gitlab`, `discord`), instead of mutating hidden session state. Call `.PKCE(false)` when an identity provider requires OAuth 2.0 without PKCE. Caller-supplied PKCE verifiers must satisfy RFC 7636 Section 4.1 (`ErrInvalidPKCEVerifier`), and `UserFromCallback` clears the passed `*OAuth1RequestToken` before returning.
2. **Reserved protocol parameters rejected (`reserved-oauth-parameters`):**
   `WithParam` and `WithParams` reject reserved OAuth keys (`client_id`, `client_secret`, `redirect_uri`, `response_type`, `state`, `code_challenge`, `code_challenge_method`, `code`, `code_verifier`, `grant_type`) case-insensitively with `ErrReservedParameter`. Other keys (such as `scope`) replace the generated field in place, and provider overrides apply last.
3. **Strict URL/segment validation and hardened transport (`strict-url-and-transport-hardening`):**
   Custom base URLs (`okta`, `gitlab`, `azure.graph_url`) and path segments (`azure.tenant`, `okta.auth_server_id`, `facebook.graph_version`, Discord avatar segments) are strictly validated. The default `HTTPTransport` enforces HTTPS on every request, disables redirects and automatic gzip decompression, enforces TLS 1.2+, applies connect and request timeouts, and caps response bodies at 1 MiB. In `laravelsocialite`, insecure HTTP and marked test transports require `APP_ENV=testing`.
4. **Secret-free errors (`secret-free-errors`):**
   Error strings never include request URLs, JSON input bytes, or provider-controlled HTTP error bodies: `*HTTPStatusError` carries only `StatusCode` and a locally defined `Category`.
5. **Strict OAuth 1.0a token responses (`oauth1-strict-token-responses`):**
   `ParseTokenResponse` rejects repeated parameters, malformed percent-encoding, non-UTF-8 raw or decoded bytes, and more than 64 parameters in O(n) time (`ErrInvalidTokenResponse`), and `RequestToken` requires exact `oauth_callback_confirmed=true`.
6. **`EmailVerified`, non-empty IDs, and unmodified Google `Raw` (`user-email-verified`, `google-raw-compat-fields`):**
   `SocialUser.EmailVerified` is set only from explicit provider claims (`google`, `okta`, `slack-openid` `email_verified`; `discord` `verified`) and is `nil` otherwise. Empty or whitespace-only user IDs fail with `ErrInvalidUserResponse`. Google's `user.Raw` preserves the provider's original JSON without injecting deprecated Socialite 4.0 `id`, `verified_email`, and `link` keys.
7. **ID tokens in `UserFromToken` (`id-token-user-from-token`):**
   `UserFromToken` always treats its argument as an access token and calls the userinfo endpoint. Use an OpenID Connect library such as [`laravel-go-oidc`](https://oss.bowerbird.si/go-oidc/) to verify JWT ID tokens.
8. **Discord `allow_gif_avatars=false` respected (`discord-boolean-allow-gif-config`):**
   Setting `allow_gif_avatars=false` disables `.gif` avatar URLs for animated hashes and falls back to `avatar_default_extension` (default `jpg`).

## Next steps

- Review all 11 built-in drivers in [Built-in drivers](drivers.md).
- Copy complete recipes from the [Cookbook](cookbook.md).
- Diagnose error sentinels in [Troubleshooting](troubleshooting.md).
