# Threat model: `laravel-go-socialite-providers`

`laravel-go-socialite-providers` authenticates users into a Go or Laravel for Go application
through social login providers. It builds OAuth 2.0 authorization redirects or obtains OAuth 1.0a
request tokens, validates callback parameters, exchanges codes or verifiers for tokens, fetches
provider user profiles, and maps them to `SocialUser`. Because a flaw here can lead to account
takeover or credential disclosure, `security_sensitive = true`.

This document records the assets we protect, the threat actors, the trust boundaries, each threat
and its mitigation in this repository, the fuzz targets, and what remains the application's duty.

## Assets

| Asset | Why it matters |
| --- | --- |
| Identity fields in `SocialUser` (`ID`, `Email`, `EmailVerified`) | Applications create sessions and link accounts from them. Forging identity or trusting an unverified email causes account takeover. |
| `ClientSecret` (OAuth 2.0) and consumer secret (OAuth 1.0a) | Allows redeeming authorization codes or impersonating the application to the provider. |
| OAuth 2.0 `State`, PKCE `PKCEVerifier`, authorization `code` | Bind a browser callback to the server-side session that initiated login. |
| OAuth 1.0a `OAuth1RequestToken` (`Token`, `TokenSecret`), `oauth_verifier` | Bind the callback to the initiating session and sign the access-token exchange. |
| Access, refresh, and OAuth 1.0a access tokens and secrets | Bearer credentials for the user's provider account. |
| Process availability | Callback handlers must not panic or suffer unbounded memory, CPU, or wait exhaustion. |

## Actors

- **Remote attacker with a browser:** crafts login and callback URLs, replays callbacks, and
  attempts login CSRF or code injection.
- **Network attacker:** observes or tampers with traffic between the application and provider.
- **Hostile or compromised provider, or a provider tenant administrator:** returns crafted token,
  userinfo, or OAuth 1.0a responses, or controls unverified profile attributes (`userPrincipalName`).
- **Log reader:** reads application logs, formatted errors, JSON traces, or crash reports.
- **Operator:** configures client credentials, tenant IDs, and self-hosted base URLs; mistakes
  must fail closed.

## Trust boundaries and inputs

| Boundary | Untrusted input | Entry point |
| --- | --- | --- |
| Browser -> callback route | `code`, `state` (OAuth 2.0); `oauth_token`, `oauth_verifier` (OAuth 1.0a) | `OAuth2Provider.ExchangeCode`, `OAuth1Provider.UserFromCallback` |
| Session store -> library | Stored `expectedState`, `pkceVerifier`, `*OAuth1RequestToken` | Same two methods |
| Provider -> application (HTTPS) | Token JSON/form bodies, userinfo JSON, GitHub `/user/emails`, HTTP status/error bodies | `oauth2.go`, `oauth1.go`, `providers_*.go`, `http.go` |
| Network path | Traffic between application and provider | `http.go` (`HTTPTransport`, `crypto/tls` TLS 1.2+) |
| Operator configuration | Credentials, `RedirectURI`, Azure `Tenant`/`GraphURL`, Okta `BaseURL`/`AuthServerID`, GitLab `InstanceURI`, Facebook `GraphVersion`, Discord `AvatarDefaultExtension`, custom params, env vars | `validation.go`, `providers_*.go`, `laravelsocialite/config.go` |

## Threats and mitigations

### T1: Login CSRF and callback replay (OAuth 2.0 `state`)

- **Attack:** forcing a victim's browser to finish the attacker's login flow (login CSRF) or
  replaying a captured callback URL.
- **Mitigation:**
  - `OAuth2Provider.AuthorizationRequest` generates 32 bytes from `crypto/rand` encoded as
    unpadded base64url (43 characters), fresh per call, unless `.Stateless()` is opted into.
  - `ExchangeCode` checks `state` first, before code validation, PKCE checks, or network I/O.
    It compares `expectedState` and `callbackState` with `crypto/subtle.ConstantTimeCompare`
    (`ConstantTimeEqual`) and rejects empty, missing, or mismatched values with `ErrStateMismatch`.
  - The API holds no hidden session; `Example` and `docs/` remove `state` and `verifier` from an
    atomic server-side session store before calling `ExchangeCode`.
- **Tests:** `hardening_test.go::TestPKCEVerifierMustBeRFC7636`, `example_test.go::Example`,
  `fuzz_test.go::FuzzURLsAndCallbacks`.

### T2: Authorization code interception and injection (PKCE)

- **Attack:** intercepting an authorization code from referrers, logs, or redirect handlers and
  redeeming it.
- **Mitigation:**
  - PKCE `S256` is enabled by default on `google`, `github`, `slack-openid`, `azure`, `okta`,
    `gitlab`, `discord`, and `StandardOAuth2Spec`. Verifiers are 64 bytes from `crypto/rand` (86
    base64url chars); challenges use `SHA-256` + base64url without padding (`PKCES256Challenge`).
    `plain` is never sent.
  - With PKCE enabled, `ExchangeCode` rejects empty verifiers (`ErrMissingPKCEVerifier`) and
    verifiers failing RFC 7636 Section 4.1 (`IsValidPKCEVerifier`, 43..=128 chars from
    `[A-Za-z0-9-._~]`, `ErrInvalidPKCEVerifier`). `AuthorizationURLWithState` applies the same check.
- **Tests:** `hardening_test.go::TestPKCEVerifierMustBeRFC7636`,
  `drivers_and_security_test.go::TestGoogleEndToEndWithPKCEAndRefreshPreserve`.

### T3: Authorization parameter downgrade and duplication

- **Attack:** overriding `state`, `redirect_uri`, `response_type`, or `code_challenge` via custom
  parameters, PHP-style parameter aliases (`redirect.uri`, `redirect uri`, `state[0]`), or
  duplicating query keys on custom authorization URLs.
- **Mitigation:** `validation.go::CheckNotReservedParam` enforces an unambiguous `[A-Za-z0-9_-]`
  syntax (1 to 128 bytes) and rejects `client_id`, `client_secret`, `redirect_uri`, `response_type`,
  `state`, `code_challenge`, `code_challenge_method`, `code`, `code_verifier`, and `grant_type`
  case-insensitively. `oauth2.go::buildAuthURL` validates `AuthURL` as HTTPS (unless test HTTP is
  enabled), replaces non-reserved keys case-insensitively in place, applies provider overrides last,
  and rejects fragments, reserved keys, duplicate keys, or collisions with generated fields.
- **Tests:** `drivers_and_security_test.go::TestSecurityStatePKCEReservedParamsAndURLValidation`,
  `hardening_test.go::TestCustomParametersReplaceWithoutDuplicatingAndValidateAuthURL`,
  `hardening_test.go::TestReservedParameterAliasesAndDeterministicPKCERequirement`,
  `fuzz_test.go::FuzzURLsAndCallbacks`.

### T4: OAuth 1.0a (`twitter`) request token fixation and signing errors

- **Attack:** swapping `oauth_token` in a callback, replaying a request token, exploiting
  unconfirmed callbacks (RFC 5849 Section 2.1), or exploiting duplicate/malformed token parameters.
- **Mitigation:**
  - `OAuth1Provider.RequestToken` requires exact `oauth_callback_confirmed=true`
    (`ErrCallbackNotConfirmed`) and non-empty `oauth_token` and `oauth_token_secret`.
  - `ParseTokenResponse` validates UTF-8 on raw and percent-decoded bytes, rejects malformed `%`
    escapes, caps fields at 64, and rejects repeated keys in O(n) time (`ErrInvalidTokenResponse`).
  - `UserFromCallback` validates non-empty callback token/verifier (`ErrMissingOAuth1Verifier`),
    compares `stored.Token` in constant time (`ErrStateMismatch`) before I/O, and clears `stored`
    via `defer stored.Clear()` on every return path (success or error).
  - `HMACSHA1Sign` follows RFC 5849 Section 3.4, lowercases scheme/host, omits default ports 80/443,
    excludes `oauth_signature` from both URI query parameters and explicit parameters, and clears
    the temporary signing key buffer.
- **Tests:** `drivers_and_security_test.go::TestOAuth1RFC5849AppendixAVector`,
  `drivers_and_security_test.go::TestTwitterOAuth1FullThreeLeggedFlowAndSecurityChecks`,
  `drivers_and_security_test.go::TestTwitterRejectsUnconfirmedCallback`,
  `hardening_test.go::TestOAuth1TokenResponsesAreStrictAndSignatureExcludesURIParam`,
  `fuzz_test.go::FuzzOAuth1`.

### T5: Endpoint injection and SSRF via configuration

- **Attack:** injecting path traversal (`..`, `%2e%2e`), userinfo (`user:pass@`), query strings,
  fragments, backslashes, or non-HTTPS schemes into `tenant`, `base_url`, `instance_uri`,
  `graph_url`, `graph_version`, or Discord avatar segments.
- **Mitigation:**
  - `ValidatePathSegment` restricts `azure.tenant`, `okta.auth_server_id`, `facebook.graph_version`,
    and Discord `id`/`avatar` to `[A-Za-z0-9._-]`, 1..=128 bytes, without `.` or `..`.
  - `ValidateBaseURL` requires an explicit `://` delimiter, `https://` scheme (`http://` only with
    `AllowInsecureHTTPForTesting`), present host, no userinfo, no query/fragment, no backslashes or
    control characters, no `.`/`..` segments across the complete raw path, and no `%2e`/`%2f`/`%5c`/`%00`.
  - `laravelsocialite` refuses marked test transports or `AllowInsecureHTTPForTesting` outside `APP_ENV=testing`.
- **Tests:** `drivers_and_security_test.go::TestSecurityStatePKCEReservedParamsAndURLValidation`,
  `fuzz_test.go::FuzzURLsAndCallbacks`.

### T6: Transport attacks: plain HTTP, redirects, oversized or slow responses

- **Attack:** sending credentials over plaintext HTTP, inheriting an insecure process-wide
  `http.DefaultTransport`, following 3xx redirects to attacker hosts, decompression bombs,
  unbounded responses, or slowloris stalls.
- **Mitigation (`http.go::HTTPTransport`):**
  - Builds and reuses a package-owned `*http.Transport` with bounded connection pooling and explicit
    `TLSClientConfig{MinVersion: tls.VersionTLS12, InsecureSkipVerify: false}` (never cloning
    global `http.DefaultTransport`).
  - Validates `ValidateRequestURL` on every `Send` call (including custom drivers) and on browser
    authorization endpoints (`AuthURL`, `AuthorizeURL`): `https://` only unless
    `AllowInsecureHTTPForTesting` is set. `ValidateRedirectURI` requires `https://` except for
    explicit loopback hosts (`localhost`, `127.0.0.1`, `::1`).
  - `CheckRedirect` returns `http.ErrUseLastResponse` so 3xx responses are never followed and fail
    `EnsureSuccess` with `*HTTPStatusError`.
  - `DisableCompression: true` prevents automatic gzip decompression bombs.
  - Connect timeout (10 s default), request timeout (30 s default), early `Content-Length` check,
    and `io.LimitReader(resp.Body, limit+1)` cap at 1 MiB (`*ResponseTooLargeError`).
- **Tests:** `drivers_and_security_test.go::TestHTTPTransportEnforcesHTTPSNoRedirectsBodyCapAndErrorSanitization`,
  `drivers_and_security_test.go::TestHTTPTransportIgnoresMutatedDefaultTransportAndReusesPool`,
  `hardening_test.go::TestTransportErrorsOmitRequestURL`,
  `hardening_test.go::TestBrowserAuthorizationURLsAndRedirectURIEnforceHTTPSAndLoopback`.

### T7: Secrets in logs, errors, and memory

- **Attack:** leaking client secrets, tokens, custom credential headers, `state`, verifiers, or raw
  provider data through `fmt` verbs, `log/slog`, `encoding/json`, HTTP error excerpts, `*url.Error`
  messages, malformed redirect `Location` headers parsed before `CheckRedirect`, or JSON errors.
- **Mitigation:**
  - `Secret` redacts to `"[REDACTED]"` in `String`, `GoString`, `Format`, `MarshalText`,
    `MarshalJSON`, and `LogValue`, and provides `Clear()` to zero backing bytes.
  - `HTTPRequest` prints only header names (never header values), `redactURLForDiag` (`scheme://host/path`),
    and form keys; `OAuth2Provider`, `OAuth1Provider`, `ProviderCredentials`, `DriverConfig`,
    `OAuth2Authorization`, `OAuth1Authorization`, and `laravelsocialite.Config` strip userinfo,
    queries, and fragments from all formatted URLs.
  - `HTTPResponse.EnsureSuccess` returns `*HTTPStatusError{StatusCode, Category}` with no provider
    response body.
  - `sanitizeTransportError` maps errors strictly to fixed local categories (preserving
    `context.Canceled` and `context.DeadlineExceeded`), never copying inner error strings.
  - `jsonErrorMessage` reports only syntax offset or generic category without quoting input bytes.
  - Request/response and signing buffers are cleared via `clear(...)` on exit paths (best effort).
- **Tests:** `drivers_and_security_test.go::TestDebugRedactionCoversAllSecretBearingTypes`,
  `hardening_test.go::TestTokenEndpointErrorsNeverEchoSecrets`,
  `hardening_test.go::TestUserinfoErrorsNeverEchoAccessToken`,
  `hardening_test.go::TestTransportErrorsOmitRequestURL`,
  `hardening_test.go::TestTransportErrorsNeverLeakMalformedLocationOrHeadersOrBodyError`,
  `fuzz_test.go::FuzzProviderPayloads`.

### T8: Identity confusion and unverified email

- **Attack:** linking social logins to existing accounts by unverified or tenant-controlled email.
- **Mitigation:**
  - `SocialUser.EmailVerified` is populated only from explicit provider claims (Google, Okta, Slack
    OpenID `email_verified`; Discord `verified`), and is `nil` otherwise (Azure, Facebook, GitLab,
    Slack, Twitch, Twitter, GitHub).
  - Azure maps `Email` only from `userPrincipalName` (never falls back to `mail`), `EmailVerified == nil`.
  - GitHub with `user:email` scope uses only a `primary: true && verified: true` entry from
    `/user/emails` (never the public `/user` address).
  - Empty or whitespace-only user IDs are rejected in `mapChecked` (`ErrInvalidUserResponse`).
- **Tests:** `hardening_test.go::TestEmailVerifiedReflectsOnlyExplicitProviderClaims`,
  `hardening_test.go::TestEmptyUserIdentifiersAreRejected`.

### T9: Facebook token substitution (`appsecret_proof`)

- **Attack:** presenting an access token issued to another Facebook app.
- **Mitigation:** `providers_core.go` attaches `appsecret_proof = HMACSHA256Hex(clientSecret, accessToken)`
  on Graph `/me` requests whenever `ClientSecret` is non-empty.
- **Tests:** `drivers_and_security_test.go::TestFacebookAppsecretProofAndExpiresFallback`,
  `conformance_test.go::TestConformanceConfigAndHelpers/facebook-appsecret-proof`.

### T10: Hostile provider payloads

- **Attack:** malformed JSON, wrong JSON types, trailing data, huge integers, or malformed form bodies.
- **Mitigation:** `json.Decoder` with `UseNumber()` and strict trailing-token EOF check on bodies
  capped at 1 MiB; typed accessors ignore mismatched optional fields and return
  `ErrInvalidUserResponse` / `ErrInvalidTokenResponse` for missing required fields.
- **Tests:** `fuzz_test.go::FuzzProviderPayloads`, `fuzz_test.go::FuzzOAuth1`.

## Fuzzing

`fuzz_test.go` provides three native Go fuzz targets:

| Target | Covers |
| --- | --- |
| `FuzzOAuth1` | `ParseTokenResponse`, `PercentEncode`, `HMACSHA1Sign`, `BuildAuthorizationHeader` |
| `FuzzProviderPayloads` | Token and userinfo JSON across all 10 OAuth 2.0 drivers, non-empty ID invariant, secret-free errors |
| `FuzzURLsAndCallbacks` | Okta/Azure/GitLab URL & segment validation, custom parameters, auth URLs, state mismatch before I/O |

Run a target with `go test -fuzz=FuzzOAuth1 -fuzztime=30s`.

## Out of scope: application responsibilities

- **Atomic server-side session storage:** store `(driver, issuer/instance, state, pkce_verifier)`
  (or `(driver, token, token_secret)` for OAuth 1.0a) as one record in an atomic server-side
  session store behind a `Secure`, `HttpOnly`, `SameSite=Lax` cookie, and consume that entire
  record atomically before calling `ExchangeCode` or `UserFromCallback`, whatever the outcome.
  Regenerate the session ID after sign-in. Do not use stateless client-side cookies for one-time
  transaction state.
- **Account linking and multi-instance isolation:** key accounts on `(driver, issuer/instance,
  user.ID)`, never on `(driver, user.ID)` alone when supporting multiple self-hosted GitLab or Okta
  instances, and never on `email`. Bind the expected issuer/instance to the login transaction; if a
  shared callback handles multiple issuers, verify any returned `iss` parameter against the
  transaction before code exchange or register distinct callback URIs per issuer (RFC 9700 §4.4.2).
  For Azure, `user.Raw` is the Graph `/me` response (which has no `tid` claim by default) and
  `ExchangeCode` does not return `id_token`: pin `AZURE_TENANT` for single-tenant apps, or perform
  the code exchange and `tid` check with an OIDC client (such as `laravel-go-oidc`) for multi-tenant
  apps. For Slack, key on workspace/team ID and user ID together. Even when `user.EmailVerified` is
  `*true`, a provider (such as Google for a third-party domain mailbox) may assert verification for
  a reassigned mailbox; require authoritative mailbox domain control or proof of the existing local
  account before auto-linking by email.
- **Rate limiting:** rate-limit redirect and callback routes at the HTTP layer.
- **ID tokens:** `UserFromToken` always treats its argument as an access token. Use an OpenID
  Connect library (such as `laravel-go-oidc`) when verifying JWT ID tokens.
