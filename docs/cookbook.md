# Cookbook

End-to-end recipes for atomic OAuth 2.0 login flows, Twitter OAuth 1.0a with session persistence, enterprise logout and token refresh, custom drivers, and offline testing.

All Go recipes below are compile-checked and tested (including concurrent callback races) in [`laravelsocialite/cookbook_test.go`](../laravelsocialite/cookbook_test.go).

## Recipe 1: OAuth 2.0 redirect and atomic single-record callback handler

**Goal:** Start a Google login with CSRF `state` and PKCE `S256`, store all transaction state in one session-bound record, consume it with a single atomic operation on callback, and reject concurrent or replayed callbacks.

**Setup:** Register `laravelsocialite.New()` in `laravel.Options.Packages` with `GOOGLE_APP_ID`, `GOOGLE_APP_SECRET`, and `APP_URL`.

```go
package handlers

import (
	"context"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
	"github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite"
)

type OAuthFlowRecord struct {
	Driver   string
	Issuer   string
	State    string
	Verifier string
}

// FlowStore persists one login transaction per session ID with atomic Put and Take.
type FlowStore interface {
	Put(sessionID string, rec OAuthFlowRecord) error
	Take(sessionID string) (OAuthFlowRecord, bool, error) // atomic get-and-delete
}

func StartGoogleLogin(ctx context.Context, store FlowStore, sessionID string) (string, error) {
	google, err := laravelsocialite.OAuth2From(ctx, "google")
	if err != nil {
		return "", err
	}
	auth, err := google.AuthorizationRequest()
	if err != nil {
		return "", err
	}
	err = store.Put(sessionID, OAuthFlowRecord{
		Driver:   "google",
		Issuer:   "https://accounts.google.com",
		State:    auth.State.Value(),
		Verifier: auth.PKCEVerifier.Value(),
	})
	if err != nil {
		return "", err
	}
	return auth.URL, nil
}

func FinishGoogleLogin(ctx context.Context, store FlowStore, sessionID, code, browserCallbackState string) (*sp.SocialUser, error) {
	google, err := laravelsocialite.OAuth2From(ctx, "google")
	if err != nil {
		return nil, err
	}
	// Atomically remove the entire flow record BEFORE ExchangeCode so concurrent or
	// replayed callbacks cannot split state/verifier or race.
	rec, ok, err := store.Take(sessionID)
	if err != nil {
		return nil, err
	}
	if !ok || rec.Driver != "google" || rec.Issuer != "https://accounts.google.com" {
		return nil, sp.ErrStateMismatch
	}
	return google.ExchangeCode(ctx, code, browserCallbackState, rec.State, rec.Verifier)
}
```

**How it works and pitfalls:**
- Storing `(Driver, Issuer, State, Verifier)` in a single record and consuming it with one atomic `Take` prevents concurrent callbacks from interleaving separate `state` and `verifier` reads.
- Always pass the `state` query parameter returned by the browser (`browserCallbackState`) as the second argument to `ExchangeCode`, separate from `rec.State`.
- Regenerate the HTTP session ID after `FinishGoogleLogin` succeeds to prevent session fixation.

## Recipe 2: Three-legged Twitter OAuth 1.0a flow with session persistence

**Goal:** Obtain a temporary request token, persist it in an encrypted server-side session store, redirect to Twitter, and exchange the callback verifier for user credentials.

**Setup:** Configure `TWITTER_APP_ID`, `TWITTER_APP_SECRET`, and `APP_URL` (or `TWITTER_REDIRECT_URI`).

```go
package handlers

import (
	"context"
	"encoding/json"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
	"github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite"
)

// OAuth1SessionRecord is a plain DTO stored only in an encrypted server-side session store.
// OAuth1RequestToken.MarshalJSON intentionally redacts both fields to protect logs.
type OAuth1SessionRecord struct {
	Driver      string `json:"driver"`
	Token       string `json:"token"`
	TokenSecret string `json:"token_secret"`
}

type SessionBytesStore interface {
	PutBytes(sessionID string, data []byte) error
	TakeBytes(sessionID string) ([]byte, bool, error) // atomic get-and-delete
}

func StartTwitterLogin(ctx context.Context, store SessionBytesStore, sessionID string) (string, error) {
	twitter, err := laravelsocialite.OAuth1From(ctx, "twitter")
	if err != nil {
		return "", err
	}
	auth, err := twitter.RequestToken(ctx)
	if err != nil {
		return "", err
	}
	defer auth.RequestToken.Clear()

	payload, err := json.Marshal(OAuth1SessionRecord{
		Driver:      "twitter",
		Token:       auth.RequestToken.Token,
		TokenSecret: auth.RequestToken.TokenSecret.Value(),
	})
	if err != nil {
		return "", err
	}
	if err := store.PutBytes(sessionID, payload); err != nil {
		return "", err
	}
	return auth.URL, nil
}

func FinishTwitterLogin(ctx context.Context, store SessionBytesStore, sessionID, callbackToken, verifier string) (*sp.SocialUser, error) {
	twitter, err := laravelsocialite.OAuth1From(ctx, "twitter")
	if err != nil {
		return nil, err
	}
	payload, ok, err := store.TakeBytes(sessionID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, sp.ErrStateMismatch
	}
	var rec OAuth1SessionRecord
	if err := json.Unmarshal(payload, &rec); err != nil || rec.Driver != "twitter" {
		return nil, sp.ErrStateMismatch
	}
	stored := sp.OAuth1RequestToken{
		Token:       rec.Token,
		TokenSecret: sp.NewSecret(rec.TokenSecret),
	}
	// UserFromCallback verifies callbackToken in constant time and clears &stored on return.
	return twitter.UserFromCallback(ctx, callbackToken, verifier, &stored)
}
```

**How it works and pitfalls:**
- Do not marshal `sp.OAuth1RequestToken` directly with `encoding/json` for persistence: its `MarshalJSON` deliberately writes `"[REDACTED]"` so accidental logging cannot leak secrets. Use a dedicated DTO inside a protected server-side session store and reconstruct `sp.OAuth1RequestToken` on callback.
- Use `OAuth1From` (not `OAuth2From`) for Twitter; calling `OAuth2From(ctx, "twitter")` returns `*ProtocolMismatchError`.

## Recipe 3: Enterprise Azure and Okta logout URLs and Okta token refresh

**Goal:** Build validated RP-initiated logout URLs for Azure and Okta, and refresh an Okta access token using HTTP Basic Auth.

**Setup:** Provide `ProviderCredentials` and tenant/origin settings.

```go
package enterprise

import (
	"context"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

func BuildLogoutURLs(creds sp.ProviderCredentials, idTokenHint string) (azureURL, oktaURL string, err error) {
	azureURL, err = sp.NewAzure(creds).
		Tenant("contoso.onmicrosoft.com").
		LogoutURL("https://app.example.test/goodbye")
	if err != nil {
		return "", "", err
	}
	oktaURL, err = sp.NewOkta(creds, "https://dev-123456.okta.com").
		AuthServerID("default").
		LogoutURL(idTokenHint, "https://app.example.test/goodbye", "logout-state-1")
	if err != nil {
		return "", "", err
	}
	return azureURL, oktaURL, nil
}

func RefreshOktaToken(ctx context.Context, okta *sp.OAuth2Provider, refreshToken string) (*sp.OAuth2Token, error) {
	// Sends Authorization: Basic <client_id:client_secret> and scope in the form body.
	return okta.RefreshToken(ctx, refreshToken)
}
```

**How it works and pitfalls:**
- Both `LogoutURL` helpers validate `postLogoutRedirectURI`, `tenant`, `base_url`, and `auth_server_id` and return `ErrInvalidURL` on invalid input.

## Recipe 4: Register a custom OAuth 2.0 driver with Laravel for Go

**Goal:** Add an internal corporate OAuth 2.0 provider using `laravelsocialite.Config.Extend`, matching PHP's `SocialiteWasCalled::extendSocialite`.

**Setup:** Pass a configuration callback to `laravelsocialite.New(...)`.

```go
package appconfig

import (
	laravel "go.laravel.com"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
	"github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite"
)

func SocialitePackage() laravel.Package {
	return laravelsocialite.New(func(cfg *laravelsocialite.Config) {
		cfg.Extend("corp", func(dcfg sp.DriverConfig, tr sp.Transport) (sp.Driver, error) {
			creds, err := dcfg.Credentials("corp")
			if err != nil {
				return sp.Driver{}, err
			}
			spec := sp.StandardOAuth2Spec(
				"corp",
				"https://sso.corp.example.test/oauth2/authorize",
				"https://sso.corp.example.test/oauth2/token",
				"https://sso.corp.example.test/oauth2/userinfo",
			)
			spec.DefaultScopes = []string{"openid", "profile", "email"}
			return sp.OAuth2Driver(sp.NewOAuth2ProviderWithTransport(creds, spec, tr)), nil
		})
		cfg.SetDriver("corp", sp.NewDriverConfig(
			"corp-client-id",
			"corp-client-secret",
			"https://app.example.test/login/service/corp/callback",
		))
	})
}
```

**How it works and pitfalls:**
- `StandardOAuth2Spec` enables PKCE `S256` by default and validates `https://` on `AuthURL`, `TokenURL`, and `UserURL`.

## Recipe 5: Offline testing with a stub transport

**Goal:** Test login handlers without network access while ensuring test transports cannot leak into production.

**Setup:** Set `APP_ENV=testing` in test options and supply a `Transport` implementing `IsSocialiteTestFake() bool`.

```go
package tests

import (
	"context"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

type StubTransport struct {
	Handler func(ctx context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error)
}

func (s StubTransport) Send(ctx context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error) {
	return s.Handler(ctx, req)
}

// IsSocialiteTestFake marks this transport so laravelsocialite rejects it outside APP_ENV=testing.
func (StubTransport) IsSocialiteTestFake() bool { return true }
```

**How it works and pitfalls:**
- `laravelsocialite.Package.Register` and `Config.BuildManagerForEnv` reject any transport whose `IsSocialiteTestFake()` or `AllowsInsecureHTTP()` returns `true` unless `APP_ENV=testing`.

## Next steps

- Review all 11 built-in drivers in [Built-in drivers](drivers.md).
- Compare PHP and Go APIs in [Migrating from PHP](migrating-from-php.md).
- Check error sentinels in [Troubleshooting](troubleshooting.md).
