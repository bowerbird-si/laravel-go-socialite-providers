# Cookbook

End-to-end recipes for OAuth 2.0 login flows, Twitter OAuth 1.0a, enterprise logout and token refresh, custom drivers, and offline testing.

All Go recipes below are compile-checked and tested in [`laravelsocialite/cookbook_test.go`](../laravelsocialite/cookbook_test.go).

## Recipe 1: OAuth 2.0 redirect and atomic callback handler

**Goal:** Start a Google login with CSRF `state` and PKCE `S256`, consume the stored values atomically on callback, and reject replayed callbacks.

**Setup:** Register `laravelsocialite.New()` in `laravel.Options.Packages` with `GOOGLE_APP_ID`, `GOOGLE_APP_SECRET`, and `APP_URL`.

```go
package handlers

import (
	"context"
	"errors"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
	"github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite"
)

type SessionStore interface {
	Put(key, value string)
	Pull(key string) string // atomically read and delete
}

func StartGoogleLogin(ctx context.Context, session SessionStore) (string, error) {
	google, err := laravelsocialite.OAuth2From(ctx, "google")
	if err != nil {
		return "", err
	}
	auth, err := google.AuthorizationRequest()
	if err != nil {
		return "", err
	}
	session.Put("oauth_state", auth.State.Value())
	session.Put("oauth_verifier", auth.PKCEVerifier.Value())
	return auth.URL, nil
}

func FinishGoogleLogin(ctx context.Context, session SessionStore, code, callbackState string) (*sp.SocialUser, error) {
	google, err := laravelsocialite.OAuth2From(ctx, "google")
	if err != nil {
		return nil, err
	}
	// Consume both one-time values BEFORE ExchangeCode so failed callbacks cannot be replayed.
	expectedState := session.Pull("oauth_state")
	verifier := session.Pull("oauth_verifier")

	user, err := google.ExchangeCode(ctx, code, callbackState, expectedState, verifier)
	if err != nil {
		if errors.Is(err, sp.ErrStateMismatch) {
			return nil, err
		}
		return nil, err
	}
	return user, nil
}
```

**How it works and pitfalls:**
- `Pull` removes both values before `ExchangeCode` runs. A second call with the same callback URL sees empty `expectedState` and fails with `ErrStateMismatch` before any network request.
- Regenerate the HTTP session ID after `FinishGoogleLogin` succeeds to prevent session fixation.

## Recipe 2: Three-legged Twitter OAuth 1.0a flow

**Goal:** Obtain a temporary request token, redirect to Twitter, and exchange the callback verifier for user credentials.

**Setup:** Configure `TWITTER_APP_ID`, `TWITTER_APP_SECRET`, and `APP_URL` (or `TWITTER_REDIRECT_URI`).

```go
package handlers

import (
	"context"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
	"github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite"
)

func StartTwitterLogin(ctx context.Context) (sp.OAuth1Authorization, error) {
	twitter, err := laravelsocialite.OAuth1From(ctx, "twitter")
	if err != nil {
		return sp.OAuth1Authorization{}, err
	}
	// Verifies oauth_callback_confirmed=true before returning the redirect URL.
	return twitter.RequestToken(ctx)
}

func FinishTwitterLogin(ctx context.Context, callbackToken, verifier string, stored sp.OAuth1RequestToken) (*sp.SocialUser, error) {
	twitter, err := laravelsocialite.OAuth1From(ctx, "twitter")
	if err != nil {
		return nil, err
	}
	// Remove stored from the server-side session first. UserFromCallback clears &stored on exit.
	return twitter.UserFromCallback(ctx, callbackToken, verifier, &stored)
}
```

**How it works and pitfalls:**
- Use `OAuth1From` (not `OAuth2From`) for Twitter; calling `OAuth2From(ctx, "twitter")` returns `*ProtocolMismatchError`.
- `UserFromCallback` wipes `stored.Token` and `stored.TokenSecret` on both success and failure.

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
- `StandardOAuth2Spec` enables PKCE `S256` by default and uses a standard OIDC mapper (`sub`/`id`, `nickname`/`preferred_username`/`login`/`username`, `name`, `email`, `email_verified`, `picture`/`avatar_url`/`avatar`).
- The default `HTTPTransport` validates `https://` on custom driver endpoints too.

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
- Any transport whose `IsSocialiteTestFake()` returns `true` (or whose `AllowsInsecureHTTP()` returns `true`) causes `laravelsocialite.Package.Register` to fail with `ErrInvalidConfig` unless `APP_ENV=testing`.

## Next steps

- Review all 11 built-in drivers in [Built-in drivers](drivers.md).
- Compare PHP and Go APIs in [Migrating from PHP](migrating-from-php.md).
- Check error sentinels in [Troubleshooting](troubleshooting.md).
