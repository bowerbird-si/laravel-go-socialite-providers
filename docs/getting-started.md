# Getting started

Install `laravel-go-socialite-providers`, configure driver environment variables, and run your first OAuth 2.0 sign-in flow in Go or Laravel for Go.

## Prerequisites

- Go 1.27 or newer
- For Laravel for Go integration: `go.laravel.com v0.4.0` (the root `socialiteproviders` package has zero external dependencies)

## Install

```shellscript
go get github.com/bowerbird-si/laravel-go-socialite-providers
```

## Minimal offline OAuth 2.0 flow

This example runs without network access using `TransportFunc` to stub Google's token and userinfo endpoints, demonstrating CSRF `state`, PKCE `S256`, atomic session consumption, and replay rejection (compiled and run in [`example_test.go`](../example_test.go)):

```go
package main

import (
	"context"
	"fmt"
	"sync"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

func main() {
	stub := sp.TransportFunc(func(_ context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch req.URL {
		case sp.GoogleTokenURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"access_token":"stub-access-token","expires_in":3599,"scope":"openid profile email"}`),
			}, nil
		case sp.GoogleUserURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"sub":"110169484474386276334","name":"Ada Lovelace","email":"email-placeholder","email_verified":true}`),
			}, nil
		default:
			return sp.HTTPResponse{StatusCode: 404, Body: []byte(`{"error":"not_found"}`)}, nil
		}
	})

	manager := sp.NewManagerWithTransport(stub)
	manager.Configure("google", sp.NewDriverConfig(
		"google-client-id",
		"google-client-secret",
		"https://app.example.test/login/service/google/callback",
	))
	google, err := manager.OAuth2("google")
	if err != nil {
		panic(err)
	}

	// 1. Redirect step: persist state, verifier, driver, and issuer in one atomic record.
	auth, err := google.AuthorizationRequest()
	if err != nil {
		panic(err)
	}
	type flowRecord struct{ Driver, Issuer, State, Verifier string }
	var mu sync.Mutex
	flows := map[string]flowRecord{
		"sess-1": {
			Driver:   "google",
			Issuer:   "https://accounts.google.com",
			State:    auth.State.Value(),
			Verifier: auth.PKCEVerifier.Value(),
		},
	}
	takeFlow := func(sid string) (flowRecord, bool) {
		mu.Lock()
		defer mu.Unlock()
		rec, ok := flows[sid]
		delete(flows, sid)
		return rec, ok
	}

	// 2. Callback step: consume the record atomically BEFORE ExchangeCode.
	browserCallbackState := auth.State.Value()
	rec, ok := takeFlow("sess-1")
	if !ok || rec.Driver != "google" {
		panic(sp.ErrStateMismatch)
	}

	user, err := google.ExchangeCode(context.Background(), "code-from-google", browserCallbackState, rec.State, rec.Verifier)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Signed in %s (%s)\n", user.Name, user.Email)

	// Replaying the callback fails because takeFlow already consumed the record.
	_, ok = takeFlow("sess-1")
	fmt.Printf("Replay rejected: %t\n", !ok)
}
```

## Laravel for Go setup

Register `laravelsocialite.New()` in `laravel.Options.Packages`:

```go
package main

import (
	"context"
	"fmt"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite"
)

func main() {
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_KEY":           "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":           "https://app.example.test",
			"SESSION_DRIVER":    "memory",
			"CACHE_STORE":       "memory",
			"QUEUE_CONNECTION":  "sync",
			"GITHUB_APP_ID":     "gh-client-id",
			"GITHUB_APP_SECRET": "gh-client-secret",
		}),
		Packages: []laravel.Package{laravelsocialite.New()},
	})
	if err != nil {
		panic(err)
	}
	defer app.Close()

	ctx := app.Context(context.Background())
	github, err := laravelsocialite.OAuth2From(ctx, "github")
	if err != nil {
		panic(err)
	}
	fmt.Println(github.Name(), github.GetScopes())
}
```

## Environment variables

Each built-in driver loads credentials from `<DRIVER>_APP_ID` (or `<DRIVER>_CLIENT_ID`) and `<DRIVER>_APP_SECRET` (or `<DRIVER>_CLIENT_SECRET`). When `<DRIVER>_REDIRECT_URI` is unset, `laravelsocialite` derives `{APP_URL}/login/service/{driver}/callback`. Empty strings and `"false"` are treated as unconfigured for credentials and non-boolean options.

| Variable | Driver | Purpose |
| --- | --- | --- |
| `APP_URL` | All | Default callback base URL |
| `<DRIVER>_APP_ID` / `<DRIVER>_CLIENT_ID` | All | OAuth client ID |
| `<DRIVER>_APP_SECRET` / `<DRIVER>_CLIENT_SECRET` | All | OAuth client secret |
| `<DRIVER>_REDIRECT_URI` | All | Explicit callback redirect URI |
| `GOOGLE_SELECT_ACCOUNT`, `GOOGLE_HD` | `google` | Force account chooser (`prompt=select_account`) or Workspace domain hint |
| `SLACK_AS_BOT_USER` | `slack` | Request bot scopes in `scope` instead of `user_scope` |
| `FACEBOOK_GRAPH_VERSION`, `FACEBOOK_AS_POPUP`, `FACEBOOK_RE_REQUEST` | `facebook` | Graph API version, popup dialog, re-request declined permissions |
| `AZURE_TENANT`, `AZURE_GRAPH_URL` | `azure` | Tenant ID/domain (default `common`) and optional HTTPS Graph endpoint |
| `OKTA_BASE_URL`, `OKTA_AUTH_SERVER_ID` | `okta` | Required HTTPS Okta base URL and optional authorization server ID |
| `GITLAB_BASE_URI` | `gitlab` | Self-hosted HTTPS GitLab instance URI (default `https://gitlab.com/`) |
| `DISCORD_WITH_CONSENT`, `DISCORD_ALLOW_GIF_AVATARS`, `DISCORD_AVATAR_DEFAULT_EXTENSION` | `discord` | Consent prompt, animated `.gif` toggle, static avatar extension |
| `TWITTER_SCOPE` | `twitter` | Twitter `x_auth_access_type` (`read` or `write`) |

## Next steps

- Compare defaults and `EmailVerified` guarantees in [Built-in drivers](drivers.md).
- Copy tested OAuth 2.0, OAuth 1.0a, and extension patterns from the [Cookbook](cookbook.md).
- Review transport limits and session obligations in [Security](security.md).
