package laravelsocialite_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
	"github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite"
)

type memorySession map[string]string

func (m memorySession) Put(k, v string) { m[k] = v }

func (m memorySession) Pull(k string) string {
	v := m[k]
	delete(m, k)
	return v
}

func TestCookbookRecipes(t *testing.T) {
	stub := markedTestTransport{fn: func(_ context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch req.URL {
		case sp.GoogleTokenURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"access_token":"g-tok","expires_in":3600,"scope":"openid profile email"}`)}, nil
		case sp.GoogleUserURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"sub":"g-1","name":"Ada Lovelace","email":"ada@example.test","email_verified":true}`)}, nil
		case sp.TwitterRequestTokenURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte("oauth_token=tw-temp&oauth_token_secret=tw-temp-sec&oauth_callback_confirmed=true")}, nil
		case sp.TwitterAccessTokenURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte("oauth_token=tw-acc&oauth_token_secret=tw-acc-sec")}, nil
		case sp.TwitterUserDetailsURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"id_str":"6253282","screen_name":"twitterapi","name":"Twitter API"}`)}, nil
		case "https://dev-123456.okta.com/oauth2/default/v1/token":
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"access_token":"okta-refreshed","scope":"openid profile email"}`)}, nil
		case "https://sso.corp.example.test/oauth2/userinfo":
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"sub":"corp-42","name":"Corp User","email":"corp@example.test","email_verified":true}`)}, nil
		default:
			return sp.HTTPResponse{StatusCode: 404}, nil
		}
	}}

	pkg := laravelsocialite.New(func(cfg *laravelsocialite.Config) {
		cfg.Transport = stub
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
		cfg.SetDriver("corp", sp.NewDriverConfig("corp-id", "corp-sec", "https://app.example.test/login/service/corp/callback"))
	})

	app, err := bootApp(t, map[string]string{
		"APP_ENV":             "testing",
		"GOOGLE_APP_ID":       "g-id",
		"GOOGLE_APP_SECRET":   "g-sec",
		"TWITTER_APP_ID":      "tw-id",
		"TWITTER_APP_SECRET":  "tw-sec",
		"OKTA_APP_ID":         "ok-id",
		"OKTA_APP_SECRET":     "ok-sec",
		"OKTA_BASE_URL":       "https://dev-123456.okta.com",
		"OKTA_AUTH_SERVER_ID": "default",
	}, pkg)
	if err != nil {
		t.Fatalf("bootApp: %v", err)
	}
	ctx := app.Context(t.Context())

	// Recipe 1: OAuth 2.0 redirect + atomic callback + replay rejection.
	sess := memorySession{}
	google, err := laravelsocialite.OAuth2From(ctx, "google")
	if err != nil {
		t.Fatalf("google: %v", err)
	}
	auth, err := google.AuthorizationRequest()
	if err != nil {
		t.Fatalf("AuthorizationRequest: %v", err)
	}
	sess.Put("oauth_state", auth.State.Value())
	sess.Put("oauth_verifier", auth.PKCEVerifier.Value())

	user, err := google.ExchangeCode(ctx, "code-1", auth.State.Value(), sess.Pull("oauth_state"), sess.Pull("oauth_verifier"))
	if err != nil || user.ID != "g-1" {
		t.Fatalf("Recipe 1 failed: user=%v err=%v", user, err)
	}
	if _, err := google.ExchangeCode(ctx, "code-1", auth.State.Value(), sess.Pull("oauth_state"), sess.Pull("oauth_verifier")); !errors.Is(err, sp.ErrStateMismatch) {
		t.Fatalf("Recipe 1 replay expected ErrStateMismatch, got %v", err)
	}

	// Recipe 2: Twitter OAuth 1.0a flow.
	twitter, err := laravelsocialite.OAuth1From(ctx, "twitter")
	if err != nil {
		t.Fatalf("twitter: %v", err)
	}
	twAuth, err := twitter.RequestToken(ctx)
	if err != nil {
		t.Fatalf("RequestToken: %v", err)
	}
	stored := twAuth.RequestToken
	twUser, err := twitter.UserFromCallback(ctx, "tw-temp", "tw-verifier", &stored)
	if err != nil || twUser.ID != "6253282" {
		t.Fatalf("Recipe 2 failed: user=%v err=%v", twUser, err)
	}

	// Recipe 3: Enterprise logout URLs & Okta refresh.
	creds, _ := sp.NewProviderCredentials("id", "sec", "https://app.example.test/cb")
	azLogout, err := sp.NewAzure(creds).Tenant("contoso.onmicrosoft.com").LogoutURL("https://app.example.test/goodbye")
	if err != nil || !strings.Contains(azLogout, "contoso.onmicrosoft.com/oauth2/logout") {
		t.Fatalf("Recipe 3 azure logout: %q err=%v", azLogout, err)
	}
	okLogout, err := sp.NewOkta(creds, "https://dev-123456.okta.com").AuthServerID("default").LogoutURL("id-tok", "https://app.example.test/goodbye", "st-1")
	if err != nil || !strings.Contains(okLogout, "oauth2/default/v1/logout") {
		t.Fatalf("Recipe 3 okta logout: %q err=%v", okLogout, err)
	}
	okta, err := laravelsocialite.OAuth2From(ctx, "okta")
	if err != nil {
		t.Fatalf("okta: %v", err)
	}
	ref, err := okta.RefreshToken(ctx, "ok-ref")
	if err != nil || ref.AccessToken.Value() != "okta-refreshed" {
		t.Fatalf("Recipe 3 okta refresh: %v err=%v", ref, err)
	}

	// Recipe 4: Custom driver.
	corp, err := laravelsocialite.OAuth2From(ctx, "corp")
	if err != nil {
		t.Fatalf("corp: %v", err)
	}
	corpUser, err := corp.UserFromToken(ctx, "corp-tok")
	if err != nil || corpUser.ID != "corp-42" {
		t.Fatalf("Recipe 4 failed: user=%v err=%v", corpUser, err)
	}
}
