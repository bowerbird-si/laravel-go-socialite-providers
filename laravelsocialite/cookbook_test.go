package laravelsocialite_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
	"github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite"
)

type oauth2FlowRecord struct {
	Driver   string
	Issuer   string
	State    string
	Verifier string
}

type atomicOAuth2Store struct {
	mu    sync.Mutex
	flows map[string]oauth2FlowRecord
}

func (s *atomicOAuth2Store) Put(sessionID string, rec oauth2FlowRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flows[sessionID] = rec
}

func (s *atomicOAuth2Store) Take(sessionID string) (oauth2FlowRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.flows[sessionID]
	delete(s.flows, sessionID)
	return rec, ok
}

type oauth1SessionRecord struct {
	Driver      string `json:"driver"`
	Token       string `json:"token"`
	TokenSecret string `json:"token_secret"`
}

func TestCookbookRecipes(t *testing.T) {
	stub := markedTestTransport{fn: func(_ context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch req.URL {
		case sp.GoogleTokenURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"access_token":"g-tok","expires_in":3600,"scope":"openid profile email"}`)}, nil
		case sp.GoogleUserURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"sub":"g-1","name":"Ada Lovelace","email":"email-placeholder","email_verified":true}`)}, nil
		case sp.TwitterRequestTokenURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte("oauth_token=tw-temp&oauth_token_secret=tw-temp-sec&oauth_callback_confirmed=true")}, nil
		case sp.TwitterAccessTokenURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte("oauth_token=tw-acc&oauth_token_secret=tw-acc-sec")}, nil
		case sp.TwitterUserDetailsURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"id_str":"6253282","screen_name":"twitterapi","name":"Twitter API"}`)}, nil
		case "https://dev-123456.okta.com/oauth2/default/v1/token":
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"access_token":"okta-refreshed","scope":"openid profile email"}`)}, nil
		case "https://sso.corp.example.test/oauth2/userinfo":
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"sub":"corp-42","name":"Corp User","email":"email-placeholder","email_verified":true}`)}, nil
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

	// Recipe 1: OAuth 2.0 redirect + single-record atomic callback + replay rejection.
	store := &atomicOAuth2Store{flows: make(map[string]oauth2FlowRecord)}
	google, err := laravelsocialite.OAuth2From(ctx, "google")
	if err != nil {
		t.Fatalf("google: %v", err)
	}
	auth, err := google.AuthorizationRequest()
	if err != nil {
		t.Fatalf("AuthorizationRequest: %v", err)
	}
	store.Put("sess-1", oauth2FlowRecord{
		Driver:   "google",
		Issuer:   "https://accounts.google.com",
		State:    auth.State.Value(),
		Verifier: auth.PKCEVerifier.Value(),
	})

	browserCallbackState := auth.State.Value()
	rec, ok := store.Take("sess-1")
	if !ok || rec.Driver != "google" {
		t.Fatalf("expected stored flow record")
	}
	user, err := google.ExchangeCode(ctx, "code-1", browserCallbackState, rec.State, rec.Verifier)
	if err != nil || user.ID != "g-1" {
		t.Fatalf("Recipe 1 failed: user=%v err=%v", user, err)
	}
	if _, ok := store.Take("sess-1"); ok {
		t.Fatalf("expected flow record to be consumed")
	}

	// Recipe 2: Twitter OAuth 1.0a flow with explicit DTO persistence (since OAuth1RequestToken.MarshalJSON redacts).
	twitter, err := laravelsocialite.OAuth1From(ctx, "twitter")
	if err != nil {
		t.Fatalf("twitter: %v", err)
	}
	twAuth, err := twitter.RequestToken(ctx)
	if err != nil {
		t.Fatalf("RequestToken: %v", err)
	}
	encoded, err := json.Marshal(oauth1SessionRecord{
		Driver:      "twitter",
		Token:       twAuth.RequestToken.Token,
		TokenSecret: twAuth.RequestToken.TokenSecret.Value(),
	})
	if err != nil {
		t.Fatalf("marshal oauth1SessionRecord: %v", err)
	}
	var decoded oauth1SessionRecord
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal oauth1SessionRecord: %v", err)
	}
	reconstructed := sp.OAuth1RequestToken{
		Token:       decoded.Token,
		TokenSecret: sp.NewSecret(decoded.TokenSecret),
	}
	twUser, err := twitter.UserFromCallback(ctx, "tw-temp", "tw-verifier", &reconstructed)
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

func TestConcurrentCallbackAtomicConsumption(t *testing.T) {
	stub := markedTestTransport{fn: func(_ context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch req.URL {
		case sp.GoogleTokenURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"access_token":"g-tok","expires_in":3600}`)}, nil
		case sp.GoogleUserURL:
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"sub":"g-1","name":"Ada Lovelace","email":"email-placeholder","email_verified":true}`)}, nil
		default:
			return sp.HTTPResponse{StatusCode: 404}, nil
		}
	}}
	app, err := bootApp(t, map[string]string{
		"APP_ENV":           "testing",
		"GOOGLE_APP_ID":     "g-id",
		"GOOGLE_APP_SECRET": "g-sec",
	}, laravelsocialite.New(func(cfg *laravelsocialite.Config) {
		cfg.Transport = stub
	}))
	if err != nil {
		t.Fatalf("bootApp: %v", err)
	}
	ctx := app.Context(t.Context())
	google, err := laravelsocialite.OAuth2From(ctx, "google")
	if err != nil {
		t.Fatalf("google: %v", err)
	}
	auth, err := google.AuthorizationRequest()
	if err != nil {
		t.Fatalf("AuthorizationRequest: %v", err)
	}

	store := &atomicOAuth2Store{flows: make(map[string]oauth2FlowRecord)}
	store.Put("sess-race", oauth2FlowRecord{
		Driver:   "google",
		Issuer:   "https://accounts.google.com",
		State:    auth.State.Value(),
		Verifier: auth.PKCEVerifier.Value(),
	})

	browserState := auth.State.Value()
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec, ok := store.Take("sess-race")
			if !ok {
				results <- sp.ErrStateMismatch
				return
			}
			_, callErr := google.ExchangeCode(ctx, "code-race", browserState, rec.State, rec.Verifier)
			results <- callErr
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var successes, mismatches int
	for r := range results {
		if r == nil {
			successes++
		} else if errors.Is(r, sp.ErrStateMismatch) {
			mismatches++
		} else {
			t.Fatalf("unexpected concurrent callback error: %v", r)
		}
	}
	if successes != 1 || mismatches != 1 {
		t.Fatalf("concurrent callbacks: successes=%d mismatches=%d, want 1 and 1", successes, mismatches)
	}
}
