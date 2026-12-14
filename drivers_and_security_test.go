package socialiteproviders_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

type recordedReq struct {
	method   string
	url      string
	headers  [][2]string
	formBody [][2]string
}

type mockTransport struct {
	mu       sync.Mutex
	requests []recordedReq
	handler  func(req sp.HTTPRequest) (sp.HTTPResponse, error)
}

func (m *mockTransport) Send(_ context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error) {
	m.mu.Lock()
	m.requests = append(m.requests, recordedReq{
		method:   req.Method,
		url:      req.URL,
		headers:  slices.Clone(req.Headers),
		formBody: slices.Clone(req.FormBody),
	})
	m.mu.Unlock()
	return m.handler(req)
}

func headerValue(headers [][2]string, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h[0], name) {
			return h[1]
		}
	}
	return ""
}

func formValue(form [][2]string, key string) string {
	for _, kv := range form {
		if kv[0] == key {
			return kv[1]
		}
	}
	return ""
}

func TestGoogleEndToEndWithPKCEAndRefreshPreserve(t *testing.T) {
	mock := &mockTransport{handler: func(req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch req.URL {
		case sp.GoogleTokenURL:
			if formValue(req.FormBody, "grant_type") == "refresh_token" {
				return sp.HTTPResponse{
					StatusCode: 200,
					Body:       []byte(`{"access_token":"new-google-token","expires_in":1800,"scope":"openid email"}`),
				}, nil
			}
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"access_token":"google-access-token","refresh_token":"google-refresh-token","expires_in":3600,"scope":"openid profile email"}`),
			}, nil
		case sp.GoogleUserURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"sub":"110169484474386276334","name":"Ada Lovelace","email":"ada@example.test","email_verified":true,"picture":"https://lh3.googleusercontent.com/a/ada"}`),
			}, nil
		default:
			return sp.HTTPResponse{StatusCode: 404}, nil
		}
	}}

	creds, err := sp.NewProviderCredentials("google-id", "google-secret", "https://app.example.test/login/service/google/callback")
	if err != nil {
		t.Fatalf("creds: %v", err)
	}
	google, err := sp.NewGoogle(creds).SelectAccount(true).HostedDomain("example.org").WithTransport(mock).Build()
	if err != nil {
		t.Fatalf("google build: %v", err)
	}

	auth, err := google.AuthorizationRequest()
	if err != nil {
		t.Fatalf("AuthorizationRequest: %v", err)
	}
	if auth.State.IsEmpty() || auth.PKCEVerifier.IsEmpty() {
		t.Fatalf("expected non-empty state and PKCE verifier")
	}
	if !strings.Contains(auth.URL, "code_challenge_method=S256") || !strings.Contains(auth.URL, "prompt=select_account") {
		t.Fatalf("unexpected auth URL: %s", auth.URL)
	}

	user, err := google.ExchangeCode(context.Background(), "auth-code-1", auth.State.Value(), auth.State.Value(), auth.PKCEVerifier.Value())
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if user.ID != "110169484474386276334" || user.Email != "ada@example.test" {
		t.Fatalf("unexpected user: %s", user)
	}
	if user.EmailVerified == nil || !*user.EmailVerified {
		t.Fatalf("expected EmailVerified=true")
	}
	if user.RefreshTokenValue() != "google-refresh-token" {
		t.Fatalf("expected refresh token")
	}

	// Verify refresh preserves the original refresh token when Google omits it.
	refreshed, err := google.RefreshToken(context.Background(), user.RefreshTokenValue())
	if err != nil {
		t.Fatalf("RefreshToken: %v", err)
	}
	if refreshed.AccessToken.Value() != "new-google-token" {
		t.Fatalf("unexpected refreshed access token")
	}
	if refreshed.RefreshToken.Value() != "google-refresh-token" {
		t.Fatalf("expected preserved refresh token, got %q", refreshed.RefreshToken.Value())
	}
}

func TestGitHubFallsBackToPrimaryVerifiedEmail(t *testing.T) {
	mock := &mockTransport{handler: func(req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch req.URL {
		case sp.GitHubUserURL:
			if headerValue(req.Headers, "Authorization") != "token gh-tok" {
				t.Fatalf("unexpected GitHub auth header: %q", headerValue(req.Headers, "Authorization"))
			}
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"id":583231,"login":"octocat","name":"The Octocat","email":"public-unverified@example.test","avatar_url":"https://avatars.githubusercontent.com/u/583231"}`),
			}, nil
		case sp.GitHubUserEmailsURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`[{"email":"secondary@example.test","primary":false,"verified":true},{"email":"primary-unverified@example.test","primary":true,"verified":false},{"email":"primary-verified@example.test","primary":true,"verified":true}]`),
			}, nil
		default:
			return sp.HTTPResponse{StatusCode: 404}, nil
		}
	}}

	creds, _ := sp.NewProviderCredentials("gh-id", "gh-secret", "https://app.example.test/callback")
	gh, err := sp.NewGitHub(creds).WithTransport(mock).Build()
	if err != nil {
		t.Fatalf("github build: %v", err)
	}

	user, err := gh.UserFromToken(context.Background(), "gh-tok")
	if err != nil {
		t.Fatalf("UserFromToken: %v", err)
	}
	if user.Email != "primary-verified@example.test" {
		t.Fatalf("email = %q, want primary-verified@example.test", user.Email)
	}
	if user.EmailVerified != nil {
		t.Fatalf("expected EmailVerified=nil for GitHub")
	}
}

func TestGitHubEmailsFallbackFailureDoesNotFailLogin(t *testing.T) {
	mock := &mockTransport{handler: func(req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch req.URL {
		case sp.GitHubUserURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"id":42,"login":"ghost","email":"public@example.test"}`),
			}, nil
		case sp.GitHubUserEmailsURL:
			return sp.HTTPResponse{StatusCode: 403, Body: []byte(`{"message":"forbidden"}`)}, nil
		default:
			return sp.HTTPResponse{StatusCode: 404}, nil
		}
	}}

	creds, _ := sp.NewProviderCredentials("gh-id", "gh-secret", "https://app.example.test/callback")
	gh, _ := sp.NewGitHub(creds).WithTransport(mock).Build()
	user, err := gh.UserFromToken(context.Background(), "gh-tok")
	if err != nil {
		t.Fatalf("expected login to succeed despite /user/emails 403, got %v", err)
	}
	// PHP parity: public /user email is NOT kept when user:email scope is requested.
	if user.Email != "" {
		t.Fatalf("expected empty email when /user/emails fails, got %q", user.Email)
	}
}

func TestSlackUnwrapsAuthedUserAndMapsIdentity(t *testing.T) {
	mock := &mockTransport{handler: func(req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch req.URL {
		case sp.SlackTokenURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"ok":true,"access_token":"xoxb-bot-secret","authed_user":{"id":"U0G9QF9C6","scope":"identity.basic,identity.email","access_token":"xoxp-user-secret"}}`),
			}, nil
		case sp.SlackUserURL:
			if headerValue(req.Headers, "Authorization") != "Bearer xoxp-user-secret" {
				t.Fatalf("expected unwrapped user token, got %q", headerValue(req.Headers, "Authorization"))
			}
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"ok":true,"user":{"id":"U0G9QF9C6","name":"Grace Hopper","email":"grace@example.test","image_512":"https://avatars.slack-edge.com/grace.png"}}`),
			}, nil
		default:
			return sp.HTTPResponse{StatusCode: 404}, nil
		}
	}}

	creds, _ := sp.NewProviderCredentials("slack-id", "slack-secret", "https://app.example.test/callback")
	slack, _ := sp.NewSlack(creds).WithTransport(mock).Build()
	user, err := slack.ExchangeCode(context.Background(), "slack-code", "st", "st", "")
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if user.ID != "U0G9QF9C6" || user.TokenValue() != "xoxp-user-secret" {
		t.Fatalf("unexpected slack user: %s", user)
	}
	if !slices.Equal(user.ApprovedScopes, []string{"identity.basic", "identity.email"}) {
		t.Fatalf("approved scopes = %v", user.ApprovedScopes)
	}
}

func TestFacebookAppsecretProofAndExpiresFallback(t *testing.T) {
	var seenURL string
	mock := &mockTransport{handler: func(req sp.HTTPRequest) (sp.HTTPResponse, error) {
		if strings.HasPrefix(req.URL, "https://graph.facebook.com/v23.0/oauth/access_token") {
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"access_token":"EAAJZCtestAccessToken12345","expires":5184000}`),
			}, nil
		}
		seenURL = req.URL
		return sp.HTTPResponse{
			StatusCode: 200,
			Body:       []byte(`{"id":"1020304050","name":"Linus Example","email":"linus@example.test","picture":{"data":{"url":"https://platform-lookaside.fbsbx.com/avatar.jpg"}}}`),
		}, nil
	}}

	creds, _ := sp.NewProviderCredentials("fb-id", "fb-app-secret-value", "https://app.example.test/callback")
	fb, _ := sp.NewFacebook(creds).WithTransport(mock).Build()
	user, err := fb.ExchangeCode(context.Background(), "fb-code", "st", "st", "")
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	parsed, err := url.Parse(seenURL)
	if err != nil {
		t.Fatalf("parse seenURL: %v", err)
	}
	wantProof := "b476baf7a90bf16fe8e7cbb7f162e732833bd93bff8df321cdca3f2ca8a87d29"
	if got := parsed.Query().Get("appsecret_proof"); got != wantProof {
		t.Fatalf("appsecret_proof = %q, want %q", got, wantProof)
	}
	if user.ExpiresIn == nil || *user.ExpiresIn != 5184000 {
		t.Fatalf("expected expires fallback 5184000, got %v", user.ExpiresIn)
	}
}

func TestTwitchSendsClientIDHeaderAndRejectsEmptyData(t *testing.T) {
	var seenClientID string
	mock := &mockTransport{handler: func(req sp.HTTPRequest) (sp.HTTPResponse, error) {
		seenClientID = headerValue(req.Headers, "Client-Id")
		return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"data":[]}`)}, nil
	}}

	creds, _ := sp.NewProviderCredentials("twitch-client-id", "twitch-secret", "https://app.example.test/callback")
	tw, _ := sp.NewTwitch(creds).WithTransport(mock).Build()
	_, err := tw.UserFromToken(context.Background(), "twitch-token")
	if !errors.Is(err, sp.ErrInvalidUserResponse) {
		t.Fatalf("expected ErrInvalidUserResponse, got %v", err)
	}
	if seenClientID != "twitch-client-id" {
		t.Fatalf("Client-Id header = %q, want twitch-client-id", seenClientID)
	}
}

func TestAzureOktaGitLabDiscordEndToEnd(t *testing.T) {
	mock := &mockTransport{handler: func(req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch {
		case strings.Contains(req.URL, "graph.microsoft.com"):
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"id":"az-1","displayName":"Adele","userPrincipalName":"adele@contoso.onmicrosoft.com","mail":"adele@contoso.com"}`)}, nil
		case strings.Contains(req.URL, "okta.com/oauth2/default/v1/token"):
			wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("ok-id:ok-sec"))
			if got := headerValue(req.Headers, "Authorization"); got != wantBasic {
				t.Fatalf("Okta Basic header = %q, want %q", got, wantBasic)
			}
			if got := headerValue(req.Headers, "Cache-Control"); got != "no-cache" {
				t.Fatalf("Okta Cache-Control = %q, want no-cache", got)
			}
			if formValue(req.FormBody, "grant_type") != "refresh_token" ||
				formValue(req.FormBody, "refresh_token") != "ok-ref-1" ||
				formValue(req.FormBody, "scope") != "openid profile email" {
				t.Fatalf("unexpected Okta refresh form: %v", req.FormBody)
			}
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"access_token":"okta-new","refresh_token":"okta-ref-2","scope":"openid profile email"}`)}, nil
		case strings.Contains(req.URL, "okta.com/oauth2/default/v1/userinfo"):
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"sub":"okta-1","nickname":"jdoe","name":"Jane Doe","email":"jane@example.test","email_verified":true}`)}, nil
		case strings.Contains(req.URL, "git.internal.example.test/api/v4/user"):
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"id":1001,"username":"jdoe","name":"Jane Doe","email":"jane@gitlab.example.test","avatar_url":"https://git.internal.example.test/a.png"}`)}, nil
		case strings.Contains(req.URL, "discord.com/api/users/@me"):
			return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"id":"80351110224678912","username":"nelly","discriminator":"0","email":"nelly@example.test","verified":true,"avatar":"a_8342729096ea3675442027381ff50dfe"}`)}, nil
		default:
			return sp.HTTPResponse{StatusCode: 404}, nil
		}
	}}

	mgr := sp.NewManagerWithTransport(mock)
	mgr.Configure("azure", sp.NewDriverConfig("az-id", "az-sec", "https://app.example.test/cb").WithOption("tenant", "contoso.onmicrosoft.com"))
	mgr.Configure("okta", sp.NewDriverConfig("ok-id", "ok-sec", "https://app.example.test/cb").WithOption("base_url", "https://dev-123456.okta.com").WithOption("auth_server_id", "default"))
	mgr.Configure("gitlab", sp.NewDriverConfig("gl-id", "gl-sec", "https://app.example.test/cb").WithOption("instance_uri", "https://git.internal.example.test"))
	mgr.Configure("discord", sp.NewDriverConfig("dc-id", "dc-sec", "https://app.example.test/cb").WithOption("allow_gif_avatars", "false").WithOption("avatar_default_extension", "webp"))

	az, err := mgr.OAuth2("azure")
	if err != nil {
		t.Fatalf("azure: %v", err)
	}
	azUser, err := az.UserFromToken(context.Background(), "az-tok")
	if err != nil || azUser.Email != "adele@contoso.onmicrosoft.com" || azUser.EmailVerified != nil {
		t.Fatalf("unexpected azure user: %v, err=%v", azUser, err)
	}

	okt, err := mgr.OAuth2("okta")
	if err != nil {
		t.Fatalf("okta: %v", err)
	}
	oktUser, err := okt.UserFromToken(context.Background(), "ok-tok")
	if err != nil || oktUser.EmailVerified == nil || !*oktUser.EmailVerified {
		t.Fatalf("unexpected okta user: %v, err=%v", oktUser, err)
	}
	if _, err := okt.RefreshToken(context.Background(), "ok-ref-1"); err != nil {
		t.Fatalf("okta refresh: %v", err)
	}

	gl, err := mgr.OAuth2("gitlab")
	if err != nil {
		t.Fatalf("gitlab: %v", err)
	}
	glUser, err := gl.UserFromToken(context.Background(), "gl-tok")
	if err != nil || glUser.ID != "1001" || glUser.Nickname != "jdoe" {
		t.Fatalf("unexpected gitlab user: %v, err=%v", glUser, err)
	}

	dc, err := mgr.OAuth2("discord")
	if err != nil {
		t.Fatalf("discord: %v", err)
	}
	dcUser, err := dc.UserFromToken(context.Background(), "dc-tok")
	if err != nil {
		t.Fatalf("discord user: %v", err)
	}
	// Documented divergence: allow_gif_avatars=false is respected rather than PHP empty(false).
	if want := "https://cdn.discordapp.com/avatars/80351110224678912/a_8342729096ea3675442027381ff50dfe.webp"; dcUser.Avatar != want {
		t.Fatalf("discord avatar = %q, want %q", dcUser.Avatar, want)
	}
	if dcUser.EmailVerified == nil || !*dcUser.EmailVerified {
		t.Fatalf("expected Discord EmailVerified=true")
	}
}

func TestOAuth1RFC5849AppendixAVector(t *testing.T) {
	if got := sp.PercentEncode("Ladies + Gentlemen"); got != "Ladies%20%2B%20Gentlemen" {
		t.Fatalf("PercentEncode = %q", got)
	}

	// RFC 5849 Section 3.4.1 / OAuth 1.0a standard test vector (photos.example.net).
	photosParams := [][2]string{
		{"oauth_consumer_key", "dpf43f3p2l4k3l03"},
		{"oauth_token", "nnch734d00sl2jdk"},
		{"oauth_signature_method", "HMAC-SHA1"},
		{"oauth_timestamp", "1191242096"},
		{"oauth_nonce", "kllo9940pd9333jh"},
		{"oauth_version", "1.0"},
	}
	photosSig, err := sp.HMACSHA1Sign(
		"GET",
		"http://photos.example.net/photos?file=vacation.jpg&size=original",
		photosParams,
		"kd94hf93k423kf44",
		"pfkkdhi9sl3r4s00",
	)
	if err != nil {
		t.Fatalf("HMACSHA1Sign (photos): %v", err)
	}
	if want := "tR3+Ty81lMeYAr/Fid0kMTYa/WM="; photosSig != want {
		t.Fatalf("RFC 5849 photos sig = %q, want %q", photosSig, want)
	}

	// RFC 5849 Section 3.4.1.1 / 3.4.1.3.2 default-port and parameter-sorting vector.
	reqParams := [][2]string{
		{"oauth_consumer_key", "9djdj82h48djs9d2"},
		{"oauth_token", "kkk9d7dh3k39sjv7"},
		{"oauth_signature_method", "HMAC-SHA1"},
		{"oauth_timestamp", "137131201"},
		{"oauth_nonce", "7d8f3e4a"},
		{"c2", ""},
		{"a3", "2 q"},
	}
	reqSig, err := sp.HMACSHA1Sign(
		"POST",
		"http://example.com:80/request?b5=%3D%253D&a3=a&c%40=&a2=r%20b",
		reqParams,
		"j49sk3j29djd",
		"dh893hdasih9",
	)
	if err != nil {
		t.Fatalf("HMACSHA1Sign (request): %v", err)
	}
	if want := "r6/TJjbCOr97/+UU0NsvSne7s5g="; reqSig != want {
		t.Fatalf("RFC 5849 request sig = %q, want %q", reqSig, want)
	}
}

func TestTwitterOAuth1FullThreeLeggedFlowAndSecurityChecks(t *testing.T) {
	mock := &mockTransport{handler: func(req sp.HTTPRequest) (sp.HTTPResponse, error) {
		switch req.URL {
		case sp.TwitterRequestTokenURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte("oauth_token=temp-tok-1&oauth_token_secret=temp-sec-1&oauth_callback_confirmed=true"),
			}, nil
		case sp.TwitterAccessTokenURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte("oauth_token=access-tok-1&oauth_token_secret=access-sec-1&user_id=6253282&screen_name=twitterapi"),
			}, nil
		case sp.TwitterUserDetailsURL:
			return sp.HTTPResponse{
				StatusCode: 200,
				Body:       []byte(`{"id":6253282,"id_str":"6253282","screen_name":"twitterapi","name":"Twitter API","email":"api@twitter.example.test","profile_image_url":"https://pbs.twimg.com/a.png"}`),
			}, nil
		default:
			return sp.HTTPResponse{StatusCode: 404}, nil
		}
	}}

	creds, _ := sp.NewProviderCredentials("tw-key", "tw-secret", "https://app.example.test/login/service/twitter/callback")
	tw, err := sp.NewTwitter(creds).WithTransport(mock).Build()
	if err != nil {
		t.Fatalf("twitter build: %v", err)
	}

	auth, err := tw.RequestToken(context.Background())
	if err != nil {
		t.Fatalf("RequestToken: %v", err)
	}
	if auth.URL != "https://api.twitter.com/oauth/authenticate?oauth_token=temp-tok-1" {
		t.Fatalf("unexpected auth URL: %s", auth.URL)
	}

	// Mismatched callback token must fail with ErrStateMismatch and still clear stored token!
	badStored := sp.OAuth1RequestToken{Token: auth.RequestToken.Token, TokenSecret: auth.RequestToken.TokenSecret.Clone()}
	if _, err := tw.UserFromCallback(context.Background(), "wrong-token", "verifier-1", &badStored); !errors.Is(err, sp.ErrStateMismatch) {
		t.Fatalf("expected ErrStateMismatch, got %v", err)
	}
	if badStored.Token != "" || !badStored.TokenSecret.IsEmpty() {
		t.Fatalf("expected stored OAuth1RequestToken to be cleared on error")
	}

	// Valid callback succeeds and clears stored request token.
	stored := auth.RequestToken
	user, err := tw.UserFromCallback(context.Background(), "temp-tok-1", "verifier-1", &stored)
	if err != nil {
		t.Fatalf("UserFromCallback: %v", err)
	}
	if stored.Token != "" || !stored.TokenSecret.IsEmpty() {
		t.Fatalf("expected stored OAuth1RequestToken to be cleared after success")
	}
	if user.ID != "6253282" || user.Nickname != "twitterapi" || user.TokenValue() != "access-tok-1" || user.TokenSecretValue() != "access-sec-1" {
		t.Fatalf("unexpected twitter user: %s", user)
	}
}

func TestTwitterRejectsUnconfirmedCallback(t *testing.T) {
	mock := &mockTransport{handler: func(_ sp.HTTPRequest) (sp.HTTPResponse, error) {
		return sp.HTTPResponse{
			StatusCode: 200,
			Body:       []byte("oauth_token=t&oauth_token_secret=s&oauth_callback_confirmed=false"),
		}, nil
	}}
	creds, _ := sp.NewProviderCredentials("tw-key", "tw-secret", "https://app.example.test/cb")
	tw, _ := sp.NewTwitter(creds).WithTransport(mock).Build()
	if _, err := tw.RequestToken(context.Background()); !errors.Is(err, sp.ErrCallbackNotConfirmed) {
		t.Fatalf("expected ErrCallbackNotConfirmed, got %v", err)
	}
}

func TestManagerSupportsAllBuiltinsAndCustomExtend(t *testing.T) {
	mgr := sp.NewManagerWithTransport(sp.TransportFunc(func(_ context.Context, _ sp.HTTPRequest) (sp.HTTPResponse, error) {
		return sp.HTTPResponse{StatusCode: 200, Body: []byte(`{}`)}, nil
	}))

	builtins := sp.BuiltinDrivers()
	if len(builtins) != 11 {
		t.Fatalf("expected 11 builtins, got %d", len(builtins))
	}
	for _, name := range builtins {
		if !mgr.HasDriver(name) {
			t.Fatalf("missing builtin driver %q", name)
		}
		cfg := sp.NewDriverConfig("id-"+name, "sec-"+name, "https://app.example.test/cb/"+name)
		if name == "okta" {
			cfg = cfg.WithOption("base_url", "https://dev-123.okta.com")
		}
		mgr.Configure(name, cfg)
		drv, err := mgr.Driver(name)
		if err != nil {
			t.Fatalf("resolve %q: %v", name, err)
		}
		if drv.Name() != name {
			t.Fatalf("driver name = %q, want %q", drv.Name(), name)
		}
	}
	if !slices.Equal(mgr.ActiveDrivers(), builtins) {
		t.Fatalf("active drivers = %v, want %v", mgr.ActiveDrivers(), builtins)
	}

	// Protocol mismatch checks
	if _, err := mgr.OAuth1("google"); !errors.Is(err, sp.ErrProtocolMismatch) {
		t.Fatalf("expected ErrProtocolMismatch for OAuth1(google), got %v", err)
	}
	if _, err := mgr.OAuth2("twitter"); !errors.Is(err, sp.ErrProtocolMismatch) {
		t.Fatalf("expected ErrProtocolMismatch for OAuth2(twitter), got %v", err)
	}
	if _, err := mgr.Driver("nonexistent"); !errors.Is(err, sp.ErrUnknownDriver) {
		t.Fatalf("expected ErrUnknownDriver, got %v", err)
	}

	// Custom driver via Extend
	mgr.Extend("acme", func(cfg sp.DriverConfig, tr sp.Transport) (sp.Driver, error) {
		creds, err := cfg.Credentials("acme")
		if err != nil {
			return sp.Driver{}, err
		}
		spec := sp.StandardOAuth2Spec(
			"acme",
			"https://idp.acme.test/authorize",
			"https://idp.acme.test/token",
			"https://idp.acme.test/userinfo",
		)
		return sp.OAuth2Driver(sp.NewOAuth2ProviderWithTransport(creds, spec, tr)), nil
	})
	if _, err := mgr.Driver("acme"); !errors.Is(err, sp.ErrDriverNotConfigured) {
		t.Fatalf("expected ErrDriverNotConfigured before configure, got %v", err)
	}
	mgr.Configure("ACME", sp.NewDriverConfig("acme-id", "acme-sec", "https://app.example.test/cb"))
	acme, err := mgr.OAuth2("acme")
	if err != nil || acme.Name() != "acme" {
		t.Fatalf("expected custom acme driver, err=%v", err)
	}
}

func TestSecurityStatePKCEReservedParamsAndURLValidation(t *testing.T) {
	creds, err := sp.NewProviderCredentials("id", "sec", "https://app.example.test/cb")
	if err != nil {
		t.Fatalf("creds: %v", err)
	}
	google, _ := sp.NewGoogle(creds).Build()

	// Reserved parameters rejected case-insensitively
	for _, reserved := range []string{
		"client_id", "CLIENT_SECRET", "redirect_uri", "Response_Type",
		"state", "code_challenge", "code_challenge_method", "code", "code_verifier", "grant_type",
		"", "bad\nkey",
	} {
		if _, err := google.WithParam(reserved, "x"); !errors.Is(err, sp.ErrReservedParameter) {
			t.Fatalf("expected ErrReservedParameter for %q, got %v", reserved, err)
		}
	}

	// URL & segment validation
	for _, bad := range []string{
		"http://okta.example.test",
		"https://user:pass@okta.example.test",
		"https://okta.example.test/a?b=c",
		"https://okta.example.test/a#frag",
		"https://okta.example.test/../evil",
		"https://okta.example.test/%2e%2e/evil",
		"https://okta.example.test/a\\b",
		"https:okta.example.test",
		"https://okta.example.test\r\nX-Inject: 1",
	} {
		if _, err := sp.NewOkta(creds, bad).Build(); !errors.Is(err, sp.ErrInvalidURL) {
			t.Fatalf("expected ErrInvalidURL for okta base_url %q, got %v", bad, err)
		}
	}

	for _, badSeg := range []string{"", "..", ".", "common/../evil", "a/b", "a?b", "a#b", "a%2fb", "bad space"} {
		if _, err := sp.NewAzure(creds).Tenant(badSeg).Build(); !errors.Is(err, sp.ErrInvalidURL) {
			t.Fatalf("expected ErrInvalidURL for azure tenant %q, got %v", badSeg, err)
		}
		if _, err := sp.NewFacebook(creds).GraphVersion(badSeg).Build(); !errors.Is(err, sp.ErrInvalidURL) {
			t.Fatalf("expected ErrInvalidURL for facebook graph_version %q, got %v", badSeg, err)
		}
	}

	// Redirect URI validation
	for _, badRedirect := range []string{"", "ftp://example.test/cb", "https://u:p@example.test/cb", "https://example.test/cb#frag", "javascript:alert(1)"} {
		if _, err := sp.NewProviderCredentials("id", "sec", badRedirect); !errors.Is(err, sp.ErrInvalidURL) {
			t.Fatalf("expected ErrInvalidURL for redirect_uri %q, got %v", badRedirect, err)
		}
	}
}

func TestHTTPTransportEnforcesHTTPSNoRedirectsBodyCapAndErrorSanitization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "https://evil.example.test/steal", http.StatusFound)
		case "/large":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	// Default transport rejects plain http://
	defaultTr := sp.NewHTTPTransport()
	if _, err := defaultTr.Send(context.Background(), sp.NewGetRequest(srv.URL+"/ok")); !errors.Is(err, sp.ErrInvalidURL) {
		t.Fatalf("expected ErrInvalidURL for plain http on default transport, got %v", err)
	}

	// Test transport allows http, does NOT follow redirects, enforces byte cap
	testTr := &sp.HTTPTransport{
		AllowInsecureHTTPForTesting: true,
		MaxResponseBytes:            1024,
	}
	resp, err := testTr.Send(context.Background(), sp.NewGetRequest(srv.URL+"/redirect"))
	if err != nil {
		t.Fatalf("redirect request should return 302 response without following: %v", err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if err := resp.EnsureSuccess(); !errors.Is(err, sp.ErrHTTPStatus) {
		t.Fatalf("expected ErrHTTPStatus on 302, got %v", err)
	}

	if _, err := testTr.Send(context.Background(), sp.NewGetRequest(srv.URL+"/large")); !errors.Is(err, sp.ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}
}

func TestDebugRedactionCoversAllSecretBearingTypes(t *testing.T) {
	const (
		secretVal = "TOP-SECRET-VALUE-999"
		rawVal    = "PROVIDER-PRIVATE-RAW-888"
		optVal    = "OPTION-SENSITIVE-777"
		stateVal  = "STATE-SECRET-666"
		verifVal  = "VERIFIER-SECRET-555"
		tokVal    = "OAUTH1-TOKEN-444"
		tokSec    = "OAUTH1-SECRET-333"
	)

	checkAllFormats := func(name string, v any, forbidden ...string) {
		t.Helper()
		outputs := []string{
			fmt.Sprintf("%v", v),
			fmt.Sprintf("%+v", v),
			fmt.Sprintf("%#v", v),
			fmt.Sprintf("%s", v),
		}
		if lv, ok := v.(slog.LogValuer); ok {
			outputs = append(outputs, lv.LogValue().String())
		}
		if b, err := json.Marshal(v); err == nil {
			outputs = append(outputs, string(b))
		}
		for _, out := range outputs {
			for _, f := range forbidden {
				if strings.Contains(out, f) {
					t.Fatalf("%s leaked %q in output: %s", name, f, out)
				}
			}
		}
	}

	sec := sp.NewSecret(secretVal)
	checkAllFormats("Secret", sec, secretVal)

	creds, _ := sp.NewProviderCredentials("cid", secretVal, "https://app.example.test/cb")
	checkAllFormats("ProviderCredentials", creds, secretVal)

	cfg := sp.NewDriverConfig("cid", secretVal, "https://app.example.test/cb").WithOption("custom_key", optVal)
	checkAllFormats("DriverConfig", cfg, secretVal, optVal)

	user := sp.SocialUser{
		ID:           "42",
		Token:        sp.NewSecret(secretVal),
		TokenSecret:  sp.NewSecret(tokSec),
		RefreshToken: sp.NewSecret(verifVal),
		Raw:          map[string]any{"private": rawVal},
	}
	checkAllFormats("SocialUser", user, secretVal, tokSec, verifVal, rawVal)

	profile := sp.MappedProfile{ID: "42", Raw: map[string]any{"private": rawVal}}
	checkAllFormats("MappedProfile", profile, rawVal)

	auth2 := sp.OAuth2Authorization{
		URL:          "https://idp.example.test/auth?state=" + stateVal + "&client_id=cid",
		State:        sp.NewSecret(stateVal),
		PKCEVerifier: sp.NewSecret(verifVal),
	}
	checkAllFormats("OAuth2Authorization", auth2, stateVal, verifVal)

	tok2 := sp.OAuth2Token{AccessToken: sp.NewSecret(secretVal), RefreshToken: sp.NewSecret(verifVal)}
	checkAllFormats("OAuth2Token", tok2, secretVal, verifVal)

	reqTok1 := sp.OAuth1RequestToken{Token: tokVal, TokenSecret: sp.NewSecret(tokSec)}
	checkAllFormats("OAuth1RequestToken", reqTok1, tokVal, tokSec)

	auth1 := sp.OAuth1Authorization{
		URL:          "https://api.twitter.com/oauth/authenticate?oauth_token=" + tokVal,
		RequestToken: reqTok1,
	}
	checkAllFormats("OAuth1Authorization", auth1, tokVal, tokSec)

	httpReq := sp.NewPostRequest("https://u:"+secretVal+"@graph.facebook.com/me?access_token="+secretVal+"&appsecret_proof="+tokSec).
		WithHeader("Authorization", "Bearer "+secretVal).
		WithHeader("X-Api-Key", optVal).
		WithHeader("Cookie", "sid="+stateVal).
		WithForm([][2]string{{"client_secret", secretVal}})
	checkAllFormats("HTTPRequest", httpReq, secretVal, optVal, tokSec, stateVal)

	httpResp := sp.HTTPResponse{StatusCode: 200, Body: []byte(`{"access_token":"` + secretVal + `"}`)}
	checkAllFormats("HTTPResponse", httpResp, secretVal)

	// Verify OAuth2Provider and OAuth1Provider redact userinfo/query in BOTH pointer and value forms.
	oauth2Spec := sp.StandardOAuth2Spec(
		"custom",
		"https://u:"+secretVal+"@idp.example.test/auth?key="+optVal,
		"https://u:"+tokSec+"@idp.example.test/token?secret="+verifVal,
		"https://idp.example.test/user?token="+tokVal,
	)
	p2 := sp.NewOAuth2Provider(creds, oauth2Spec)
	checkAllFormats("*OAuth2Provider", p2, secretVal, optVal, tokSec, verifVal, tokVal)
	checkAllFormats("OAuth2Provider", *p2, secretVal, optVal, tokSec, verifVal, tokVal)

	oauth1Spec := sp.OAuth1Spec{
		Name:            "custom1",
		RequestTokenURL: "https://u:" + secretVal + "@idp.example.test/req?k=" + optVal,
		AuthorizeURL:    "https://idp.example.test/auth?t=" + tokVal,
		AccessTokenURL:  "https://idp.example.test/acc?s=" + tokSec,
		UserDetailsURL:  "https://idp.example.test/me?v=" + verifVal,
	}
	p1 := sp.NewOAuth1Provider(creds, oauth1Spec)
	checkAllFormats("*OAuth1Provider", p1, secretVal, optVal, tokSec, verifVal, tokVal)
	checkAllFormats("OAuth1Provider", *p1, secretVal, optVal, tokSec, verifVal, tokVal)

	// Nil provider pointers must also format cleanly without panicking.
	var nilP2 *sp.OAuth2Provider
	var nilP1 *sp.OAuth1Provider
	_ = fmt.Sprintf("%v %+v %#v %v %+v %#v", nilP2, nilP2, nilP2, nilP1, nilP1, nilP1)
}

func TestHTTPTransportIgnoresMutatedDefaultTransportAndReusesPool(t *testing.T) {
	// Mutate global http.DefaultTransport to skip TLS verification; HTTPTransport MUST NOT inherit it.
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Skip("http.DefaultTransport is not *http.Transport")
	}
	origTLS := base.TLSClientConfig
	base.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	t.Cleanup(func() { base.TLSClientConfig = origTLS })

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tlsSrv.Close()

	tr := sp.NewHTTPTransport()
	_, err := tr.Send(context.Background(), sp.NewGetRequest(tlsSrv.URL))
	if !errors.Is(err, sp.ErrTransport) {
		t.Fatalf("expected ErrTransport against self-signed TLS despite mutated DefaultTransport, got %v", err)
	}
	if !strings.Contains(err.Error(), "TLS handshake failed") {
		t.Fatalf("expected TLS handshake failed category, got %q", err.Error())
	}

	// Verify keep-alive connection pool reuse across sequential requests.
	var remoteAddrs []string
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteAddrs = append(remoteAddrs, r.RemoteAddr)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer plainSrv.Close()

	trReuse := sp.NewHTTPTransport()
	trReuse.AllowInsecureHTTPForTesting = true
	for i := 0; i < 2; i++ {
		if _, err := trReuse.Send(context.Background(), sp.NewGetRequest(plainSrv.URL)); err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
	}
	if len(remoteAddrs) != 2 || remoteAddrs[0] != remoteAddrs[1] {
		t.Fatalf("expected pooled keep-alive connection reuse, observed remote addrs %v", remoteAddrs)
	}

	// Verify two default Managers own independent HTTPTransport instances: mutating the
	// transport handed to an extension factory on mgr1 MUST NOT affect mgr2.
	mgr1 := sp.NewManager()
	mgr2 := sp.NewManager()
	var mgr1Tr, mgr2Tr *sp.HTTPTransport
	mgr1.Extend("ext", func(cfg sp.DriverConfig, tr sp.Transport) (sp.Driver, error) {
		ht := tr.(*sp.HTTPTransport)
		ht.AllowInsecureHTTPForTesting = true
		ht.RoundTripper = plainSrv.Client().Transport
		mgr1Tr = ht
		creds, err := cfg.Credentials("ext")
		if err != nil {
			return sp.Driver{}, err
		}
		return sp.OAuth2Driver(sp.NewOAuth2ProviderWithTransport(creds, sp.StandardOAuth2Spec("ext", "https://a.test/auth", "https://a.test/tok", "https://a.test/u"), tr)), nil
	})
	mgr2.Extend("ext", func(cfg sp.DriverConfig, tr sp.Transport) (sp.Driver, error) {
		mgr2Tr = tr.(*sp.HTTPTransport)
		creds, err := cfg.Credentials("ext")
		if err != nil {
			return sp.Driver{}, err
		}
		return sp.OAuth2Driver(sp.NewOAuth2ProviderWithTransport(creds, sp.StandardOAuth2Spec("ext", "https://a.test/auth", "https://a.test/tok", "https://a.test/u"), tr)), nil
	})
	dc := sp.NewDriverConfig("cid", "csec", "https://app.example.test/cb")
	mgr1.Configure("ext", dc)
	mgr2.Configure("ext", dc)
	if _, err := mgr1.Driver("ext"); err != nil {
		t.Fatalf("mgr1.Driver: %v", err)
	}
	if _, err := mgr2.Driver("ext"); err != nil {
		t.Fatalf("mgr2.Driver: %v", err)
	}
	if mgr1Tr == mgr2Tr {
		t.Fatalf("expected distinct *HTTPTransport pointers per Manager")
	}
	if mgr2Tr.AllowsInsecureHTTP() || mgr2Tr.RoundTripper != nil {
		t.Fatalf("mutating mgr1 transport leaked into mgr2: insecure=%v rt=%v", mgr2Tr.AllowsInsecureHTTP(), mgr2Tr.RoundTripper)
	}
}

func TestLargeNumericUserIDPreservesPrecision(t *testing.T) {
	// 9007199254740993 = 2^53 + 1, which float64 rounds to 9007199254740992.
	mock := &mockTransport{handler: func(_ sp.HTTPRequest) (sp.HTTPResponse, error) {
		return sp.HTTPResponse{
			StatusCode: 200,
			Body:       []byte(`{"id":9007199254740993,"username":"snowflake","name":"Snowflake"}`),
		}, nil
	}}
	creds, _ := sp.NewProviderCredentials("gl-id", "gl-sec", "https://app.example.test/cb")
	gl, _ := sp.NewGitLab(creds).WithTransport(mock).Build()
	user, err := gl.UserFromToken(context.Background(), "gl-tok")
	if err != nil {
		t.Fatalf("UserFromToken: %v", err)
	}
	if user.ID != "9007199254740993" {
		t.Fatalf("large numeric ID lost precision: got %q, want 9007199254740993", user.ID)
	}
}
