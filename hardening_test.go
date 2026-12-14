package socialiteproviders_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

func TestTokenEndpointErrorsNeverEchoSecrets(t *testing.T) {
	const (
		clientSecret = "super-secret-client-credential-999"
		basicMarker  = "Basic "
	)
	oktaCreds, _ := sp.NewProviderCredentials("okta-client", clientSecret, "https://app.example.test/cb")
	basicHeader := basicMarker + base64.StdEncoding.EncodeToString([]byte("okta-client:"+clientSecret))

	mock := &mockTransport{handler: func(_ sp.HTTPRequest) (sp.HTTPResponse, error) {
		return sp.HTTPResponse{
			StatusCode: 401,
			Body:       []byte("echoed header " + basicHeader + " and secret " + clientSecret),
		}, nil
	}}

	okta, err := sp.NewOkta(oktaCreds, "https://dev-123.okta.com").WithTransport(mock).Build()
	if err != nil {
		t.Fatalf("okta build: %v", err)
	}
	_, err = okta.RefreshToken(context.Background(), "refresh-token-123")
	if !errors.Is(err, sp.ErrHTTPStatus) {
		t.Fatalf("expected ErrHTTPStatus, got %v", err)
	}
	var statusErr *sp.HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != 401 || statusErr.Category != "unauthorized" {
		t.Fatalf("unexpected HTTPStatusError: %+v", statusErr)
	}
	for _, s := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		if strings.Contains(s, clientSecret) || strings.Contains(s, basicHeader) || strings.Contains(s, "echoed") {
			t.Fatalf("error leaked provider body: %s", s)
		}
	}

	// Malformed JSON containing a secret must never quote the input.
	badJSONMock := &mockTransport{handler: func(_ sp.HTTPRequest) (sp.HTTPResponse, error) {
		return sp.HTTPResponse{
			StatusCode: 200,
			Body:       []byte(`{"access_token": "` + clientSecret + `" broken`),
		}, nil
	}}
	google, _ := sp.NewGoogle(oktaCreds).WithTransport(badJSONMock).Build()
	_, err = google.ExchangeCode(context.Background(), "code-1", "st", "st", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if !errors.Is(err, sp.ErrInvalidTokenResponse) {
		t.Fatalf("expected ErrInvalidTokenResponse, got %v", err)
	}
	if strings.Contains(err.Error(), clientSecret) {
		t.Fatalf("JSON parse error leaked secret: %s", err.Error())
	}
}

func TestUserinfoErrorsNeverEchoAccessToken(t *testing.T) {
	const accessToken = "fb-access-token-secret-xyz"
	mock := &mockTransport{handler: func(_ sp.HTTPRequest) (sp.HTTPResponse, error) {
		return sp.HTTPResponse{
			StatusCode: 400,
			Body:       []byte(`{"error":"invalid token ` + accessToken + `"}`),
		}, nil
	}}
	creds, _ := sp.NewProviderCredentials("fb-id", "fb-secret", "https://app.example.test/cb")
	fb, _ := sp.NewFacebook(creds).WithTransport(mock).Build()
	_, err := fb.UserFromToken(context.Background(), accessToken)
	if !errors.Is(err, sp.ErrHTTPStatus) {
		t.Fatalf("expected ErrHTTPStatus, got %v", err)
	}
	if strings.Contains(err.Error(), accessToken) || strings.Contains(fmt.Sprintf("%#v", err), accessToken) {
		t.Fatalf("userinfo error leaked access token: %v", err)
	}
}

func TestTransportErrorsOmitRequestURL(t *testing.T) {
	// Close an httptest server immediately so Dial fails with *url.Error carrying the full URL.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := srv.URL
	srv.Close()

	const secretToken = "facebook-query-token-secret-123"
	tr := &sp.HTTPTransport{AllowInsecureHTTPForTesting: true}
	_, err := tr.Send(context.Background(), sp.NewGetRequest(closedURL+"/me?access_token="+secretToken+"&appsecret_proof=proofsecret"))
	if !errors.Is(err, sp.ErrTransport) {
		t.Fatalf("expected ErrTransport, got %v", err)
	}
	if strings.Contains(err.Error(), secretToken) || strings.Contains(err.Error(), "proofsecret") || strings.Contains(err.Error(), "access_token") {
		t.Fatalf("transport error leaked request URL: %s", err.Error())
	}

	// Custom driver with plain http:// token URL fails with ErrInvalidURL before connecting.
	creds, _ := sp.NewProviderCredentials("id", "sec", "https://app.example.test/cb")
	spec := sp.StandardOAuth2Spec("custom", "https://idp.example.test/auth", "http://insecure.example.test/token", "https://idp.example.test/user")
	custom := sp.NewOAuth2Provider(creds, spec)
	_, err = custom.ExchangeCode(context.Background(), "c", "s", "s", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if !errors.Is(err, sp.ErrInvalidURL) {
		t.Fatalf("expected ErrInvalidURL for custom driver http token URL, got %v", err)
	}
}

func TestPKCEVerifierMustBeRFC7636(t *testing.T) {
	creds, _ := sp.NewProviderCredentials("id", "sec", "https://app.example.test/cb")
	google, _ := sp.NewGoogle(creds).Build()

	// Missing or empty state fails first with ErrStateMismatch.
	if _, err := google.ExchangeCode(context.Background(), "c", "", "expected", ""); !errors.Is(err, sp.ErrStateMismatch) {
		t.Fatalf("expected ErrStateMismatch, got %v", err)
	}
	if _, err := google.ExchangeCode(context.Background(), "c", "got", "", ""); !errors.Is(err, sp.ErrStateMismatch) {
		t.Fatalf("expected ErrStateMismatch for empty expected state, got %v", err)
	}
	if _, err := google.ExchangeCode(context.Background(), "c", "got", "expected", ""); !errors.Is(err, sp.ErrStateMismatch) {
		t.Fatalf("expected ErrStateMismatch for mismatched state, got %v", err)
	}

	// Missing verifier when PKCE enabled.
	if _, err := google.ExchangeCode(context.Background(), "c", "st", "st", ""); !errors.Is(err, sp.ErrMissingPKCEVerifier) {
		t.Fatalf("expected ErrMissingPKCEVerifier, got %v", err)
	}

	// Invalid verifiers: too short (42), too long (129), disallowed char.
	for _, bad := range []string{
		strings.Repeat("a", 42),
		strings.Repeat("a", 129),
		strings.Repeat("a", 43) + "!",
		strings.Repeat("a", 43) + " ",
	} {
		if _, err := google.AuthorizationURLWithState("st", bad); !errors.Is(err, sp.ErrInvalidPKCEVerifier) {
			t.Fatalf("AuthorizationURLWithState expected ErrInvalidPKCEVerifier for len=%d, got %v", len(bad), err)
		}
		if _, err := google.ExchangeCode(context.Background(), "c", "st", "st", bad); !errors.Is(err, sp.ErrInvalidPKCEVerifier) {
			t.Fatalf("ExchangeCode expected ErrInvalidPKCEVerifier for len=%d, got %v", len(bad), err)
		}
	}
}

func TestCustomParametersReplaceWithoutDuplicatingAndValidateAuthURL(t *testing.T) {
	creds, _ := sp.NewProviderCredentials("id", "sec", "https://app.example.test/cb")
	google, _ := sp.NewGoogle(creds).Build()
	google, err := google.WithParam("scope", "custom-scope")
	if err != nil {
		t.Fatalf("WithParam(scope): %v", err)
	}
	rawURL, err := google.AuthorizationURLWithState("st-1", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if err != nil {
		t.Fatalf("AuthorizationURLWithState: %v", err)
	}
	parsed, _ := url.Parse(rawURL)
	if scopes := parsed.Query()["scope"]; len(scopes) != 1 || scopes[0] != "custom-scope" {
		t.Fatalf("expected single replaced scope=custom-scope, got %v", scopes)
	}

	// Custom auth_url rejecting reserved, duplicate, colliding, and fragment URLs.
	for _, badAuthURL := range []string{
		"https://idp.example.test/auth?state=attacker",
		"https://idp.example.test/auth?foo=1&foo=2",
		"https://idp.example.test/auth?scope=override",
		"https://idp.example.test/auth#frag",
	} {
		spec := sp.StandardOAuth2Spec("custom", badAuthURL, "https://idp.example.test/token", "https://idp.example.test/user")
		p := sp.NewOAuth2Provider(creds, spec)
		if _, err := p.AuthorizationRequest(); err == nil {
			t.Fatalf("expected error for custom auth_url %q", badAuthURL)
		}
	}
}

func TestOAuth1TokenResponsesAreStrictAndSignatureExcludesURIParam(t *testing.T) {
	for _, bad := range [][]byte{
		[]byte("oauth_token=a&oauth_token=b&oauth_token_secret=s&oauth_callback_confirmed=true"),
		[]byte("oauth_token=a&oauth_token_secret=s&oauth_callback_confirmed=true&oauth_callback_confirmed=false"),
		[]byte("oauth_token=bad%2&oauth_token_secret=s"),
		[]byte("oauth_token=bad%ZZ&oauth_token_secret=s"),
		[]byte{0xff, 0xfe, '='},
		[]byte("oauth_token=%ff%fe&oauth_token_secret=s"),
		[]byte(strings.Repeat("k=v&", 65)),
	} {
		if _, _, _, err := sp.ParseTokenResponse(bad); !errors.Is(err, sp.ErrInvalidTokenResponse) {
			t.Fatalf("expected ErrInvalidTokenResponse for %q, got %v", string(bad), err)
		}
	}

	// Verify oauth_signature inside URI query is excluded just like explicit oauth_signature.
	baseParams := [][2]string{
		{"oauth_consumer_key", "key"},
		{"oauth_nonce", "nonce"},
		{"oauth_signature_method", "HMAC-SHA1"},
		{"oauth_timestamp", "1700000000"},
		{"oauth_version", "1.0"},
	}
	sigClean, err := sp.HMACSHA1Sign("GET", "https://api.twitter.com/1.1/test?foo=bar", baseParams, "cs", "ts")
	if err != nil {
		t.Fatalf("clean sign: %v", err)
	}
	sigWithURIParam, err := sp.HMACSHA1Sign("GET", "https://api.twitter.com/1.1/test?foo=bar&oauth_signature=attacker", baseParams, "cs", "ts")
	if err != nil {
		t.Fatalf("uri param sign: %v", err)
	}
	if sigClean != sigWithURIParam {
		t.Fatalf("oauth_signature in URI query altered signature: %q != %q", sigClean, sigWithURIParam)
	}
}

func TestEmailVerifiedReflectsOnlyExplicitProviderClaims(t *testing.T) {
	creds, _ := sp.NewProviderCredentials("id", "sec", "https://app.example.test/cb")

	// Google explicit false -> *false
	google, _ := sp.NewGoogle(creds).Build()
	gp, err := google.MapRawUser(map[string]any{"sub": "1", "email": "a@example.test", "email_verified": false})
	if err != nil || gp.EmailVerified == nil || *gp.EmailVerified {
		t.Fatalf("google email_verified=false: got %v, err=%v", gp.EmailVerified, err)
	}
	// Google omitted -> nil
	gp2, err := google.MapRawUser(map[string]any{"sub": "1", "email": "a@example.test"})
	if err != nil || gp2.EmailVerified != nil {
		t.Fatalf("google omitted email_verified: got %v, err=%v", gp2.EmailVerified, err)
	}
	// Azure always nil even if payload has arbitrary fields
	azure, _ := sp.NewAzure(creds).Build()
	ap, err := azure.MapRawUser(map[string]any{"id": "1", "userPrincipalName": "a@contoso.onmicrosoft.com", "email_verified": true})
	if err != nil || ap.EmailVerified != nil {
		t.Fatalf("azure must always report nil EmailVerified, got %v", ap.EmailVerified)
	}
	// Discord explicit verified=false -> *false
	discord, _ := sp.NewDiscord(creds).Build()
	dp, err := discord.MapRawUser(map[string]any{"id": "1", "username": "u", "email": "u@example.test", "verified": false})
	if err != nil || dp.EmailVerified == nil || *dp.EmailVerified {
		t.Fatalf("discord verified=false: got %v, err=%v", dp.EmailVerified, err)
	}
}

func TestEmptyUserIdentifiersAreRejected(t *testing.T) {
	creds, _ := sp.NewProviderCredentials("id", "sec", "https://app.example.test/cb")
	google, _ := sp.NewGoogle(creds).Build()
	for _, badID := range []any{"", "   ", "\t\n"} {
		if _, err := google.MapRawUser(map[string]any{"sub": badID}); !errors.Is(err, sp.ErrInvalidUserResponse) {
			t.Fatalf("expected ErrInvalidUserResponse for empty id %q, got %v", badID, err)
		}
	}
}
