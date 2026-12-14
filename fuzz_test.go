package socialiteproviders_test

import (
	"context"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

func FuzzOAuth1(f *testing.F) {
	f.Add([]byte("oauth_token=t1&oauth_token_secret=s1&oauth_callback_confirmed=true"), "GET", "https://api.twitter.com/1.1/account/verify_credentials.json?include_email=true", "consumer-sec", "token-sec")
	f.Add([]byte("oauth_token=a&oauth_token=b"), "POST", "https://api.twitter.com/oauth/request_token", "sec&ret", "")
	f.Add([]byte("oauth_token=bad%2&oauth_token_secret=s"), "POST", "https://api.twitter.com/oauth/access_token?a=b%20c", "k", "v")
	f.Add([]byte("oauth_token=%ff&oauth_token_secret=s"), "GET", "https://api.twitter.com/1.1/test?oauth_signature=evil", "k", "v")

	f.Fuzz(func(t *testing.T, body []byte, method, rawURI, consumerSecret, tokenSecret string) {
		_, secret, _, err := sp.ParseTokenResponse(body)
		if err == nil {
			secret.Clear()
		} else if consumerSecret != "" && len(consumerSecret) > 8 && strings.Contains(err.Error(), consumerSecret) {
			t.Fatalf("ParseTokenResponse error leaked consumerSecret")
		}

		enc := sp.PercentEncode(method)
		if strings.ContainsAny(enc, "\r\n") {
			t.Fatalf("PercentEncode produced CR/LF")
		}

		params := [][2]string{
			{"oauth_consumer_key", "key"},
			{"oauth_nonce", "nonce"},
			{"oauth_signature_method", "HMAC-SHA1"},
			{"oauth_timestamp", "1700000000"},
			{"oauth_version", "1.0"},
		}
		if sig, err := sp.HMACSHA1Sign(method, rawURI, params, consumerSecret, tokenSecret); err == nil {
			rawSig, decErr := base64.StdEncoding.DecodeString(sig)
			if decErr != nil || len(rawSig) != 20 {
				t.Fatalf("unexpected HMAC-SHA1 signature length %d (err=%v)", len(rawSig), decErr)
			}
			hdr := sp.BuildAuthorizationHeader(append(params, [2]string{"oauth_signature", sig}))
			if strings.ContainsAny(hdr, "\r\n") {
				t.Fatalf("Authorization header contains CR/LF")
			}
		}
	})
}

func FuzzProviderPayloads(f *testing.F) {
	f.Add("google", []byte(`{"access_token":"tok"}`), []byte(`{"sub":"1","name":"Ada","email":"ada@example.test","email_verified":true}`))
	f.Add("github", []byte(`{"access_token":"tok"}`), []byte(`{"id":42,"login":"octo","email":null}`))
	f.Add("slack", []byte(`{"authed_user":{"access_token":"tok"}}`), []byte(`{"user":{"id":"U1","name":"Grace"}}`))
	f.Add("slack-openid", []byte(`{"access_token":"tok"}`), []byte(`{"sub":"U1","email":"s@example.test","email_verified":true}`))
	f.Add("facebook", []byte(`{"access_token":"tok","expires":3600}`), []byte(`{"id":"1","picture":{"data":{"url":"https://example.test/a.jpg"}}}`))
	f.Add("azure", []byte(`{"access_token":"tok"}`), []byte(`{"id":"az1","displayName":"Adele","userPrincipalName":"a@contoso.onmicrosoft.com"}`))
	f.Add("okta", []byte(`{"access_token":"tok"}`), []byte(`{"sub":"ok1","email":"o@example.test","email_verified":false}`))
	f.Add("gitlab", []byte(`{"access_token":"tok"}`), []byte(`{"id":1001,"username":"jdoe"}`))
	f.Add("twitch", []byte(`{"access_token":"tok"}`), []byte(`{"data":[{"id":"1","display_name":"Dev"}]}`))
	f.Add("discord", []byte(`{"access_token":"tok"}`), []byte(`{"id":"8035","username":"nelly","discriminator":"0","avatar":"a_1234"}`))
	f.Add("google", []byte(`{"access_token": "broken`), []byte(`{"sub":""}`))

	f.Fuzz(func(t *testing.T, driver string, tokenBody, userBody []byte) {
		const (
			clientSecret = "FUZZ-CLIENT-SECRET-987654321"
			verifier     = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		)
		tr := sp.TransportFunc(func(_ context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error) {
			if req.Method == "POST" {
				return sp.HTTPResponse{StatusCode: 200, Body: append([]byte(nil), tokenBody...)}, nil
			}
			return sp.HTTPResponse{StatusCode: 200, Body: append([]byte(nil), userBody...)}, nil
		})
		mgr := sp.NewManagerWithTransport(tr)
		cfg := sp.NewDriverConfig("fuzz-client", clientSecret, "https://app.example.test/cb").
			WithOption("base_url", "https://dev-123.okta.com")
		normalized := strings.ToLower(strings.TrimSpace(driver))
		if !mgr.HasDriver(normalized) || normalized == "twitter" {
			driver = "google"
		} else {
			driver = normalized
		}
		mgr.Configure(driver, cfg)
		p, err := mgr.OAuth2(driver)
		if err != nil {
			t.Fatalf("resolve %q: %v", driver, err)
		}
		v := ""
		if p.UsesPKCE() {
			v = verifier
		}
		user, err := p.ExchangeCode(context.Background(), "fuzz-code", "st", "st", v)
		if err != nil {
			if strings.Contains(err.Error(), clientSecret) || strings.Contains(err.Error(), verifier) {
				t.Fatalf("error leaked secret: %s", err.Error())
			}
			return
		}
		if strings.TrimSpace(user.ID) == "" {
			t.Fatalf("accepted empty user ID for driver %q", driver)
		}
	})
}

func FuzzURLsAndCallbacks(f *testing.F) {
	f.Add("https://dev-123.okta.com", "default", "contoso.onmicrosoft.com", "prompt", "select_account", "st-1", "st-2")
	f.Add("https://evil.test/../x", "../bad", "common/../../x", "state", "hijack", "", "st-2")
	f.Add("http://plain.test", "ok", "ok", "custom", "a&state=b", "same", "same")
	f.Add("https://user:pass@okta.test", "v1", "tenant%2e%2e", "scope", "email", "st", "st")

	f.Fuzz(func(t *testing.T, baseURL, seg, tenant, paramKey, paramVal, cbState, expectedState string) {
		creds, err := sp.NewProviderCredentials("cid", "csec", "https://app.example.test/cb")
		if err != nil {
			t.Fatalf("creds: %v", err)
		}
		if p, err := sp.NewOkta(creds, baseURL).AuthServerID(seg).Build(); err == nil {
			if !strings.HasPrefix(p.TokenURL(), "https://") {
				t.Fatalf("okta accepted non-https token URL: %s", p.TokenURL())
			}
			if _, err := sp.ValidateBaseURL(p.TokenURL(), "token_url", false); err != nil {
				t.Fatalf("okta built unsafe token URL %q: %v", p.TokenURL(), err)
			}
		}
		if p, err := sp.NewAzure(creds).Tenant(tenant).Build(); err == nil {
			if !strings.HasPrefix(p.TokenURL(), "https://login.microsoftonline.com/") {
				t.Fatalf("azure escaped host: %s", p.TokenURL())
			}
		}
		if p, err := sp.NewGitLab(creds).InstanceURI(baseURL).Build(); err == nil {
			if !strings.HasPrefix(p.TokenURL(), "https://") {
				t.Fatalf("gitlab accepted non-https token URL: %s", p.TokenURL())
			}
		}

		// Fuzz custom OAuth2Spec AuthURL directly.
		customSpec := sp.StandardOAuth2Spec("custom", baseURL, "https://idp.example.test/token", "https://idp.example.test/user")
		customProv := sp.NewOAuth2Provider(creds, customSpec)
		if authURL, err := customProv.AuthorizationURLWithState("fixed-state", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); err == nil {
			if !strings.HasPrefix(strings.ToLower(authURL), "https://") {
				t.Fatalf("custom auth_url accepted non-https URL: %s", authURL)
			}
			parsed, perr := url.Parse(authURL)
			if perr != nil || parsed.User != nil || parsed.Fragment != "" {
				t.Fatalf("custom auth_url produced unsafe URL %q (err=%v)", authURL, perr)
			}
		}
		google, _ := sp.NewGoogle(creds).WithTransport(sp.TransportFunc(func(_ context.Context, _ sp.HTTPRequest) (sp.HTTPResponse, error) {
			t.Fatalf("network I/O must not happen on state mismatch")
			return sp.HTTPResponse{}, nil
		})).Build()

		if p, err := google.WithParam(paramKey, paramVal); err == nil {
			if authURL, err := p.AuthorizationURLWithState("fixed-state", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); err == nil {
				parsed, perr := url.Parse(authURL)
				if perr != nil {
					t.Fatalf("invalid generated auth URL: %v", perr)
				}
				if got := parsed.Query().Get("state"); got != "fixed-state" {
					t.Fatalf("state altered by custom param: got %q", got)
				}
				for k, vals := range parsed.Query() {
					if len(vals) != 1 {
						t.Fatalf("duplicate query parameter %q", k)
					}
				}
			}
		}

		if expectedState == "" || cbState == "" || cbState != expectedState {
			if _, err := google.ExchangeCode(context.Background(), "code", cbState, expectedState, ""); err == nil {
				t.Fatalf("expected failure for mismatched/empty state")
			}
		}
	})
}
