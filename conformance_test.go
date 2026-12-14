package socialiteproviders_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

type caseFile struct {
	Cases []map[string]any `json:"cases"`
}

type fixtureFile struct {
	Cases []struct {
		ID  string         `json:"id"`
		Out map[string]any `json:"out"`
	} `json:"cases"`
}

func loadJSONFile[T any](t *testing.T, rel string) T {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "conformance", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out T
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("decode %s: %v", rel, err)
	}
	return out
}

func loadFixtureMap(t *testing.T, group string) map[string]map[string]any {
	t.Helper()
	doc := loadJSONFile[fixtureFile](t, filepath.Join("fixtures", group+".json"))
	out := make(map[string]map[string]any, len(doc.Cases))
	for _, entry := range doc.Cases {
		out[entry.ID] = entry.Out
	}
	return out
}

func strField(m map[string]any, key, def string) string {
	if m == nil {
		return def
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return def
}

func optStrField(m map[string]any, key string) (string, bool) {
	if m == nil {
		return "", false
	}
	s, ok := m[key].(string)
	return s, ok
}

func boolField(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	b, ok := m[key].(bool)
	return b, ok
}

func mapField(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	sub, _ := m[key].(map[string]any)
	return sub
}

func strSliceField(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	arr, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, v := range arr {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func buildOAuth2FromCase(t *testing.T, c map[string]any) *sp.OAuth2Provider {
	t.Helper()
	driver := strField(c, "driver", "")
	creds, err := sp.NewProviderCredentials(
		strField(c, "client_id", "client-id"),
		strField(c, "client_secret", "client-secret"),
		strField(c, "redirect", "https://app.example.test/callback"),
	)
	if err != nil {
		t.Fatalf("NewProviderCredentials: %v", err)
	}
	cfg := mapField(c, "config")
	opts := mapField(c, "options")

	var provider *sp.OAuth2Provider
	switch driver {
	case "google":
		provider, err = sp.NewGoogle(creds).Build()
	case "github":
		provider, err = sp.NewGitHub(creds).Build()
	case "slack":
		b := sp.NewSlack(creds)
		if v, ok := boolField(opts, "as_bot_user"); ok && v {
			b.AsBotUser()
		}
		provider, err = b.Build()
	case "slack-openid":
		provider, err = sp.NewSlackOpenID(creds).Build()
	case "facebook":
		b := sp.NewFacebook(creds)
		if v, ok := boolField(opts, "as_popup"); ok && v {
			b.AsPopup()
		}
		if v, ok := boolField(opts, "re_request"); ok && v {
			b.ReRequest()
		}
		if ver, ok := optStrField(opts, "graph_version"); ok {
			b.GraphVersion(ver)
		}
		provider, err = b.Build()
	case "azure":
		b := sp.NewAzure(creds)
		if tenant, ok := optStrField(cfg, "tenant"); ok {
			b.Tenant(tenant)
		}
		provider, err = b.Build()
	case "okta":
		base := strField(cfg, "base_url", "https://example.okta.com")
		b := sp.NewOkta(creds, base)
		if id, ok := optStrField(cfg, "auth_server_id"); ok {
			b.AuthServerID(id)
		}
		provider, err = b.Build()
	case "gitlab":
		b := sp.NewGitLab(creds)
		if uri, ok := optStrField(cfg, "instance_uri"); ok {
			b.InstanceURI(uri)
		}
		provider, err = b.Build()
	case "twitch":
		provider, err = sp.NewTwitch(creds).Build()
	case "discord":
		b := sp.NewDiscord(creds)
		if v, ok := boolField(opts, "with_consent"); ok && v {
			b.WithConsent()
		}
		if v, ok := boolField(cfg, "allow_gif_avatars"); ok {
			b.AllowGIFAvatars(v)
		}
		if ext, ok := optStrField(cfg, "avatar_default_extension"); ok {
			b.AvatarDefaultExtension(ext)
		}
		provider, err = b.Build()
	default:
		t.Fatalf("unexpected oauth2 driver %q", driver)
	}
	if err != nil {
		t.Fatalf("build driver %q: %v", driver, err)
	}

	if setScopes := strSliceField(c, "set_scopes"); setScopes != nil {
		provider = provider.SetScopes(setScopes...)
	}
	if addScopes := strSliceField(c, "add_scopes"); addScopes != nil {
		provider = provider.Scopes(addScopes...)
	}
	if params := mapField(c, "params"); params != nil {
		strParams := make(map[string]string, len(params))
		for k, v := range params {
			s, ok := v.(string)
			if !ok {
				t.Fatalf("param %q is not string", k)
			}
			strParams[k] = s
		}
		provider, err = provider.WithParams(strParams)
		if err != nil {
			t.Fatalf("WithParams: %v", err)
		}
	}
	return provider
}

func TestConformanceAuthURLs(t *testing.T) {
	casesDoc := loadJSONFile[caseFile](t, filepath.Join("cases", "auth_urls.json"))
	fixtures := loadFixtureMap(t, "auth_urls")
	if len(casesDoc.Cases) != len(fixtures) {
		t.Fatalf("case count %d != fixture count %d", len(casesDoc.Cases), len(fixtures))
	}

	for _, c := range casesDoc.Cases {
		id := strField(c, "id", "")
		t.Run(id, func(t *testing.T) {
			expected, ok := fixtures[id]
			if !ok {
				t.Fatalf("missing fixture for %q", id)
			}
			switch fnName := strField(c, "fn", ""); fnName {
			case "oauth2_auth_url":
				pkceVerifier, hasPKCE := optStrField(c, "pkce_verifier")
				provider := buildOAuth2FromCase(t, c).PKCE(hasPKCE)
				state := strField(c, "state", "")

				actualURL, err := provider.AuthorizationURLWithState(state, pkceVerifier)
				if err != nil {
					t.Fatalf("AuthorizationURLWithState: %v", err)
				}

				parsed, err := url.Parse(actualURL)
				if err != nil {
					t.Fatalf("parse actual URL: %v", err)
				}
				actualBase := parsed.Scheme + "://" + parsed.Host + parsed.Path
				if want := strField(expected, "base_url", ""); actualBase != want {
					t.Fatalf("base_url = %q, want %q", actualBase, want)
				}

				actualQuery := make(map[string]string)
				for k, vals := range parsed.Query() {
					if len(vals) != 1 {
						t.Fatalf("query key %q has %d values", k, len(vals))
					}
					actualQuery[k] = vals[0]
				}
				expectedQueryRaw := mapField(expected, "query")
				expectedQuery := make(map[string]string, len(expectedQueryRaw))
				for k, v := range expectedQueryRaw {
					expectedQuery[k] = v.(string)
				}
				if !reflect.DeepEqual(actualQuery, expectedQuery) {
					t.Fatalf("query = %v, want %v", actualQuery, expectedQuery)
				}
				if want := strField(expected, "token_url", ""); provider.TokenURL() != want {
					t.Fatalf("token_url = %q, want %q", provider.TokenURL(), want)
				}
				wantScopes := strSliceField(expected, "scopes")
				if !slices.Equal(provider.GetScopes(), wantScopes) {
					t.Fatalf("scopes = %v, want %v", provider.GetScopes(), wantScopes)
				}

			case "twitter_oauth1_urls":
				creds, err := sp.NewProviderCredentials(
					"twitter-key",
					"twitter-secret",
					"https://app.example.test/login/service/twitter/callback",
				)
				if err != nil {
					t.Fatalf("creds: %v", err)
				}
				b := sp.NewTwitter(creds)
				if scope, ok := optStrField(c, "scope"); ok {
					b.Scope(scope)
				}
				twitter, err := b.Build()
				if err != nil {
					t.Fatalf("twitter build: %v", err)
				}
				tempToken := strField(c, "temp_token", "")
				if got, want := twitter.RequestTokenURL(), strField(expected, "request_token_url", ""); got != want {
					t.Fatalf("request_token_url = %q, want %q", got, want)
				}
				gotAuthURL, err := twitter.AuthorizationURL(tempToken)
				if err != nil {
					t.Fatalf("AuthorizationURL: %v", err)
				}
				if want := strField(expected, "authorize_url", ""); gotAuthURL != want {
					t.Fatalf("authorize_url = %q, want %q", gotAuthURL, want)
				}
				if got, want := twitter.AccessTokenURL(), strField(expected, "access_token_url", ""); got != want {
					t.Fatalf("access_token_url = %q, want %q", got, want)
				}
				if got, want := twitter.UserDetailsURL(), strField(expected, "user_details_url", ""); got != want {
					t.Fatalf("user_details_url = %q, want %q", got, want)
				}

			default:
				t.Fatalf("unknown fn %q", fnName)
			}
		})
	}
}

func TestConformanceUserMapping(t *testing.T) {
	casesDoc := loadJSONFile[caseFile](t, filepath.Join("cases", "user_mapping.json"))
	fixtures := loadFixtureMap(t, "user_mapping")
	if len(casesDoc.Cases) != len(fixtures) {
		t.Fatalf("case count %d != fixture count %d", len(casesDoc.Cases), len(fixtures))
	}

	for _, c := range casesDoc.Cases {
		id := strField(c, "id", "")
		t.Run(id, func(t *testing.T) {
			expected := fixtures[id]
			driver := strField(c, "driver", "")
			rawInput := mapField(c, "raw")

			var profile sp.MappedProfile
			var err error
			if driver == "twitter" {
				creds, cerr := sp.NewProviderCredentials("twitter-key", "twitter-secret", "https://app.example.test/callback")
				if cerr != nil {
					t.Fatalf("creds: %v", cerr)
				}
				tw, berr := sp.NewTwitter(creds).Build()
				if berr != nil {
					t.Fatalf("twitter build: %v", berr)
				}
				profile, err = tw.MapRawUser(rawInput)
			} else {
				profile, err = buildOAuth2FromCase(t, c).MapRawUser(rawInput)
			}
			if err != nil {
				t.Fatalf("MapRawUser: %v", err)
			}

			if want := strField(expected, "id", ""); profile.ID != want {
				t.Fatalf("id = %q, want %q", profile.ID, want)
			}
			if want := strField(expected, "nickname", ""); profile.Nickname != want {
				t.Fatalf("nickname = %q, want %q", profile.Nickname, want)
			}
			if want := strField(expected, "name", ""); profile.Name != want {
				t.Fatalf("name = %q, want %q", profile.Name, want)
			}
			if want := strField(expected, "email", ""); profile.Email != want {
				t.Fatalf("email = %q, want %q", profile.Email, want)
			}
			if want := strField(expected, "avatar", ""); profile.Avatar != want {
				t.Fatalf("avatar = %q, want %q", profile.Avatar, want)
			}

			if driver == "google" {
				// Documented divergence (google-raw-compat-fields): PHP injects deprecated
				// Socialite 4.0 keys (id, verified_email, link) into getRaw(), whereas Go
				// preserves the original provider JSON untouched.
				phpRaw := mapField(expected, "raw")
				if _, ok := phpRaw["id"]; !ok {
					t.Fatalf("expected PHP google raw to include id")
				}
				if _, ok := phpRaw["verified_email"]; !ok {
					t.Fatalf("expected PHP google raw to include verified_email")
				}
				if _, ok := phpRaw["link"]; !ok {
					t.Fatalf("expected PHP google raw to include link")
				}
				if !reflect.DeepEqual(profile.Raw, rawInput) {
					t.Fatalf("google raw mutated: got %v, want %v", profile.Raw, rawInput)
				}
			} else if phpRaw := mapField(expected, "raw"); phpRaw != nil {
				if !reflect.DeepEqual(profile.Raw, phpRaw) {
					t.Fatalf("raw = %v, want %v", profile.Raw, phpRaw)
				}
			}
		})
	}
}

func TestConformanceOAuth1Signing(t *testing.T) {
	casesDoc := loadJSONFile[caseFile](t, filepath.Join("cases", "oauth1_signing.json"))
	fixtures := loadFixtureMap(t, "oauth1_signing")
	if len(casesDoc.Cases) != len(fixtures) {
		t.Fatalf("case count %d != fixture count %d", len(casesDoc.Cases), len(fixtures))
	}

	for _, c := range casesDoc.Cases {
		id := strField(c, "id", "")
		t.Run(id, func(t *testing.T) {
			expected := fixtures[id]
			paramsMap := mapField(c, "parameters")
			params := make([][2]string, 0, len(paramsMap))
			for k, v := range paramsMap {
				params = append(params, [2]string{k, v.(string)})
			}
			sig, err := sp.HMACSHA1Sign(
				strField(c, "method", ""),
				strField(c, "uri", ""),
				params,
				strField(c, "consumer_secret", ""),
				strField(c, "token_secret", ""),
			)
			if err != nil {
				t.Fatalf("HMACSHA1Sign: %v", err)
			}
			if want := strField(expected, "signature", ""); sig != want {
				t.Fatalf("signature = %q, want %q", sig, want)
			}
		})
	}
}

func TestConformanceConfigAndHelpers(t *testing.T) {
	casesDoc := loadJSONFile[caseFile](t, filepath.Join("cases", "config_and_helpers.json"))
	fixtures := loadFixtureMap(t, "config_and_helpers")
	if len(casesDoc.Cases) != len(fixtures) {
		t.Fatalf("case count %d != fixture count %d", len(casesDoc.Cases), len(fixtures))
	}

	for _, c := range casesDoc.Cases {
		id := strField(c, "id", "")
		t.Run(id, func(t *testing.T) {
			expected := fixtures[id]
			switch fnName := strField(c, "fn", ""); fnName {
			case "facebook_appsecret_proof":
				got := sp.HMACSHA256Hex(strField(c, "client_secret", ""), strField(c, "token", ""))
				if want := strField(expected, "appsecret_proof", ""); got != want {
					t.Fatalf("appsecret_proof = %q, want %q", got, want)
				}

			case "azure_logout_url":
				creds, err := sp.NewProviderCredentials("azure-id", "azure-secret", "https://app.example.test/callback")
				if err != nil {
					t.Fatalf("creds: %v", err)
				}
				got, err := sp.NewAzure(creds).Tenant(strField(c, "tenant", "")).LogoutURL(strField(c, "post_logout_redirect_uri", ""))
				if err != nil {
					t.Fatalf("LogoutURL: %v", err)
				}
				if want := strField(expected, "logout_url", ""); got != want {
					t.Fatalf("logout_url = %q, want %q", got, want)
				}

			case "okta_logout_url":
				creds, err := sp.NewProviderCredentials("okta-id", "okta-secret", "https://app.example.test/callback")
				if err != nil {
					t.Fatalf("creds: %v", err)
				}
				b := sp.NewOkta(creds, strField(c, "base_url", ""))
				if authID, ok := optStrField(c, "auth_server_id"); ok {
					b.AuthServerID(authID)
				}
				got, err := b.LogoutURL(
					strField(c, "id_token", ""),
					strField(c, "post_logout_redirect_uri", ""),
					strField(c, "state", ""),
				)
				if err != nil {
					t.Fatalf("LogoutURL: %v", err)
				}
				if want := strField(expected, "logout_url", ""); got != want {
					t.Fatalf("logout_url = %q, want %q", got, want)
				}

			case "parse_approved_scopes":
				got := sp.ParseApprovedScopes(mapField(c, "body"), " ")
				want := strSliceField(expected, "approved_scopes")
				if !slices.Equal(got, want) {
					t.Fatalf("approved_scopes = %v, want %v", got, want)
				}

			case "oauth2_token_fields":
				var captured [][2]string
				capture := sp.TransportFunc(func(_ context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error) {
					captured = slices.Clone(req.FormBody)
					return sp.HTTPResponse{StatusCode: 400}, nil
				})
				creds, err := sp.NewProviderCredentials(
					strField(c, "client_id", ""),
					strField(c, "client_secret", ""),
					strField(c, "redirect", ""),
				)
				if err != nil {
					t.Fatalf("creds: %v", err)
				}
				provider, err := sp.NewGoogle(creds).WithTransport(capture).Build()
				if err != nil {
					t.Fatalf("google build: %v", err)
				}
				for k, v := range mapField(c, "parameters") {
					provider, err = provider.WithParam(k, v.(string))
					if err != nil {
						t.Fatalf("WithParam %q: %v", k, err)
					}
				}
				_, _ = provider.ExchangeCode(context.Background(), strField(c, "code", ""), "s", "s", strField(c, "pkce_verifier", ""))

				expectedRaw := mapField(expected, "fields")
				expectedOrder := []string{"grant_type", "client_id", "client_secret", "code", "redirect_uri", "code_verifier", "access_type", "prompt"}
				if len(captured) != len(expectedRaw) {
					t.Fatalf("token field count = %d, want %d (%v)", len(captured), len(expectedRaw), captured)
				}
				actual := make(map[string]string, len(captured))
				gotKeys := make([]string, 0, len(captured))
				for _, kv := range captured {
					if _, dup := actual[kv[0]]; dup {
						t.Fatalf("duplicate token form field %q", kv[0])
					}
					actual[kv[0]] = kv[1]
					gotKeys = append(gotKeys, kv[0])
				}
				want := make(map[string]string, len(expectedRaw))
				for k, v := range expectedRaw {
					want[k] = v.(string)
				}
				if !reflect.DeepEqual(actual, want) {
					t.Fatalf("token fields = %v, want %v", actual, want)
				}
				if len(gotKeys) == len(expectedOrder) && !slices.Equal(gotKeys, expectedOrder) {
					t.Fatalf("token field order = %v, want %v", gotKeys, expectedOrder)
				}

			default:
				t.Fatalf("unknown fn %q", fnName)
			}
		})
	}
}

func TestConformanceTotalFixtureCount(t *testing.T) {
	total := len(loadFixtureMap(t, "auth_urls")) +
		len(loadFixtureMap(t, "user_mapping")) +
		len(loadFixtureMap(t, "oauth1_signing")) +
		len(loadFixtureMap(t, "config_and_helpers"))
	if total != 50 {
		t.Fatalf("total fixtures = %d, want 50", total)
	}
}
