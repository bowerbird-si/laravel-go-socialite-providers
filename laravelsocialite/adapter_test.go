package laravelsocialite_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
	"github.com/bowerbird-si/laravel-go-socialite-providers/laravelsocialite"
)

type markedTestTransport struct {
	fn func(context.Context, sp.HTTPRequest) (sp.HTTPResponse, error)
}

func (t markedTestTransport) Send(ctx context.Context, req sp.HTTPRequest) (sp.HTTPResponse, error) {
	return t.fn(ctx, req)
}

func (markedTestTransport) IsSocialiteTestFake() bool { return true }

func bootApp(t *testing.T, vars map[string]string, pkg laravel.Package) (*laravel.App, error) {
	t.Helper()
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":          "https://wiki.example.test",
			"SESSION_DRIVER":   "memory",
			"CACHE_STORE":      "memory",
			"QUEUE_CONNECTION": "sync",
		}).With(vars),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{pkg},
	})
	if app != nil {
		t.Cleanup(func() {
			if cerr := app.Close(); cerr != nil {
				t.Error(cerr)
			}
		})
	}
	return app, err
}

func TestConfigLoadsEnvVariablesAndIgnoresFalseSentinels(t *testing.T) {
	env := config.NewEnv(map[string]string{
		"APP_URL":                   "https://wiki.example.test",
		"GOOGLE_APP_ID":             "g-id",
		"GOOGLE_APP_SECRET":         "g-secret",
		"GOOGLE_SELECT_ACCOUNT":     "true",
		"AZURE_APP_ID":              "az-id",
		"AZURE_APP_SECRET":          "az-secret",
		"AZURE_TENANT":              "contoso.onmicrosoft.com",
		"OKTA_APP_ID":               "ok-id",
		"OKTA_APP_SECRET":           "ok-secret",
		"OKTA_BASE_URL":             "https://dev-123.okta.com",
		"GITLAB_APP_ID":             "gl-id",
		"GITLAB_APP_SECRET":         "gl-secret",
		"GITLAB_BASE_URI":           "https://git.example.test",
		"TWITTER_APP_ID":            "tw-id",
		"TWITTER_APP_SECRET":        "tw-secret",
		"DISCORD_CLIENT_ID":         "dc-id",
		"DISCORD_CLIENT_SECRET":     "dc-secret",
		"DISCORD_ALLOW_GIF_AVATARS": "false",
		// Unconfigured false sentinel matching PHP env('GITHUB_APP_ID', false).
		"GITHUB_APP_ID":     "false",
		"GITHUB_APP_SECRET": "false",
	})

	cfg := laravelsocialite.ConfigFromEnv(env)
	if cfg.CallbackBaseURL != "https://wiki.example.test" {
		t.Fatalf("CallbackBaseURL = %q", cfg.CallbackBaseURL)
	}
	if _, ok := cfg.Driver("github"); ok {
		t.Fatalf("expected github false sentinel to be ignored")
	}

	mgr, err := cfg.BuildManager()
	if err != nil {
		t.Fatalf("BuildManager: %v", err)
	}
	wantActive := []string{"azure", "discord", "gitlab", "google", "okta", "twitter"}
	if got := mgr.ActiveDrivers(); !slices.Equal(got, wantActive) {
		t.Fatalf("ActiveDrivers = %v, want %v", got, wantActive)
	}

	google, err := mgr.OAuth2("google")
	if err != nil {
		t.Fatalf("google: %v", err)
	}
	authURL, err := google.AuthorizationURLWithState("st", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if err != nil {
		t.Fatalf("google auth url: %v", err)
	}
	if !strings.Contains(authURL, "prompt=select_account") || !strings.Contains(authURL, "wiki.example.test%2Flogin%2Fservice%2Fgoogle%2Fcallback") {
		t.Fatalf("unexpected google auth URL: %s", authURL)
	}

	azure, err := mgr.OAuth2("azure")
	if err != nil || azure.TokenURL() != "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token" {
		t.Fatalf("unexpected azure token URL: %v, err=%v", azure, err)
	}
	okta, err := mgr.OAuth2("okta")
	if err != nil || okta.TokenURL() != "https://dev-123.okta.com/oauth2/v1/token" {
		t.Fatalf("unexpected okta token URL: %v, err=%v", okta, err)
	}
	gitlab, err := mgr.OAuth2("gitlab")
	if err != nil || gitlab.TokenURL() != "https://git.example.test/oauth/token" {
		t.Fatalf("unexpected gitlab token URL: %v, err=%v", gitlab, err)
	}

	// Discord explicit boolean false must be preserved!
	discord, err := mgr.OAuth2("discord")
	if err != nil {
		t.Fatalf("discord: %v", err)
	}
	profile, err := discord.MapRawUser(map[string]any{
		"id": "8035", "username": "nelly", "discriminator": "0", "avatar": "a_hash1234",
	})
	if err != nil {
		t.Fatalf("discord map: %v", err)
	}
	if !strings.HasSuffix(profile.Avatar, ".jpg") {
		t.Fatalf("expected .jpg when DISCORD_ALLOW_GIF_AVATARS=false, got %q", profile.Avatar)
	}

	// Non-boolean "false" sentinels (AZURE_TENANT=false, GITLAB_BASE_URI=false) must be ignored.
	envFalseOpts := config.NewEnv(map[string]string{
		"APP_URL":           "https://wiki.example.test",
		"AZURE_APP_ID":      "az-id",
		"AZURE_APP_SECRET":  "az-secret",
		"AZURE_TENANT":      "false",
		"GITLAB_APP_ID":     "gl-id",
		"GITLAB_APP_SECRET": "gl-secret",
		"GITLAB_BASE_URI":   "false",
	})
	mgrFalse, err := laravelsocialite.ConfigFromEnv(envFalseOpts).BuildManager()
	if err != nil {
		t.Fatalf("BuildManager (false opts): %v", err)
	}
	azDefault, err := mgrFalse.OAuth2("azure")
	if err != nil || azDefault.TokenURL() != "https://login.microsoftonline.com/common/oauth2/v2.0/token" {
		t.Fatalf("expected default azure tenant common when AZURE_TENANT=false, got %v err=%v", azDefault, err)
	}
	glDefault, err := mgrFalse.OAuth2("gitlab")
	if err != nil || glDefault.TokenURL() != "https://gitlab.com/oauth/token" {
		t.Fatalf("expected default gitlab.com when GITLAB_BASE_URI=false, got %v err=%v", glDefault, err)
	}
}

func TestServiceProviderRegistersManagerAndCustomExtensions(t *testing.T) {
	mock := markedTestTransport{fn: func(_ context.Context, _ sp.HTTPRequest) (sp.HTTPResponse, error) {
		return sp.HTTPResponse{
			StatusCode: 200,
			Body:       []byte(`{"sub":"custom-user-1","name":"Custom User","email":"custom@example.test"}`),
		}, nil
	}}

	pkg := laravelsocialite.New(func(cfg *laravelsocialite.Config) {
		cfg.Transport = mock
		cfg.Extend("corp", func(dcfg sp.DriverConfig, tr sp.Transport) (sp.Driver, error) {
			creds, err := dcfg.Credentials("corp")
			if err != nil {
				return sp.Driver{}, err
			}
			spec := sp.StandardOAuth2Spec(
				"corp",
				"https://sso.corp.test/authorize",
				"https://sso.corp.test/token",
				"https://sso.corp.test/userinfo",
			)
			return sp.OAuth2Driver(sp.NewOAuth2ProviderWithTransport(creds, spec, tr)), nil
		})
		cfg.SetDriver("corp", sp.NewDriverConfig(
			"corp-id",
			"corp-secret-value",
			"https://app.example.test/login/service/corp/callback",
		))
	})

	app, err := bootApp(t, map[string]string{"APP_ENV": "testing"}, pkg)
	if err != nil {
		t.Fatalf("bootApp: %v", err)
	}
	ctx := app.Context(t.Context())

	mgr := laravelsocialite.ManagerFrom(ctx)
	if !mgr.IsConfigured("corp") {
		t.Fatalf("expected corp to be configured")
	}
	corp, err := laravelsocialite.OAuth2From(ctx, "corp")
	if err != nil {
		t.Fatalf("OAuth2From(corp): %v", err)
	}
	user, err := corp.UserFromToken(ctx, "corp-access-token")
	if err != nil {
		t.Fatalf("UserFromToken: %v", err)
	}
	if user.ID != "custom-user-1" || user.Email != "custom@example.test" {
		t.Fatalf("unexpected user: %s", user)
	}

	// Verify ConfigFrom redacts secrets and credentialed CallbackBaseURL (including '@' inside password) in all format/log/JSON outputs.
	cfgCopy := laravelsocialite.ConfigFrom(ctx)
	cfgCopy.CallbackBaseURL = "https://u:first@callback-url-secret@wiki.example.test/base?token=callback-query-secret"
	jsonBytes, err := json.Marshal(cfgCopy)
	if err != nil {
		t.Fatalf("json.Marshal(Config): %v", err)
	}
	for _, out := range []string{
		cfgCopy.String(),
		fmt.Sprintf("%+v", cfgCopy),
		fmt.Sprintf("%#v", cfgCopy),
		cfgCopy.LogValue().String(),
		string(jsonBytes),
	} {
		for _, forbidden := range []string{"corp-secret-value", "first", "callback-url-secret", "callback-query-secret"} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("Config output leaked %q: %s", forbidden, out)
			}
		}
	}
}

func TestTestTransportsAndInsecureHTTPRequireTestingEnv(t *testing.T) {
	// Marked test transport rejected in production.
	mock := markedTestTransport{fn: func(context.Context, sp.HTTPRequest) (sp.HTTPResponse, error) {
		return sp.HTTPResponse{StatusCode: 200}, nil
	}}
	_, err := bootApp(t, map[string]string{"APP_ENV": "production"}, laravelsocialite.New(func(cfg *laravelsocialite.Config) {
		cfg.Transport = mock
	}))
	if !errors.Is(err, sp.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for test transport in production, got %v", err)
	}

	// Insecure HTTP transport rejected in production.
	_, err = bootApp(t, map[string]string{"APP_ENV": "production"}, laravelsocialite.New(func(cfg *laravelsocialite.Config) {
		cfg.Transport = &sp.HTTPTransport{AllowInsecureHTTPForTesting: true}
	}))
	if !errors.Is(err, sp.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for insecure HTTP in production, got %v", err)
	}

	// BuildManagerForEnv enforces the same APP_ENV=testing guard.
	cfg := laravelsocialite.DefaultConfig()
	cfg.Transport = mock
	if _, err := cfg.BuildManagerForEnv(config.Production); !errors.Is(err, sp.ErrInvalidConfig) {
		t.Fatalf("expected BuildManagerForEnv to reject test transport in production, got %v", err)
	}
	if _, err := cfg.BuildManagerForEnv(config.Testing); err != nil {
		t.Fatalf("expected BuildManagerForEnv to allow test transport in testing, got %v", err)
	}

	// Nil package rejected by both Register and laravel.New.
	var nilPkg *laravelsocialite.Package
	if err := nilPkg.Register(nil); !errors.Is(err, sp.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nilPkg.Register(nil), got %v", err)
	}
	if _, err := bootApp(t, map[string]string{"APP_ENV": "testing"}, nilPkg); err == nil {
		t.Fatalf("expected error from laravel.New for nil package")
	}
}
