package laravelsocialite

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

// Package installs a per-application socialiteproviders.Manager in Laravel for Go.
//
// PHP equivalents: Laravel\Socialite\SocialiteServiceProvider and
// SocialiteProviders\Manager\ServiceProvider.
type Package struct {
	configure []func(*Config)
}

var _ laravel.Package = (*Package)(nil)

type insecureHTTPReporter interface {
	AllowsInsecureHTTP() bool
}

type testFakeReporter interface {
	IsSocialiteTestFake() bool
}

// New returns a Laravel package that loads social driver settings from the
// application environment and then applies configure callbacks in order.
// Include it in laravel.Options.Packages.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register validates transport security policy, installs configured drivers and
// extensions into a per-application Manager, and registers it with the application.
//
// Insecure HTTP transports and marked test transports are accepted only when
// APP_ENV=testing.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return fmt.Errorf("laravelsocialite: %w: package is nil", sp.ErrInvalidConfig)
	}

	cfg := DefaultConfig()
	cfg.readFrom(app.Env())
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}
	cfg = cfg.clone()

	if err := validateTransportForEnv(cfg.Transport, app.Config().App.Env); err != nil {
		return err
	}

	manager, err := cfg.BuildManager()
	if err != nil {
		return fmt.Errorf("laravelsocialite: %w", err)
	}

	app.Services(&service{manager: manager, config: cfg})
	return nil
}

func validateTransportForEnv(transport sp.Transport, env config.Environment) error {
	if transport == nil || env == config.Testing {
		return nil
	}
	if reporter, ok := transport.(insecureHTTPReporter); ok && reporter.AllowsInsecureHTTP() {
		return fmt.Errorf("laravelsocialite: %w: insecure HTTP transport requires APP_ENV=testing", sp.ErrInvalidConfig)
	}
	if fake, ok := transport.(testFakeReporter); ok && fake.IsSocialiteTestFake() {
		return fmt.Errorf("laravelsocialite: %w: test transport requires APP_ENV=testing", sp.ErrInvalidConfig)
	}
	return nil
}

type service struct {
	manager *sp.Manager
	config  Config
}

func (s service) String() string {
	return fmt.Sprintf("laravelsocialite.service{Config:%s}", s.config.String())
}

func (s service) GoString() string { return s.String() }

func (s service) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, s.String()) }

func (s service) LogValue() slog.Value { return slog.StringValue(s.String()) }

func (s service) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Config Config `json:"config"`
	}{Config: s.config})
}

// ManagerFrom returns the application's *socialiteproviders.Manager.
// The context must belong to a Laravel application that registered Package.
func ManagerFrom(ctx context.Context) *sp.Manager {
	return laravel.ServicesOf[*service](ctx).manager
}

// ConfigFrom returns a copy of the application's socialite configuration.
func ConfigFrom(ctx context.Context) Config {
	return laravel.ServicesOf[*service](ctx).config.clone()
}

// DriverFrom resolves a configured social driver by name from the application's Manager.
func DriverFrom(ctx context.Context, name string) (sp.Driver, error) {
	return ManagerFrom(ctx).Driver(name)
}

// OAuth2From resolves a configured OAuth 2.0 driver by name from the application's Manager.
func OAuth2From(ctx context.Context, name string) (*sp.OAuth2Provider, error) {
	return ManagerFrom(ctx).OAuth2(name)
}

// OAuth1From resolves a configured OAuth 1.0a driver by name from the application's Manager.
func OAuth1From(ctx context.Context, name string) (*sp.OAuth1Provider, error) {
	return ManagerFrom(ctx).OAuth1(name)
}
