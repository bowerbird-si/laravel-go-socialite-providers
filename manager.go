package socialiteproviders

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
)

// BuiltinDrivers returns the sorted canonical names of all 11 built-in drivers.
func BuiltinDrivers() []string {
	return []string{
		"azure",
		"discord",
		"facebook",
		"github",
		"gitlab",
		"google",
		"okta",
		"slack",
		"slack-openid",
		"twitch",
		"twitter",
	}
}

// Driver wraps a resolved OAuth 2.0 or OAuth 1.0a provider returned by Manager.Driver.
type Driver struct {
	oauth2 *OAuth2Provider
	oauth1 *OAuth1Provider
}

// OAuth2Driver wraps an OAuth2Provider as a Driver.
func OAuth2Driver(p *OAuth2Provider) Driver { return Driver{oauth2: p} }

// OAuth1Driver wraps an OAuth1Provider as a Driver.
func OAuth1Driver(p *OAuth1Provider) Driver { return Driver{oauth1: p} }

// Name returns the driver's canonical name.
func (d Driver) Name() string {
	if d.oauth2 != nil {
		return d.oauth2.Name()
	}
	if d.oauth1 != nil {
		return d.oauth1.Name()
	}
	return ""
}

// IsOAuth2 reports whether d wraps an OAuth 2.0 provider.
func (d Driver) IsOAuth2() bool { return d.oauth2 != nil }

// IsOAuth1 reports whether d wraps an OAuth 1.0a provider.
func (d Driver) IsOAuth1() bool { return d.oauth1 != nil }

// OAuth2 unwraps d into an *OAuth2Provider or returns *ProtocolMismatchError.
func (d Driver) OAuth2() (*OAuth2Provider, error) {
	if d.oauth2 != nil {
		return d.oauth2, nil
	}
	if d.oauth1 != nil {
		return nil, &ProtocolMismatchError{
			Driver:   d.oauth1.Name(),
			Expected: "OAuth 2.0",
			Actual:   "OAuth 1.0a",
		}
	}
	return nil, ErrUnknownDriver
}

// OAuth1 unwraps d into an *OAuth1Provider or returns *ProtocolMismatchError.
func (d Driver) OAuth1() (*OAuth1Provider, error) {
	if d.oauth1 != nil {
		return d.oauth1, nil
	}
	if d.oauth2 != nil {
		return nil, &ProtocolMismatchError{
			Driver:   d.oauth2.Name(),
			Expected: "OAuth 1.0a",
			Actual:   "OAuth 2.0",
		}
	}
	return nil, ErrUnknownDriver
}

// String returns a redacted representation of d.
func (d Driver) String() string {
	if d.oauth2 != nil {
		return "Driver{" + d.oauth2.String() + "}"
	}
	if d.oauth1 != nil {
		return "Driver{" + d.oauth1.String() + "}"
	}
	return "Driver{<empty>}"
}

// GoString returns a redacted representation of d.
func (d Driver) GoString() string { return d.String() }

// Format writes the redacted representation for every format verb.
func (d Driver) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, d.String()) }

// LogValue returns a redacted slog representation of d.
func (d Driver) LogValue() slog.Value { return slog.StringValue(d.String()) }

// DriverFactory constructs a custom or overridden Driver for Manager.Extend.
type DriverFactory func(cfg DriverConfig, transport Transport) (Driver, error)

// Manager is a thread-safe registry of OAuth 2.0 and OAuth 1.0a social drivers.
//
// PHP equivalents: Laravel\Socialite\SocialiteManager and
// SocialiteProviders\Manager\SocialiteWasCalled.
type Manager struct {
	mu        sync.RWMutex
	configs   map[string]DriverConfig
	factories map[string]DriverFactory
	transport Transport
}

// NewManager creates a Manager pre-populated with all 11 built-in drivers
// and the hardened default HTTPTransport.
func NewManager() *Manager {
	return NewManagerWithTransport(defaultTransport())
}

// NewManagerWithTransport creates a Manager pre-populated with all 11 built-in drivers
// and a custom Transport.
func NewManagerWithTransport(transport Transport) *Manager {
	if transport == nil {
		transport = defaultTransport()
	}
	factories := make(map[string]DriverFactory, 11)
	registerBuiltins(factories)
	return &Manager{
		configs:   make(map[string]DriverConfig),
		factories: factories,
		transport: transport,
	}
}

// String returns a redacted representation listing only active driver names.
func (m *Manager) String() string {
	if m == nil {
		return "Manager{<nil>}"
	}
	return fmt.Sprintf("Manager{ActiveDrivers:%v}", m.ActiveDrivers())
}

// GoString returns a redacted representation of m.
func (m *Manager) GoString() string { return m.String() }

// Format writes the redacted representation for every format verb.
func (m *Manager) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, m.String()) }

// LogValue returns a redacted slog representation of m.
func (m *Manager) LogValue() slog.Value {
	if m == nil {
		return slog.StringValue("Manager{<nil>}")
	}
	return slog.GroupValue(slog.Any("active_drivers", m.ActiveDrivers()))
}

// Configure stores or replaces credentials and options for driver (case-insensitive).
func (m *Manager) Configure(driver string, cfg DriverConfig) {
	key := normalizeDriverName(driver)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configs[key] = cfg.Clone()
}

// Extend registers a custom driver factory or overrides a built-in driver (case-insensitive).
//
// PHP equivalents: SocialiteManager::extend($driver, $callback) and
// SocialiteWasCalled::extendSocialite($providerName, $providerClass).
func (m *Manager) Extend(driver string, factory DriverFactory) {
	if factory == nil {
		return
	}
	key := normalizeDriverName(driver)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.factories[key] = factory
}

// HasDriver reports whether a factory is registered under driver.
func (m *Manager) HasDriver(driver string) bool {
	key := normalizeDriverName(driver)
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.factories[key]
	return ok
}

// IsConfigured reports whether driver is registered and has non-empty credentials configured.
func (m *Manager) IsConfigured(driver string) bool {
	key := normalizeDriverName(driver)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.factories[key]; !ok {
		return false
	}
	cfg, ok := m.configs[key]
	return ok && isDriverConfigActive(cfg)
}

// ActiveDrivers returns the sorted names of all registered drivers with credentials configured.
func (m *Manager) ActiveDrivers() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var active []string
	for _, name := range slices.Sorted(maps.Keys(m.factories)) {
		if cfg, ok := m.configs[name]; ok && isDriverConfigActive(cfg) {
			active = append(active, name)
		}
	}
	return active
}

// Driver resolves a configured Driver by name (Socialite::driver($name) in PHP).
func (m *Manager) Driver(driver string) (Driver, error) {
	key := normalizeDriverName(driver)
	m.mu.RLock()
	factory, hasFactory := m.factories[key]
	cfg, hasConfig := m.configs[key]
	if hasConfig {
		cfg = cfg.Clone()
	}
	transport := m.transport
	m.mu.RUnlock()

	if !hasFactory {
		return Driver{}, fmt.Errorf("%w %q", ErrUnknownDriver, key)
	}
	if !hasConfig {
		return Driver{}, fmt.Errorf("%w: %q", ErrDriverNotConfigured, key)
	}
	return factory(cfg, transport)
}

// OAuth2 resolves a configured OAuth 2.0 driver by name.
func (m *Manager) OAuth2(driver string) (*OAuth2Provider, error) {
	d, err := m.Driver(driver)
	if err != nil {
		return nil, err
	}
	return d.OAuth2()
}

// OAuth1 resolves a configured OAuth 1.0a driver by name.
func (m *Manager) OAuth1(driver string) (*OAuth1Provider, error) {
	d, err := m.Driver(driver)
	if err != nil {
		return nil, err
	}
	return d.OAuth1()
}

func normalizeDriverName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func isDriverConfigActive(cfg DriverConfig) bool {
	return strings.TrimSpace(cfg.ClientID) != "" &&
		!cfg.ClientSecret.IsEmpty() &&
		strings.TrimSpace(cfg.RedirectURI) != ""
}

func registerBuiltins(factories map[string]DriverFactory) {
	wrapOAuth2 := func(fn func(DriverConfig, Transport) (*OAuth2Provider, error)) DriverFactory {
		return func(cfg DriverConfig, transport Transport) (Driver, error) {
			p, err := fn(cfg, transport)
			if err != nil {
				return Driver{}, err
			}
			return OAuth2Driver(p), nil
		}
	}
	wrapOAuth1 := func(fn func(DriverConfig, Transport) (*OAuth1Provider, error)) DriverFactory {
		return func(cfg DriverConfig, transport Transport) (Driver, error) {
			p, err := fn(cfg, transport)
			if err != nil {
				return Driver{}, err
			}
			return OAuth1Driver(p), nil
		}
	}

	factories["google"] = wrapOAuth2(googleFromConfig)
	factories["github"] = wrapOAuth2(githubFromConfig)
	factories["slack"] = wrapOAuth2(slackFromConfig)
	factories["slack-openid"] = wrapOAuth2(slackOpenIDFromConfig)
	factories["facebook"] = wrapOAuth2(facebookFromConfig)
	factories["azure"] = wrapOAuth2(azureFromConfig)
	factories["okta"] = wrapOAuth2(oktaFromConfig)
	factories["gitlab"] = wrapOAuth2(gitlabFromConfig)
	factories["twitch"] = wrapOAuth2(twitchFromConfig)
	factories["discord"] = wrapOAuth2(discordFromConfig)
	factories["twitter"] = wrapOAuth1(twitterFromConfig)
}
