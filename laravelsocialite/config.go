package laravelsocialite

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"go.laravel.com/config"

	sp "github.com/bowerbird-si/laravel-go-socialite-providers"
)

const redactedMarker = "[REDACTED]"

// Config holds the application's social login driver settings, custom driver
// extensions, and optional HTTP transport override.
//
// PHP equivalents: config/services.php social driver entries and SocialiteWasCalled extensions.
// Its formatting, logging, and JSON marshaling methods omit secrets and option values.
type Config struct {
	// CallbackBaseURL is the base application URL (APP_URL) used to derive default
	// callback URLs ({CallbackBaseURL}/login/service/{driver}/callback) when a driver
	// does not specify an explicit <DRIVER>_REDIRECT_URI.
	CallbackBaseURL string
	// Drivers stores configured DriverConfig entries keyed by lowercase driver name.
	Drivers map[string]sp.DriverConfig
	// Extensions registers custom or overridden driver factories during Register.
	Extensions map[string]sp.DriverFactory
	// Transport optionally overrides the HTTP transport used by all resolved drivers.
	// Insecure HTTP and marked test transports are permitted only when APP_ENV=testing.
	Transport sp.Transport
}

// DefaultConfig returns an empty Config ready for environment loading or manual setup.
func DefaultConfig() Config {
	return Config{
		Drivers:    make(map[string]sp.DriverConfig),
		Extensions: make(map[string]sp.DriverFactory),
	}
}

// SetDriver stores or replaces the configuration for driver name (normalized to lowercase).
func (c *Config) SetDriver(name string, cfg sp.DriverConfig) {
	if c.Drivers == nil {
		c.Drivers = make(map[string]sp.DriverConfig)
	}
	c.Drivers[normalizeName(name)] = cfg.Clone()
}

// Driver returns a copy of the configured DriverConfig for name, if present.
func (c Config) Driver(name string) (sp.DriverConfig, bool) {
	cfg, ok := c.Drivers[normalizeName(name)]
	if !ok {
		return sp.DriverConfig{}, false
	}
	return cfg.Clone(), true
}

// Extend registers a custom driver factory (or overrides a built-in driver).
//
// PHP equivalent: SocialiteWasCalled::extendSocialite($providerName, $providerClass).
func (c *Config) Extend(name string, factory sp.DriverFactory) {
	if factory == nil {
		return
	}
	if c.Extensions == nil {
		c.Extensions = make(map[string]sp.DriverFactory)
	}
	c.Extensions[normalizeName(name)] = factory
}

// BuildManager builds a *socialiteproviders.Manager populated with every extension
// and configured driver in c.
//
// Unlike Package.Register and BuildManagerForEnv, direct BuildManager calls do not
// inspect APP_ENV; callers invoking BuildManager directly are responsible for
// restricting test or insecure transports to test environments.
func (c Config) BuildManager() (*sp.Manager, error) {
	var manager *sp.Manager
	if c.Transport != nil {
		manager = sp.NewManagerWithTransport(c.Transport)
	} else {
		manager = sp.NewManager()
	}
	for _, name := range slices.Sorted(maps.Keys(c.Extensions)) {
		manager.Extend(name, c.Extensions[name])
	}
	for _, name := range slices.Sorted(maps.Keys(c.Drivers)) {
		manager.Configure(name, c.Drivers[name])
	}
	return manager, nil
}

// BuildManagerForEnv validates transport security policy for env (rejecting insecure
// HTTP or marked test transports outside config.Testing) and builds a Manager.
func (c Config) BuildManagerForEnv(env config.Environment) (*sp.Manager, error) {
	if err := validateTransportForEnv(c.Transport, env); err != nil {
		return nil, err
	}
	return c.BuildManager()
}

func (c Config) clone() Config {
	out := Config{
		CallbackBaseURL: c.CallbackBaseURL,
		Transport:       c.Transport,
	}
	if len(c.Drivers) > 0 {
		out.Drivers = make(map[string]sp.DriverConfig, len(c.Drivers))
		for k, v := range c.Drivers {
			out.Drivers[k] = v.Clone()
		}
	}
	if len(c.Extensions) > 0 {
		out.Extensions = maps.Clone(c.Extensions)
	}
	return out
}

func redactDiagURL(raw string) string {
	if raw == "" {
		return ""
	}
	parsed, err := sp.ValidateRedirectURI(raw)
	if err == nil {
		return parsed.Scheme + "://" + parsed.Host + parsed.Path
	}
	// Even for unvalidated or credentialed URLs, never echo userinfo, query, or fragment.
	withoutFrag, _, _ := strings.Cut(strings.TrimSpace(raw), "#")
	withoutQuery, _, _ := strings.Cut(withoutFrag, "?")
	scheme, rest, ok := strings.Cut(withoutQuery, "://")
	if !ok || scheme == "" {
		return redactedMarker
	}
	if at := strings.IndexByte(rest, '@'); at >= 0 {
		slash := strings.IndexByte(rest, '/')
		if slash < 0 || at < slash {
			rest = rest[at+1:]
		}
	}
	if rest == "" {
		return redactedMarker
	}
	return strings.ToLower(scheme) + "://" + rest
}

// String returns a redacted representation listing only driver and extension names
// and CallbackBaseURL stripped of userinfo, query, and fragment.
func (c Config) String() string {
	return fmt.Sprintf("laravelsocialite.Config{CallbackBaseURL:%q, Drivers:%v, Extensions:%v}",
		redactDiagURL(c.CallbackBaseURL), sortedKeys(c.Drivers), sortedKeys(c.Extensions))
}

// GoString returns a redacted representation of c.
func (c Config) GoString() string { return c.String() }

// Format writes the redacted representation for every format verb.
func (c Config) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }

// LogValue returns a redacted slog representation of c.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("callback_base_url", redactDiagURL(c.CallbackBaseURL)),
		slog.Any("drivers", sortedKeys(c.Drivers)),
		slog.Any("extensions", sortedKeys(c.Extensions)),
		slog.String("credentials", redactedMarker),
	)
}

// MarshalJSON encodes only non-secret configuration metadata.
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		CallbackBaseURL string   `json:"callback_base_url,omitempty"`
		Drivers         []string `json:"drivers,omitempty"`
		Extensions      []string `json:"extensions,omitempty"`
	}{
		CallbackBaseURL: redactDiagURL(c.CallbackBaseURL),
		Drivers:         sortedKeys(c.Drivers),
		Extensions:      sortedKeys(c.Extensions),
	})
}

func sortedKeys[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(m))
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

type envDriverSpec struct {
	name   string
	prefix string
	extra  [][2]string
}

var envDrivers = []envDriverSpec{
	{
		name:   "google",
		prefix: "GOOGLE",
		extra: [][2]string{
			{"select_account", "GOOGLE_SELECT_ACCOUNT"},
			{"hd", "GOOGLE_HD"},
		},
	},
	{
		name:   "github",
		prefix: "GITHUB",
	},
	{
		name:   "slack",
		prefix: "SLACK",
		extra: [][2]string{
			{"as_bot_user", "SLACK_AS_BOT_USER"},
		},
	},
	{
		name:   "slack-openid",
		prefix: "SLACK_OPENID",
	},
	{
		name:   "facebook",
		prefix: "FACEBOOK",
		extra: [][2]string{
			{"graph_version", "FACEBOOK_GRAPH_VERSION"},
			{"as_popup", "FACEBOOK_AS_POPUP"},
			{"re_request", "FACEBOOK_RE_REQUEST"},
		},
	},
	{
		name:   "twitter",
		prefix: "TWITTER",
		extra: [][2]string{
			{"scope", "TWITTER_SCOPE"},
		},
	},
	{
		name:   "azure",
		prefix: "AZURE",
		extra: [][2]string{
			{"tenant", "AZURE_TENANT"},
			{"graph_url", "AZURE_GRAPH_URL"},
		},
	},
	{
		name:   "okta",
		prefix: "OKTA",
		extra: [][2]string{
			{"base_url", "OKTA_BASE_URL"},
			{"auth_server_id", "OKTA_AUTH_SERVER_ID"},
		},
	},
	{
		name:   "gitlab",
		prefix: "GITLAB",
		extra: [][2]string{
			{"instance_uri", "GITLAB_BASE_URI"},
		},
	},
	{
		name:   "twitch",
		prefix: "TWITCH",
	},
	{
		name:   "discord",
		prefix: "DISCORD",
		extra: [][2]string{
			{"with_consent", "DISCORD_WITH_CONSENT"},
			{"allow_gif_avatars", "DISCORD_ALLOW_GIF_AVATARS"},
			{"avatar_default_extension", "DISCORD_AVATAR_DEFAULT_EXTENSION"},
		},
	},
}

func isBoolOptionKey(key string) bool {
	switch key {
	case "select_account", "as_bot_user", "as_popup", "re_request", "with_consent", "allow_gif_avatars":
		return true
	default:
		return false
	}
}

func envNonEmpty(env *config.Env, key string) (string, bool) {
	if env == nil {
		return "", false
	}
	raw, ok := env.Lookup(key)
	if !ok {
		return "", false
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "false") {
		return "", false
	}
	return trimmed, true
}

func envRawNonEmpty(env *config.Env, key string) (string, bool) {
	if env == nil {
		return "", false
	}
	raw, ok := env.Lookup(key)
	if !ok {
		return "", false
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	return trimmed, true
}

// ConfigFromEnv loads social driver settings from a Laravel config.Env.
func ConfigFromEnv(env *config.Env) Config {
	cfg := DefaultConfig()
	cfg.readFrom(env)
	return cfg
}

func (c *Config) readFrom(env *config.Env) {
	if env == nil {
		return
	}
	appURL, hasAppURL := envNonEmpty(env, "APP_URL")
	if hasAppURL {
		c.CallbackBaseURL = appURL
	}

	for _, spec := range envDrivers {
		clientID, okID := envNonEmpty(env, spec.prefix+"_APP_ID")
		if !okID {
			clientID, okID = envNonEmpty(env, spec.prefix+"_CLIENT_ID")
		}
		clientSecret, okSec := envNonEmpty(env, spec.prefix+"_APP_SECRET")
		if !okSec {
			clientSecret, okSec = envNonEmpty(env, spec.prefix+"_CLIENT_SECRET")
		}
		if !okID || !okSec {
			continue
		}

		redirectURI, okRedir := envNonEmpty(env, spec.prefix+"_REDIRECT_URI")
		if !okRedir && hasAppURL {
			redirectURI = strings.TrimRight(appURL, "/") + "/login/service/" + spec.name + "/callback"
			okRedir = true
		}
		if !okRedir {
			continue
		}

		drv := sp.NewDriverConfig(clientID, clientSecret, redirectURI)
		for _, extra := range spec.extra {
			optKey, envKey := extra[0], extra[1]
			val, ok := envRawNonEmpty(env, envKey)
			if !ok {
				continue
			}
			// Skip false sentinels for non-boolean options like AZURE_TENANT=false.
			if isBoolOptionKey(optKey) || !strings.EqualFold(val, "false") {
				drv = drv.WithOption(optKey, val)
			}
		}
		c.SetDriver(spec.name, drv)
	}
}
