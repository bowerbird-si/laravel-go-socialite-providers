package socialiteproviders

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
)

// SocialUser holds the normalized user profile and credentials returned by
// every OAuth 2.0 and OAuth 1.0a driver.
//
// PHP equivalents: Laravel\Socialite\Two\User, Laravel\Socialite\One\User, and
// SocialiteProviders\Manager\OAuth2\User.
//
// Secret fields (Token, TokenSecret, RefreshToken) and provider-controlled Raw values
// are redacted in String, GoString, Format, LogValue, and MarshalJSON output.
type SocialUser struct {
	// ID is the provider-unique user identifier (getId() in PHP).
	ID string
	// Nickname is the username or handle when available (getNickname() in PHP).
	Nickname string
	// Name is the display name when available (getName() in PHP).
	Name string
	// Email is the primary email address when available (getEmail() in PHP).
	// Check EmailVerified before linking accounts by email.
	Email string
	// EmailVerified reports whether the provider explicitly asserted that Email is verified.
	//   - *true: provider explicitly marked the address verified (Google, Okta, Slack OpenID
	//     email_verified; Discord verified).
	//   - *false: provider reported the address as unverified.
	//   - nil: provider gave no explicit claim (Azure, Facebook, GitLab, Slack, Twitch,
	//     Twitter, GitHub). Treat nil as unverified.
	EmailVerified *bool
	// Avatar is the avatar image URL when available (getAvatar() in PHP).
	Avatar string
	// Token is the OAuth 2.0 access token or OAuth 1.0a access token ($user->token in PHP).
	Token Secret
	// TokenSecret is the OAuth 1.0a token secret ($user->tokenSecret in PHP; empty for OAuth 2.0).
	TokenSecret Secret
	// RefreshToken is the OAuth 2.0 refresh token when returned ($user->refreshToken in PHP).
	RefreshToken Secret
	// ExpiresIn is the access token lifetime in seconds when returned ($user->expiresIn in PHP).
	ExpiresIn *uint64
	// ApprovedScopes lists scopes granted by the user ($user->approvedScopes in PHP).
	ApprovedScopes []string
	// Raw holds the raw JSON attributes returned by the provider's userinfo endpoint (getRaw() in PHP).
	Raw map[string]any
}

// TokenValue exposes the plaintext access token string. Never log this value.
func (u SocialUser) TokenValue() string { return u.Token.Value() }

// TokenSecretValue exposes the plaintext OAuth 1.0a token secret. Never log this value.
func (u SocialUser) TokenSecretValue() string { return u.TokenSecret.Value() }

// RefreshTokenValue exposes the plaintext OAuth 2.0 refresh token. Never log this value.
func (u SocialUser) RefreshTokenValue() string { return u.RefreshToken.Value() }

// Clear wipes sensitive token buffers held on u.
func (u *SocialUser) Clear() {
	if u == nil {
		return
	}
	u.Token.Clear()
	u.TokenSecret.Clear()
	u.RefreshToken.Clear()
}

func sortedMapKeys[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(m))
}

// String returns a redacted representation of u without token secrets or raw provider values.
func (u SocialUser) String() string {
	return fmt.Sprintf(
		"SocialUser{ID:%q, Nickname:%q, Name:%q, Email:%q, EmailVerified:%v, Avatar:%q, Token:%s, TokenSecret:%s, RefreshToken:%s, ExpiresIn:%v, ApprovedScopes:%v, RawKeys:%v}",
		u.ID, u.Nickname, u.Name, u.Email, formatOptBool(u.EmailVerified), u.Avatar,
		redactedMarker, redactedMarker, redactedMarker, formatOptUint64(u.ExpiresIn),
		u.ApprovedScopes, sortedMapKeys(u.Raw),
	)
}

// GoString returns a redacted representation of u.
func (u SocialUser) GoString() string { return u.String() }

// Format writes the redacted representation for every format verb.
func (u SocialUser) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, u.String()) }

// LogValue returns a redacted slog representation of u.
func (u SocialUser) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", u.ID),
		slog.String("nickname", u.Nickname),
		slog.String("name", u.Name),
		slog.String("email", u.Email),
		slog.String("token", redactedMarker),
		slog.String("token_secret", redactedMarker),
		slog.String("refresh_token", redactedMarker),
		slog.Any("approved_scopes", u.ApprovedScopes),
		slog.Any("raw_keys", sortedMapKeys(u.Raw)),
	)
}

// MarshalJSON encodes u with all secrets redacted and raw values replaced by sorted raw_keys.
func (u SocialUser) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID             string   `json:"id"`
		Nickname       string   `json:"nickname,omitempty"`
		Name           string   `json:"name,omitempty"`
		Email          string   `json:"email,omitempty"`
		EmailVerified  *bool    `json:"email_verified,omitempty"`
		Avatar         string   `json:"avatar,omitempty"`
		Token          string   `json:"token"`
		TokenSecret    string   `json:"token_secret"`
		RefreshToken   string   `json:"refresh_token"`
		ExpiresIn      *uint64  `json:"expires_in,omitempty"`
		ApprovedScopes []string `json:"approved_scopes,omitempty"`
		RawKeys        []string `json:"raw_keys,omitempty"`
	}{
		ID:             u.ID,
		Nickname:       u.Nickname,
		Name:           u.Name,
		Email:          u.Email,
		EmailVerified:  u.EmailVerified,
		Avatar:         u.Avatar,
		Token:          redactedMarker,
		TokenSecret:    redactedMarker,
		RefreshToken:   redactedMarker,
		ExpiresIn:      u.ExpiresIn,
		ApprovedScopes: u.ApprovedScopes,
		RawKeys:        sortedMapKeys(u.Raw),
	})
}

func formatOptBool(b *bool) string {
	if b == nil {
		return "<nil>"
	}
	if *b {
		return "true"
	}
	return "false"
}

func formatOptUint64(v *uint64) string {
	if v == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%d", *v)
}

// ProviderCredentials holds validated OAuth client credentials and a callback redirect URI.
//
// PHP equivalent: SocialiteProviders\Manager\Config (client_id, client_secret, redirect).
type ProviderCredentials struct {
	clientID     string
	clientSecret Secret
	redirectURI  string
}

// NewProviderCredentials validates clientID and redirectURI and wraps clientSecret in a Secret.
func NewProviderCredentials(clientID, clientSecret, redirectURI string) (ProviderCredentials, error) {
	if strings.TrimSpace(clientID) == "" {
		return ProviderCredentials{}, invalidConfigErr("oauth", "client_id must not be empty")
	}
	if _, err := ValidateRedirectURI(redirectURI); err != nil {
		return ProviderCredentials{}, err
	}
	return ProviderCredentials{
		clientID:     clientID,
		clientSecret: NewSecret(clientSecret),
		redirectURI:  redirectURI,
	}, nil
}

// ClientID returns the OAuth client identifier.
func (c ProviderCredentials) ClientID() string { return c.clientID }

// ClientSecret exposes the OAuth client secret string. Never log this value.
func (c ProviderCredentials) ClientSecret() string { return c.clientSecret.Value() }

// RedirectURI returns the OAuth callback redirect URI.
func (c ProviderCredentials) RedirectURI() string { return c.redirectURI }

// WithRedirectURI returns a copy of c with a newly validated redirect URI.
func (c ProviderCredentials) WithRedirectURI(redirectURI string) (ProviderCredentials, error) {
	if _, err := ValidateRedirectURI(redirectURI); err != nil {
		return ProviderCredentials{}, err
	}
	c.redirectURI = redirectURI
	return c, nil
}

// Clone returns a copy of c with an independent Secret buffer.
func (c ProviderCredentials) Clone() ProviderCredentials {
	return ProviderCredentials{
		clientID:     c.clientID,
		clientSecret: c.clientSecret.Clone(),
		redirectURI:  c.redirectURI,
	}
}

// String returns a redacted representation of c.
func (c ProviderCredentials) String() string {
	return fmt.Sprintf("ProviderCredentials{ClientID:%q, ClientSecret:%s, RedirectURI:%q}", c.clientID, redactedMarker, redactURLForDiag(c.redirectURI))
}

// GoString returns a redacted representation of c.
func (c ProviderCredentials) GoString() string { return c.String() }

// Format writes the redacted representation for every format verb.
func (c ProviderCredentials) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }

// LogValue returns a redacted slog representation of c.
func (c ProviderCredentials) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("client_id", c.clientID),
		slog.String("client_secret", redactedMarker),
		slog.String("redirect_uri", redactURLForDiag(c.redirectURI)),
	)
}

// MarshalJSON encodes c with ClientSecret redacted and RedirectURI stripped of userinfo/query.
func (c ProviderCredentials) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		RedirectURI  string `json:"redirect_uri"`
	}{
		ClientID:     c.clientID,
		ClientSecret: redactedMarker,
		RedirectURI:  redactURLForDiag(c.redirectURI),
	})
}

// OAuth2Authorization is the output of starting an OAuth 2.0 authorization redirect.
//
// Store State and PKCEVerifier in an atomic server-side session before redirecting
// the browser to URL, then consume them from the session before calling ExchangeCode.
type OAuth2Authorization struct {
	// URL is the full authorization URL to redirect the browser to.
	URL string
	// State is the CSPRNG CSRF state token (empty only when Stateless() was called).
	State Secret
	// PKCEVerifier is the CSPRNG PKCE code_verifier (non-empty when PKCE is enabled).
	PKCEVerifier Secret
}

// String redacts State, PKCEVerifier, and strips userinfo/query/fragment from URL.
func (a OAuth2Authorization) String() string {
	return fmt.Sprintf("OAuth2Authorization{URL:%q, State:%s, PKCEVerifier:%s}", redactURLForDiag(a.URL), redactedMarker, redactedMarker)
}

// GoString returns a redacted representation of a.
func (a OAuth2Authorization) GoString() string { return a.String() }

// Format writes the redacted representation for every format verb.
func (a OAuth2Authorization) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, a.String()) }

// LogValue returns a redacted slog representation of a.
func (a OAuth2Authorization) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("url", redactURLForDiag(a.URL)),
		slog.String("state", redactedMarker),
		slog.String("pkce_verifier", redactedMarker),
	)
}

// MarshalJSON encodes a with URL query values, State, and PKCEVerifier redacted.
func (a OAuth2Authorization) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		URL          string `json:"url"`
		State        string `json:"state"`
		PKCEVerifier string `json:"pkce_verifier"`
	}{
		URL:          redactURLForDiag(a.URL),
		State:        redactedMarker,
		PKCEVerifier: redactedMarker,
	})
}

// OAuth2Token is the token bundle returned when refreshing an OAuth 2.0 access token.
//
// PHP equivalent: Laravel\Socialite\Two\Token.
type OAuth2Token struct {
	// AccessToken is the new OAuth 2.0 access token.
	AccessToken Secret
	// RefreshToken is the replacement (or preserved) refresh token when available.
	RefreshToken Secret
	// ExpiresIn is the access token lifetime in seconds when returned.
	ExpiresIn *uint64
	// ApprovedScopes lists approved scopes parsed from the refresh response.
	ApprovedScopes []string
}

// String returns a redacted representation of t.
func (t OAuth2Token) String() string {
	return fmt.Sprintf("OAuth2Token{AccessToken:%s, RefreshToken:%s, ExpiresIn:%v, ApprovedScopes:%v}",
		redactedMarker, redactedMarker, formatOptUint64(t.ExpiresIn), t.ApprovedScopes)
}

// GoString returns a redacted representation of t.
func (t OAuth2Token) GoString() string { return t.String() }

// Format writes the redacted representation for every format verb.
func (t OAuth2Token) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, t.String()) }

// LogValue returns a redacted slog representation of t.
func (t OAuth2Token) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("access_token", redactedMarker),
		slog.String("refresh_token", redactedMarker),
		slog.Any("approved_scopes", t.ApprovedScopes),
	)
}

// MarshalJSON encodes t with tokens redacted.
func (t OAuth2Token) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		AccessToken    string   `json:"access_token"`
		RefreshToken   string   `json:"refresh_token"`
		ExpiresIn      *uint64  `json:"expires_in,omitempty"`
		ApprovedScopes []string `json:"approved_scopes,omitempty"`
	}{
		AccessToken:    redactedMarker,
		RefreshToken:   redactedMarker,
		ExpiresIn:      t.ExpiresIn,
		ApprovedScopes: t.ApprovedScopes,
	})
}

// OAuth1RequestToken holds temporary OAuth 1.0a credentials stored in the user's
// session between redirect and callback.
//
// PHP equivalent: League\OAuth1\Client\Credentials\TemporaryCredentials.
type OAuth1RequestToken struct {
	// Token is the temporary oauth_token identifier (acts like OAuth 2.0 state).
	Token string
	// TokenSecret is the temporary oauth_token_secret.
	TokenSecret Secret
}

// Clear wipes Token and TokenSecret.
func (t *OAuth1RequestToken) Clear() {
	if t == nil {
		return
	}
	t.Token = ""
	t.TokenSecret.Clear()
}

// String redacts both Token and TokenSecret.
func (OAuth1RequestToken) String() string {
	return fmt.Sprintf("OAuth1RequestToken{Token:%s, TokenSecret:%s}", redactedMarker, redactedMarker)
}

// GoString returns a redacted representation of t.
func (t OAuth1RequestToken) GoString() string { return t.String() }

// Format writes the redacted representation for every format verb.
func (t OAuth1RequestToken) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, t.String()) }

// LogValue returns a redacted slog representation of t.
func (OAuth1RequestToken) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("token", redactedMarker),
		slog.String("token_secret", redactedMarker),
	)
}

// MarshalJSON encodes t with both fields redacted.
func (OAuth1RequestToken) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Token       string `json:"token"`
		TokenSecret string `json:"token_secret"`
	}{
		Token:       redactedMarker,
		TokenSecret: redactedMarker,
	})
}

// OAuth1Authorization is the output of starting an OAuth 1.0a authorization redirect.
type OAuth1Authorization struct {
	// URL is the full authorization URL (for example, https://api.twitter.com/oauth/authenticate?oauth_token=...).
	URL string
	// RequestToken holds the temporary credentials to store in the session and pass to UserFromCallback.
	RequestToken OAuth1RequestToken
}

// String redacts URL userinfo/query/fragment and RequestToken.
func (a OAuth1Authorization) String() string {
	return fmt.Sprintf("OAuth1Authorization{URL:%q, RequestToken:%s}", redactURLForDiag(a.URL), a.RequestToken.String())
}

// GoString returns a redacted representation of a.
func (a OAuth1Authorization) GoString() string { return a.String() }

// Format writes the redacted representation for every format verb.
func (a OAuth1Authorization) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, a.String()) }

// LogValue returns a redacted slog representation of a.
func (a OAuth1Authorization) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("url", redactURLForDiag(a.URL)),
		slog.Any("request_token", a.RequestToken),
	)
}

// MarshalJSON encodes a with URL query values and RequestToken redacted.
func (a OAuth1Authorization) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		URL          string             `json:"url"`
		RequestToken OAuth1RequestToken `json:"request_token"`
	}{
		URL:          redactURLForDiag(a.URL),
		RequestToken: a.RequestToken,
	})
}

// DriverConfig stores generic driver credentials and options inside Manager.
//
// PHP equivalent: SocialiteProviders\Manager\Config and config/services.php entries.
// Its formatting, logging, and JSON marshaling methods redact ClientSecret and omit option values.
type DriverConfig struct {
	// ClientID is the OAuth client identifier (client_id).
	ClientID string
	// ClientSecret is the redacted OAuth client secret (client_secret).
	ClientSecret Secret
	// RedirectURI is the callback redirect URI (redirect).
	RedirectURI string
	// Options holds additional driver-specific settings (tenant, base_url, instance_uri, etc.).
	Options map[string]string
	// Scopes holds additional scopes merged into the driver's defaults.
	Scopes []string
}

// NewDriverConfig constructs a DriverConfig from credentials and a callback redirect URI.
func NewDriverConfig(clientID, clientSecret, redirectURI string) DriverConfig {
	return DriverConfig{
		ClientID:     clientID,
		ClientSecret: NewSecret(clientSecret),
		RedirectURI:  redirectURI,
	}
}

// WithOption returns a copy of c with key set to value in Options.
func (c DriverConfig) WithOption(key, value string) DriverConfig {
	out := c.Clone()
	if out.Options == nil {
		out.Options = make(map[string]string, 1)
	}
	out.Options[key] = value
	return out
}

// WithScopes returns a copy of c with additional scopes appended.
func (c DriverConfig) WithScopes(scopes ...string) DriverConfig {
	out := c.Clone()
	out.Scopes = append(out.Scopes, scopes...)
	return out
}

// Option returns the non-empty option value for key, if present.
func (c DriverConfig) Option(key string) (string, bool) {
	v, ok := c.Options[key]
	if !ok || v == "" {
		return "", false
	}
	return v, true
}

// OptionBool parses a boolean option ("true"/"1"/"yes"/"on" vs "false"/"0"/"no"/"off").
func (c DriverConfig) OptionBool(key string) (bool, bool) {
	raw, ok := c.Options[key]
	if !ok {
		return false, false
	}
	trimmed := strings.TrimSpace(raw)
	switch strings.ToLower(trimmed) {
	case "true", "1", "yes", "on":
		return true, true
	case "false", "0", "no", "off":
		return false, true
	default:
		return false, false
	}
}

// Credentials validates c and converts it into ProviderCredentials for driver.
func (c DriverConfig) Credentials(driver string) (ProviderCredentials, error) {
	if strings.TrimSpace(c.ClientID) == "" {
		return ProviderCredentials{}, invalidConfigErr(driver, "client_id must not be empty")
	}
	if c.ClientSecret.IsEmpty() {
		return ProviderCredentials{}, invalidConfigErr(driver, "client_secret must not be empty")
	}
	return NewProviderCredentials(c.ClientID, c.ClientSecret.Value(), c.RedirectURI)
}

// Clone returns a deep copy of c with an independent Secret buffer, Options map, and Scopes slice.
func (c DriverConfig) Clone() DriverConfig {
	return DriverConfig{
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret.Clone(),
		RedirectURI:  c.RedirectURI,
		Options:      maps.Clone(c.Options),
		Scopes:       slices.Clone(c.Scopes),
	}
}

// String redacts ClientSecret, RedirectURI userinfo/query, and prints only sorted OptionKeys.
func (c DriverConfig) String() string {
	return fmt.Sprintf("DriverConfig{ClientID:%q, ClientSecret:%s, RedirectURI:%q, OptionKeys:%v, Scopes:%v}",
		c.ClientID, redactedMarker, redactURLForDiag(c.RedirectURI), sortedMapKeys(c.Options), c.Scopes)
}

// GoString returns a redacted representation of c.
func (c DriverConfig) GoString() string { return c.String() }

// Format writes the redacted representation for every format verb.
func (c DriverConfig) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }

// LogValue returns a redacted slog representation of c.
func (c DriverConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("client_id", c.ClientID),
		slog.String("client_secret", redactedMarker),
		slog.String("redirect_uri", redactURLForDiag(c.RedirectURI)),
		slog.Any("option_keys", sortedMapKeys(c.Options)),
		slog.Any("scopes", c.Scopes),
	)
}

// MarshalJSON encodes c with ClientSecret redacted, RedirectURI stripped of userinfo/query, and Options replaced by sorted option_keys.
func (c DriverConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ClientID     string   `json:"client_id"`
		ClientSecret string   `json:"client_secret"`
		RedirectURI  string   `json:"redirect_uri"`
		OptionKeys   []string `json:"option_keys,omitempty"`
		Scopes       []string `json:"scopes,omitempty"`
	}{
		ClientID:     c.ClientID,
		ClientSecret: redactedMarker,
		RedirectURI:  redactURLForDiag(c.RedirectURI),
		OptionKeys:   sortedMapKeys(c.Options),
		Scopes:       c.Scopes,
	})
}
