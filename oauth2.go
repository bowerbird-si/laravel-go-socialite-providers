package socialiteproviders

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// MappedProfile holds normalized profile fields extracted from a provider's raw userinfo JSON.
//
// Its formatting, logging, and JSON marshaling methods print sorted RawKeys instead of
// provider-controlled Raw values.
type MappedProfile struct {
	// ID is the provider-unique user identifier.
	ID string
	// Nickname is the optional username or handle.
	Nickname string
	// Name is the optional display name.
	Name string
	// Email is the optional email address.
	Email string
	// EmailVerified is the explicit provider verification claim for Email, or nil.
	EmailVerified *bool
	// Avatar is the optional avatar image URL.
	Avatar string
	// Raw holds the provider's JSON object (or data[0] for Twitch).
	Raw map[string]any
}

// String returns a redacted representation printing only RawKeys.
func (p MappedProfile) String() string {
	return fmt.Sprintf("MappedProfile{ID:%q, Nickname:%q, Name:%q, Email:%q, EmailVerified:%v, Avatar:%q, RawKeys:%v}",
		p.ID, p.Nickname, p.Name, p.Email, formatOptBool(p.EmailVerified), p.Avatar, sortedMapKeys(p.Raw))
}

// GoString returns a redacted representation of p.
func (p MappedProfile) GoString() string { return p.String() }

// Format writes the redacted representation for every format verb.
func (p MappedProfile) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, p.String()) }

// LogValue returns a redacted slog representation of p.
func (p MappedProfile) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", p.ID),
		slog.String("nickname", p.Nickname),
		slog.String("name", p.Name),
		slog.String("email", p.Email),
		slog.Any("raw_keys", sortedMapKeys(p.Raw)),
	)
}

// MarshalJSON encodes p with Raw replaced by sorted raw_keys.
func (p MappedProfile) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID            string   `json:"id"`
		Nickname      string   `json:"nickname,omitempty"`
		Name          string   `json:"name,omitempty"`
		Email         string   `json:"email,omitempty"`
		EmailVerified *bool    `json:"email_verified,omitempty"`
		Avatar        string   `json:"avatar,omitempty"`
		RawKeys       []string `json:"raw_keys,omitempty"`
	}{
		ID:            p.ID,
		Nickname:      p.Nickname,
		Name:          p.Name,
		Email:         p.Email,
		EmailVerified: p.EmailVerified,
		Avatar:        p.Avatar,
		RawKeys:       sortedMapKeys(p.Raw),
	})
}

// UserFetcher fetches raw userinfo JSON using an access token.
type UserFetcher func(ctx context.Context, transport Transport, creds ProviderCredentials, scopes []string, accessToken string) (map[string]any, error)

// UserMapper maps a raw JSON object into a MappedProfile.
type UserMapper func(raw map[string]any) (MappedProfile, error)

// ScopeStyle controls how an OAuth 2.0 provider encodes scopes and unwraps token responses.
type ScopeStyle int

const (
	// ScopeStyleStandard sends scopes in the standard OAuth 2.0 "scope" parameter.
	ScopeStyleStandard ScopeStyle = iota
	// ScopeStyleSlackUserScope sends scope="" and user_scope=... on authorize and unwraps
	// "authed_user" from the token response (matching Slack OAuth v2).
	ScopeStyleSlackUserScope
)

// RefreshStyle controls how an OAuth 2.0 provider authenticates token refresh requests.
type RefreshStyle int

const (
	// RefreshStyleFormCredentials sends client_id and client_secret in the form body.
	RefreshStyleFormCredentials RefreshStyle = iota
	// RefreshStyleFormPreserveRefreshToken sends form credentials and preserves the prior
	// refresh token when omitted from the response (Google).
	RefreshStyleFormPreserveRefreshToken
	// RefreshStyleBasicAuthWithScopes sends HTTP Basic Auth and scope in the form body (Okta).
	RefreshStyleBasicAuthWithScopes
)

// OAuth2Spec describes an OAuth 2.0 provider's endpoints, scopes, and hooks.
//
// Used by all built-in OAuth 2.0 drivers and by custom drivers registered via Manager.Extend.
type OAuth2Spec struct {
	// Name is the canonical lowercase driver identifier (for example, "google").
	Name string
	// AuthURL is the authorization endpoint base URL.
	AuthURL string
	// TokenURL is the token endpoint URL.
	TokenURL string
	// UserURL is the userinfo endpoint URL.
	UserURL string
	// DefaultScopes lists default scopes requested if not replaced.
	DefaultScopes []string
	// ScopeSeparator joins scopes in the scope parameter (" " or ",").
	ScopeSeparator string
	// DefaultPKCE controls whether PKCE S256 is enabled by default.
	DefaultPKCE bool
	// ScopeStyle controls scope query formatting and Slack authed_user unwrapping.
	ScopeStyle ScopeStyle
	// FixedAuthParams holds provider-level authorization query overrides
	// (for example, Discord prompt=none or Facebook display=popup).
	FixedAuthParams [][2]string
	// RefreshStyle controls token refresh authentication.
	RefreshStyle RefreshStyle
	// UserFetcher optionally overrides the default GET UserURL Bearer request.
	UserFetcher UserFetcher
	// UserMapper maps raw userinfo JSON to MappedProfile (defaults to OIDC mapper if nil).
	UserMapper UserMapper
}

// StandardOAuth2Spec returns an OAuth2Spec with PKCE S256 enabled, space-separated scopes,
// Bearer userinfo fetching, and a standard OIDC-style user mapper.
func StandardOAuth2Spec(name, authURL, tokenURL, userURL string) OAuth2Spec {
	return OAuth2Spec{
		Name:           name,
		AuthURL:        authURL,
		TokenURL:       tokenURL,
		UserURL:        userURL,
		ScopeSeparator: " ",
		DefaultPKCE:    true,
		ScopeStyle:     ScopeStyleStandard,
		RefreshStyle:   RefreshStyleFormCredentials,
		UserMapper:     defaultOIDCUserMapper,
	}
}

// OAuth2Provider builds authorization URLs, exchanges authorization codes, fetches user
// profiles, and refreshes OAuth 2.0 tokens.
//
// PHP equivalents: Laravel\Socialite\Two\AbstractProvider and
// SocialiteProviders\Manager\OAuth2\AbstractProvider.
//
// Builder methods return a cloned provider without mutating the receiver.
type OAuth2Provider struct {
	credentials ProviderCredentials
	spec        OAuth2Spec
	scopes      []string
	parameters  map[string]string
	usePKCE     bool
	stateless   bool
	transport   Transport
}

// NewOAuth2Provider constructs an OAuth2Provider using the hardened default HTTPTransport.
func NewOAuth2Provider(creds ProviderCredentials, spec OAuth2Spec) *OAuth2Provider {
	return NewOAuth2ProviderWithTransport(creds, spec, defaultTransport())
}

// NewOAuth2ProviderWithTransport constructs an OAuth2Provider with an explicit Transport.
func NewOAuth2ProviderWithTransport(creds ProviderCredentials, spec OAuth2Spec, transport Transport) *OAuth2Provider {
	if transport == nil {
		transport = defaultTransport()
	}
	if spec.UserMapper == nil {
		spec.UserMapper = defaultOIDCUserMapper
	}
	if spec.ScopeSeparator == "" {
		spec.ScopeSeparator = " "
	}
	specCopy := spec
	specCopy.DefaultScopes = slices.Clone(spec.DefaultScopes)
	specCopy.FixedAuthParams = slices.Clone(spec.FixedAuthParams)
	return &OAuth2Provider{
		credentials: creds.Clone(),
		spec:        specCopy,
		scopes:      dedupScopes(spec.DefaultScopes),
		parameters:  make(map[string]string),
		usePKCE:     spec.DefaultPKCE,
		stateless:   false,
		transport:   transport,
	}
}

func (p *OAuth2Provider) clone() *OAuth2Provider {
	specCopy := p.spec
	specCopy.DefaultScopes = slices.Clone(p.spec.DefaultScopes)
	specCopy.FixedAuthParams = slices.Clone(p.spec.FixedAuthParams)
	return &OAuth2Provider{
		credentials: p.credentials.Clone(),
		spec:        specCopy,
		scopes:      slices.Clone(p.scopes),
		parameters:  maps.Clone(p.parameters),
		usePKCE:     p.usePKCE,
		stateless:   p.stateless,
		transport:   p.transport,
	}
}

// String returns a redacted representation of p with endpoint userinfo/query stripped.
func (p OAuth2Provider) String() string {
	return fmt.Sprintf("OAuth2Provider{Name:%q, Credentials:%s, AuthURL:%q, TokenURL:%q, UserURL:%q, Scopes:%v, UsePKCE:%t, Stateless:%t}",
		p.spec.Name, p.credentials.String(),
		redactURLForDiag(p.spec.AuthURL), redactURLForDiag(p.spec.TokenURL), redactURLForDiag(p.spec.UserURL),
		p.scopes, p.usePKCE, p.stateless)
}

// GoString returns a redacted representation of p.
func (p OAuth2Provider) GoString() string { return p.String() }

// Format writes the redacted representation for every format verb.
func (p OAuth2Provider) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, p.String()) }

// LogValue returns a redacted slog representation of p.
func (p OAuth2Provider) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", p.spec.Name),
		slog.Any("credentials", p.credentials),
		slog.String("auth_url", redactURLForDiag(p.spec.AuthURL)),
		slog.String("token_url", redactURLForDiag(p.spec.TokenURL)),
		slog.String("user_url", redactURLForDiag(p.spec.UserURL)),
		slog.Any("scopes", p.scopes),
		slog.Bool("use_pkce", p.usePKCE),
		slog.Bool("stateless", p.stateless),
	)
}

// MarshalJSON encodes only redacted provider metadata.
func (p OAuth2Provider) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Name        string              `json:"name"`
		Credentials ProviderCredentials `json:"credentials"`
		AuthURL     string              `json:"auth_url"`
		TokenURL    string              `json:"token_url"`
		UserURL     string              `json:"user_url"`
		Scopes      []string            `json:"scopes,omitempty"`
		UsePKCE     bool                `json:"use_pkce"`
		Stateless   bool                `json:"stateless"`
	}{
		Name:        p.spec.Name,
		Credentials: p.credentials,
		AuthURL:     redactURLForDiag(p.spec.AuthURL),
		TokenURL:    redactURLForDiag(p.spec.TokenURL),
		UserURL:     redactURLForDiag(p.spec.UserURL),
		Scopes:      p.scopes,
		UsePKCE:     p.usePKCE,
		Stateless:   p.stateless,
	})
}

// WithTransport returns a clone using transport (PHP: setHttpClient()).
func (p *OAuth2Provider) WithTransport(transport Transport) *OAuth2Provider {
	out := p.clone()
	if transport != nil {
		out.transport = transport
	}
	return out
}

// Name returns the canonical driver name.
func (p *OAuth2Provider) Name() string { return p.spec.Name }

// TokenURL returns the configured token endpoint URL (PHP: getTokenUrl()).
func (p *OAuth2Provider) TokenURL() string { return p.spec.TokenURL }

// AuthBaseURL returns the configured authorization endpoint base URL.
func (p *OAuth2Provider) AuthBaseURL() string { return p.spec.AuthURL }

// UserURL returns the configured userinfo endpoint URL.
func (p *OAuth2Provider) UserURL() string { return p.spec.UserURL }

// GetScopes returns a copy of the configured scopes (PHP: getScopes()).
func (p *OAuth2Provider) GetScopes() []string { return slices.Clone(p.scopes) }

// Scopes returns a clone with additional scopes merged in order without duplicates
// (PHP: scopes($scopes)).
func (p *OAuth2Provider) Scopes(scopes ...string) *OAuth2Provider {
	out := p.clone()
	for _, s := range scopes {
		if !slices.Contains(out.scopes, s) {
			out.scopes = append(out.scopes, s)
		}
	}
	return out
}

// SetScopes returns a clone with all scopes replaced, deduplicated in order
// (PHP: setScopes($scopes)).
func (p *OAuth2Provider) SetScopes(scopes ...string) *OAuth2Provider {
	out := p.clone()
	out.scopes = dedupScopes(scopes)
	return out
}

// RedirectURL returns a clone with a newly validated callback redirect URI (PHP: redirectUrl($url)).
func (p *OAuth2Provider) RedirectURL(rawURL string) (*OAuth2Provider, error) {
	creds, err := p.credentials.WithRedirectURI(rawURL)
	if err != nil {
		return nil, err
	}
	out := p.clone()
	out.credentials = creds
	return out, nil
}

// PKCE returns a clone with PKCE S256 enabled or disabled.
func (p *OAuth2Provider) PKCE(enabled bool) *OAuth2Provider {
	out := p.clone()
	out.usePKCE = enabled
	return out
}

// EnablePKCE returns a clone with PKCE S256 enabled (PHP: enablePKCE()).
func (p *OAuth2Provider) EnablePKCE() *OAuth2Provider { return p.PKCE(true) }

// UsesPKCE reports whether PKCE S256 is enabled.
func (p *OAuth2Provider) UsesPKCE() bool { return p.usePKCE }

// Stateless returns a clone that opts out of CSRF state generation and verification
// (PHP: stateless()). Use only for non-browser flows where CSRF cannot apply.
func (p *OAuth2Provider) Stateless() *OAuth2Provider {
	out := p.clone()
	out.stateless = true
	return out
}

// IsStateless reports whether stateless mode is enabled.
func (p *OAuth2Provider) IsStateless() bool { return p.stateless }

// WithParam returns a clone with a custom authorization/token parameter (PHP: with([$k => $v])).
//
// Rejects reserved OAuth protocol parameters with ErrReservedParameter.
func (p *OAuth2Provider) WithParam(key, value string) (*OAuth2Provider, error) {
	if err := CheckNotReservedParam(key); err != nil {
		return nil, err
	}
	out := p.clone()
	if out.parameters == nil {
		out.parameters = make(map[string]string, 1)
	}
	out.parameters[key] = value
	return out, nil
}

// WithParams returns a clone with multiple custom parameters (PHP: with($parameters)).
//
// Rejects any reserved OAuth protocol parameter with ErrReservedParameter.
func (p *OAuth2Provider) WithParams(params map[string]string) (*OAuth2Provider, error) {
	out := p.clone()
	if out.parameters == nil {
		out.parameters = make(map[string]string, len(params))
	}
	for _, k := range slices.Sorted(maps.Keys(params)) {
		if err := CheckNotReservedParam(k); err != nil {
			return nil, err
		}
		out.parameters[k] = params[k]
	}
	return out, nil
}

// AuthorizationRequest builds a fresh authorization redirect with a 256-bit OS CSPRNG
// CSRF state (unless Stateless) and 512-bit OS CSPRNG PKCE S256 verifier (when PKCE is enabled).
//
// PHP equivalent: AbstractProvider::redirect().
func (p *OAuth2Provider) AuthorizationRequest() (OAuth2Authorization, error) {
	var state Secret
	var err error
	if !p.stateless {
		state, err = randomURLSafeToken(32)
		if err != nil {
			return OAuth2Authorization{}, err
		}
	}

	var verifier Secret
	if p.usePKCE {
		verifier, err = randomURLSafeToken(64)
		if err != nil {
			state.Clear()
			return OAuth2Authorization{}, err
		}
	}

	authURL, err := p.buildAuthURL(state.Value(), verifier.Value())
	if err != nil {
		state.Clear()
		verifier.Clear()
		return OAuth2Authorization{}, err
	}

	return OAuth2Authorization{
		URL:          authURL,
		State:        state,
		PKCEVerifier: verifier,
	}, nil
}

// AuthorizationURLWithState builds an authorization URL using caller-supplied state
// and PKCE verifier. When PKCE is enabled, pkceVerifier is required and validated
// against RFC 7636 Section 4.1.
//
// Intended for deterministic testing and conformance verification against PHP fixtures.
// Production callers should use AuthorizationRequest.
func (p *OAuth2Provider) AuthorizationURLWithState(state, pkceVerifier string) (string, error) {
	if p.usePKCE {
		if pkceVerifier == "" {
			return "", ErrMissingPKCEVerifier
		}
		if !IsValidPKCEVerifier(pkceVerifier) {
			return "", ErrInvalidPKCEVerifier
		}
	}
	return p.buildAuthURL(state, pkceVerifier)
}

func (p *OAuth2Provider) buildAuthURL(state, pkceVerifier string) (string, error) {
	parsedAuth, err := ValidateRequestURL(p.spec.AuthURL, "auth_url", transportAllowsInsecureHTTP(p.transport))
	if err != nil {
		return "", err
	}

	fields := [][2]string{
		{"client_id", p.credentials.ClientID()},
		{"redirect_uri", p.credentials.RedirectURI()},
		{"scope", strings.Join(p.scopes, p.spec.ScopeSeparator)},
		{"response_type", "code"},
	}

	if !p.stateless && state != "" {
		fields = append(fields, [2]string{"state", state})
	}

	if p.usePKCE && pkceVerifier != "" {
		fields = append(fields,
			[2]string{"code_challenge", PKCES256Challenge(pkceVerifier)},
			[2]string{"code_challenge_method", "S256"},
		)
	}

	for _, k := range slices.Sorted(maps.Keys(p.parameters)) {
		if err := CheckNotReservedParam(k); err != nil {
			return "", err
		}
		setField(&fields, k, p.parameters[k])
	}

	if p.spec.ScopeStyle == ScopeStyleSlackUserScope {
		setField(&fields, "scope", "")
		setField(&fields, "user_scope", strings.Join(p.scopes, p.spec.ScopeSeparator))
	}

	for _, kv := range p.spec.FixedAuthParams {
		if err := CheckNotReservedParam(kv[0]); err != nil {
			return "", err
		}
		setField(&fields, kv[0], kv[1])
	}

	existingKeys := make(map[string]struct{})
	if parsedAuth.RawQuery != "" {
		if strings.ContainsRune(parsedAuth.RawQuery, ';') {
			return "", invalidURLErr("auth_url", "authorization URL query must not contain unescaped semicolons")
		}
		for _, pair := range strings.Split(parsedAuth.RawQuery, "&") {
			if pair == "" {
				continue
			}
			rawKey, _, _ := strings.Cut(pair, "=")
			key, err := url.QueryUnescape(rawKey)
			if err != nil {
				return "", invalidURLErr("auth_url", "authorization URL contains malformed query parameter")
			}
			if err := CheckNotReservedParam(key); err != nil {
				return "", err
			}
			lowerKey := strings.ToLower(key)
			if _, dup := existingKeys[lowerKey]; dup {
				return "", invalidURLErr("auth_url", "authorization URL contains duplicate query parameter")
			}
			existingKeys[lowerKey] = struct{}{}
		}
	}

	for _, kv := range fields {
		if _, collides := existingKeys[strings.ToLower(kv[0])]; collides {
			return "", invalidURLErr("auth_url", fmt.Sprintf("authorization URL query already defines parameter %q", kv[0]))
		}
	}

	baseURL := parsedAuth.String()
	query := encodeFormBody(fields)
	sep := "?"
	if strings.ContainsRune(baseURL, '?') {
		sep = "&"
	}
	return baseURL + sep + query, nil
}

// ExchangeCode verifies CSRF state (unless Stateless), validates PKCE (when enabled),
// exchanges the callback authorization code for tokens, and fetches the normalized SocialUser.
//
// Remove expectedState and pkceVerifier from the user's atomic server-side session BEFORE
// calling ExchangeCode so a callback URL can never be replayed against the same stored values.
//
// PHP equivalent: AbstractProvider::user().
func (p *OAuth2Provider) ExchangeCode(ctx context.Context, code, callbackState, expectedState, pkceVerifier string) (*SocialUser, error) {
	if !p.stateless {
		if expectedState == "" || callbackState == "" || !ConstantTimeEqual(expectedState, callbackState) {
			return nil, ErrStateMismatch
		}
	}

	if strings.TrimSpace(code) == "" {
		return nil, invalidTokenErr("authorization code must not be empty")
	}

	verifier := ""
	if p.usePKCE {
		if pkceVerifier == "" {
			return nil, ErrMissingPKCEVerifier
		}
		if !IsValidPKCEVerifier(pkceVerifier) {
			return nil, ErrInvalidPKCEVerifier
		}
		verifier = pkceVerifier
	}

	tokenBody, err := p.requestAccessToken(ctx, code, verifier)
	if err != nil {
		return nil, err
	}
	accessToken := takeSecretField(tokenBody, "access_token")
	refreshToken := takeSecretField(tokenBody, "refresh_token")
	scrubTokenBody(tokenBody)
	if accessToken.IsEmpty() {
		refreshToken.Clear()
		return nil, invalidTokenErr("token response missing access_token")
	}

	expiresIn := parseExpiresIn(tokenBody)
	approvedScopes := ParseApprovedScopes(tokenBody, p.spec.ScopeSeparator)

	rawUser, err := p.fetchRawUser(ctx, accessToken.Value())
	if err != nil {
		accessToken.Clear()
		refreshToken.Clear()
		return nil, err
	}
	profile, err := mapChecked(p.spec.UserMapper, rawUser)
	if err != nil {
		accessToken.Clear()
		refreshToken.Clear()
		return nil, err
	}

	return &SocialUser{
		ID:             profile.ID,
		Nickname:       profile.Nickname,
		Name:           profile.Name,
		Email:          profile.Email,
		EmailVerified:  profile.EmailVerified,
		Avatar:         profile.Avatar,
		Token:          accessToken,
		RefreshToken:   refreshToken,
		ExpiresIn:      expiresIn,
		ApprovedScopes: approvedScopes,
		Raw:            profile.Raw,
	}, nil
}

// UserFromToken fetches a normalized SocialUser from an already-known OAuth 2.0 access token.
//
// Always treats token as an access token and calls the userinfo endpoint (ID token JWT
// verification is not ported; use an OpenID Connect library for ID tokens).
//
// PHP equivalent: AbstractProvider::userFromToken($token).
func (p *OAuth2Provider) UserFromToken(ctx context.Context, token string) (*SocialUser, error) {
	if strings.TrimSpace(token) == "" {
		return nil, invalidTokenErr("access token must not be empty")
	}
	rawUser, err := p.fetchRawUser(ctx, token)
	if err != nil {
		return nil, err
	}
	profile, err := mapChecked(p.spec.UserMapper, rawUser)
	if err != nil {
		return nil, err
	}
	return &SocialUser{
		ID:            profile.ID,
		Nickname:      profile.Nickname,
		Name:          profile.Name,
		Email:         profile.Email,
		EmailVerified: profile.EmailVerified,
		Avatar:        profile.Avatar,
		Token:         NewSecret(token),
		Raw:           profile.Raw,
	}, nil
}

// RefreshToken refreshes an OAuth 2.0 access token using refreshToken.
//
// PHP equivalent: AbstractProvider::refreshToken($refreshToken).
func (p *OAuth2Provider) RefreshToken(ctx context.Context, refreshToken string) (*OAuth2Token, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return nil, invalidTokenErr("refresh token must not be empty")
	}

	req := NewPostRequest(p.spec.TokenURL).WithHeader("Accept", "application/json")
	defer req.Clear()

	form := [][2]string{
		{"grant_type", "refresh_token"},
		{"refresh_token", refreshToken},
	}

	switch p.spec.RefreshStyle {
	case RefreshStyleFormCredentials, RefreshStyleFormPreserveRefreshToken:
		form = append(form,
			[2]string{"client_id", p.credentials.ClientID()},
			[2]string{"client_secret", p.credentials.ClientSecret()},
		)
	case RefreshStyleBasicAuthWithScopes:
		rawCreds := []byte(p.credentials.ClientID() + ":" + p.credentials.ClientSecret())
		basic := base64.StdEncoding.EncodeToString(rawCreds)
		clear(rawCreds)
		req = req.
			WithHeader("Authorization", "Basic "+basic).
			WithHeader("Cache-Control", "no-cache")
		form = append(form, [2]string{"scope", strings.Join(p.scopes, p.spec.ScopeSeparator)})
	}

	req = req.WithForm(form)
	resp, err := p.transport.Send(ctx, req)
	defer resp.Clear()
	if err != nil {
		return nil, err
	}
	if err := resp.EnsureSuccess(); err != nil {
		return nil, err
	}

	body, err := parseJSONObject(resp.Body)
	if err != nil {
		return nil, invalidTokenErr(err.Error())
	}

	accessToken := takeSecretField(body, "access_token")
	newRefresh := takeSecretField(body, "refresh_token")
	if newRefresh.IsEmpty() && p.spec.RefreshStyle == RefreshStyleFormPreserveRefreshToken {
		newRefresh = NewSecret(refreshToken)
	}
	scrubTokenBody(body)
	if accessToken.IsEmpty() {
		newRefresh.Clear()
		return nil, invalidTokenErr("refresh response missing access_token")
	}

	return &OAuth2Token{
		AccessToken:    accessToken,
		RefreshToken:   newRefresh,
		ExpiresIn:      parseExpiresIn(body),
		ApprovedScopes: ParseApprovedScopes(body, p.spec.ScopeSeparator),
	}, nil
}

// MapRawUser maps a raw userinfo JSON object into a MappedProfile without network I/O.
//
// PHP equivalent: AbstractProvider::mapUserToObject(array $user).
func (p *OAuth2Provider) MapRawUser(raw map[string]any) (MappedProfile, error) {
	return mapChecked(p.spec.UserMapper, raw)
}

func (p *OAuth2Provider) requestAccessToken(ctx context.Context, code, pkceVerifier string) (map[string]any, error) {
	fields := [][2]string{
		{"grant_type", "authorization_code"},
		{"client_id", p.credentials.ClientID()},
		{"client_secret", p.credentials.ClientSecret()},
		{"code", code},
		{"redirect_uri", p.credentials.RedirectURI()},
	}

	if pkceVerifier != "" {
		fields = append(fields, [2]string{"code_verifier", pkceVerifier})
	}

	// Mirror PHP AbstractProvider::getTokenFields: merge non-reserved custom parameters.
	for _, k := range slices.Sorted(maps.Keys(p.parameters)) {
		if err := CheckNotReservedParam(k); err != nil {
			return nil, err
		}
		setField(&fields, k, p.parameters[k])
	}

	req := NewPostRequest(p.spec.TokenURL).
		WithHeader("Accept", "application/json").
		WithForm(fields)
	defer req.Clear()

	resp, err := p.transport.Send(ctx, req)
	defer resp.Clear()
	if err != nil {
		return nil, err
	}
	if err := resp.EnsureSuccess(); err != nil {
		return nil, err
	}

	body, err := parseJSONObject(resp.Body)
	if err != nil {
		return nil, invalidTokenErr(err.Error())
	}

	if p.spec.ScopeStyle == ScopeStyleSlackUserScope {
		authedRaw, ok := body["authed_user"]
		delete(body, "authed_user")
		scrubTokenBody(body)
		if !ok {
			return nil, invalidTokenErr("Slack token response missing authed_user object")
		}
		authedUser, ok := authedRaw.(map[string]any)
		if !ok {
			return nil, invalidTokenErr("Slack token response missing authed_user object")
		}
		return authedUser, nil
	}

	return body, nil
}

func (p *OAuth2Provider) fetchRawUser(ctx context.Context, accessToken string) (map[string]any, error) {
	if p.spec.UserFetcher != nil {
		return p.spec.UserFetcher(ctx, p.transport, p.credentials, slices.Clone(p.scopes), accessToken)
	}
	req := NewGetRequest(p.spec.UserURL).
		WithHeader("Accept", "application/json").
		WithHeader("Authorization", "Bearer "+accessToken)
	defer req.Clear()

	resp, err := p.transport.Send(ctx, req)
	defer resp.Clear()
	if err != nil {
		return nil, err
	}
	if err := resp.EnsureSuccess(); err != nil {
		return nil, err
	}
	raw, err := parseJSONObject(resp.Body)
	if err != nil {
		return nil, invalidUserErr(err.Error())
	}
	return raw, nil
}

// ParseApprovedScopes parses granted scopes from a token response body ("scope" string or array).
//
// PHP equivalent: SocialiteProviders\Manager\OAuth2\AbstractProvider::parseApprovedScopes().
func ParseApprovedScopes(body map[string]any, scopeSeparator string) []string {
	raw, ok := body["scope"]
	if !ok || raw == nil {
		return []string{}
	}
	switch v := raw.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		out := make([]string, 0, len(v))
		for _, s := range v {
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if v == "" {
			return []string{}
		}
		if scopeSeparator == "" {
			scopeSeparator = " "
		}
		parts := strings.Split(v, scopeSeparator)
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			if part != "" {
				out = append(out, part)
			}
		}
		return out
	default:
		return []string{}
	}
}

func mapChecked(mapper UserMapper, raw map[string]any) (MappedProfile, error) {
	if raw == nil {
		return MappedProfile{}, invalidUserErr("user response must be a JSON object")
	}
	profile, err := mapper(raw)
	if err != nil {
		return MappedProfile{}, err
	}
	if strings.TrimSpace(profile.ID) == "" {
		return MappedProfile{}, invalidUserErr("user response has an empty identifier")
	}
	return profile, nil
}

func setField(fields *[][2]string, key, value string) {
	for i := range *fields {
		if strings.EqualFold((*fields)[i][0], key) {
			(*fields)[i][1] = value
			return
		}
	}
	*fields = append(*fields, [2]string{key, value})
}

// parseJSONObject decodes a JSON object using json.Number without ever quoting input in errors.
func parseJSONObject(body []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, errors.New(jsonErrorMessage(err))
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("malformed JSON: trailing data")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("expected a JSON object")
	}
	return obj, nil
}

func parseJSONArray(body []byte) ([]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, errors.New(jsonErrorMessage(err))
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("malformed JSON: trailing data")
	}
	arr, ok := val.([]any)
	if !ok {
		return nil, errors.New("expected a JSON array")
	}
	return arr, nil
}

func jsonErrorMessage(err error) string {
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return fmt.Sprintf("malformed JSON at offset %d", syntaxErr.Offset)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "truncated JSON"
	}
	return "unexpected JSON shape"
}

func takeSecretField(body map[string]any, key string) Secret {
	val, ok := body[key]
	delete(body, key)
	if !ok {
		return Secret{}
	}
	s, ok := val.(string)
	if !ok || s == "" {
		return Secret{}
	}
	return NewSecret(s)
}

func scrubTokenBody(body map[string]any) {
	delete(body, "access_token")
	delete(body, "refresh_token")
	delete(body, "id_token")
}

func parseExpiresIn(body map[string]any) *uint64 {
	val, ok := body["expires_in"]
	if !ok || val == nil {
		val, ok = body["expires"]
		if !ok || val == nil {
			return nil
		}
	}
	switch v := val.(type) {
	case json.Number:
		n, err := strconv.ParseUint(v.String(), 10, 64)
		if err == nil {
			return &n
		}
	case float64:
		if v >= 0 && v == float64(uint64(v)) {
			n := uint64(v)
			return &n
		}
	case int:
		if v >= 0 {
			n := uint64(v)
			return &n
		}
	case int64:
		if v >= 0 {
			n := uint64(v)
			return &n
		}
	case uint64:
		n := v
		return &n
	case string:
		n, err := strconv.ParseUint(v, 10, 64)
		if err == nil {
			return &n
		}
	}
	return nil
}

func jsonString(m map[string]any, key string) (string, bool) {
	val, ok := m[key]
	if !ok || val == nil {
		return "", false
	}
	switch v := val.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case uint64:
		return strconv.FormatUint(v, 10), true
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10), true
		}
		return strconv.FormatFloat(v, 'f', -1, 64), true
	default:
		return "", false
	}
}

func jsonOptStr(m map[string]any, key string) string {
	val, ok := m[key]
	if !ok || val == nil {
		return ""
	}
	s, ok := val.(string)
	if !ok {
		return ""
	}
	return s
}

func jsonOptBool(m map[string]any, key string) *bool {
	val, ok := m[key]
	if !ok || val == nil {
		return nil
	}
	switch v := val.(type) {
	case bool:
		b := v
		return &b
	case string:
		if v == "true" {
			b := true
			return &b
		}
		if v == "false" {
			b := false
			return &b
		}
	}
	return nil
}

func dedupScopes(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func defaultOIDCUserMapper(raw map[string]any) (MappedProfile, error) {
	id, ok := jsonString(raw, "sub")
	if !ok {
		id, ok = jsonString(raw, "id")
	}
	if !ok {
		return MappedProfile{}, invalidUserErr("user response missing sub or id")
	}

	nickname := firstNonEmpty(
		jsonOptStr(raw, "nickname"),
		jsonOptStr(raw, "preferred_username"),
		jsonOptStr(raw, "login"),
		jsonOptStr(raw, "username"),
	)
	name := jsonOptStr(raw, "name")
	email := jsonOptStr(raw, "email")
	var emailVerified *bool
	if email != "" {
		emailVerified = jsonOptBool(raw, "email_verified")
	}
	avatar := firstNonEmpty(
		jsonOptStr(raw, "picture"),
		jsonOptStr(raw, "avatar_url"),
		jsonOptStr(raw, "avatar"),
	)

	return MappedProfile{
		ID:            id,
		Nickname:      nickname,
		Name:          name,
		Email:         email,
		EmailVerified: emailVerified,
		Avatar:        avatar,
		Raw:           raw,
	}, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
