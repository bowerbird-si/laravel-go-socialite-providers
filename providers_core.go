package socialiteproviders

import (
	"context"
	"slices"
	"strings"
)

// Default endpoint URLs for Google, GitHub, Slack, Slack OpenID, and Facebook.
const (
	// GoogleAuthURL is Google's OAuth 2.0 authorization endpoint.
	GoogleAuthURL = "https://accounts.google.com/o/oauth2/auth"
	// GoogleTokenURL is Google's OAuth 2.0 token endpoint.
	GoogleTokenURL = "https://www.googleapis.com/oauth2/v4/token"
	// GoogleUserURL is Google's OAuth 2.0 userinfo endpoint.
	GoogleUserURL = "https://www.googleapis.com/oauth2/v3/userinfo?prettyPrint=false"

	// GitHubAuthURL is GitHub's OAuth 2.0 authorization endpoint.
	GitHubAuthURL = "https://github.com/login/oauth/authorize"
	// GitHubTokenURL is GitHub's OAuth 2.0 token endpoint.
	GitHubTokenURL = "https://github.com/login/oauth/access_token"
	// GitHubUserURL is GitHub's REST user endpoint.
	GitHubUserURL = "https://api.github.com/user"
	// GitHubUserEmailsURL is GitHub's REST user emails fallback endpoint.
	GitHubUserEmailsURL = "https://api.github.com/user/emails"

	// SlackAuthURL is Slack's OAuth v2 authorization endpoint.
	SlackAuthURL = "https://slack.com/oauth/v2/authorize"
	// SlackTokenURL is Slack's OAuth v2 token endpoint.
	SlackTokenURL = "https://slack.com/api/oauth.v2.access"
	// SlackUserURL is Slack's identity endpoint.
	SlackUserURL = "https://slack.com/api/users.identity"

	// SlackOpenIDAuthURL is Slack's OpenID Connect authorization endpoint.
	SlackOpenIDAuthURL = "https://slack.com/openid/connect/authorize"
	// SlackOpenIDTokenURL is Slack's OpenID Connect token endpoint.
	SlackOpenIDTokenURL = "https://slack.com/api/openid.connect.token"
	// SlackOpenIDUserURL is Slack's OpenID Connect userinfo endpoint.
	SlackOpenIDUserURL = "https://slack.com/api/openid.connect.userInfo"

	// DefaultFacebookGraphVersion is the default Facebook Graph API version matching laravel/socialite v5.33.0.
	DefaultFacebookGraphVersion = "v23.0"
)

// DefaultFacebookFields lists the default fields requested from Facebook's /me endpoint.
func DefaultFacebookFields() []string {
	return []string{"name", "email", "gender", "verified", "link", "picture.width(1920)"}
}

// GoogleBuilder configures the Google OAuth 2.0 driver.
//
// PHP equivalent: Laravel\Socialite\Two\GoogleProvider.
type GoogleBuilder struct {
	credentials   ProviderCredentials
	selectAccount bool
	hostedDomain  string
	transport     Transport
}

// NewGoogle starts configuring a Google OAuth 2.0 driver.
func NewGoogle(creds ProviderCredentials) *GoogleBuilder {
	return &GoogleBuilder{credentials: creds.Clone()}
}

// SelectAccount forces Google's account chooser (prompt=select_account).
func (b *GoogleBuilder) SelectAccount(enabled bool) *GoogleBuilder {
	b.selectAccount = enabled
	return b
}

// HostedDomain restricts Google sign-in UI to a Workspace domain (hd query parameter).
func (b *GoogleBuilder) HostedDomain(domain string) *GoogleBuilder {
	b.hostedDomain = domain
	return b
}

// WithTransport attaches a custom Transport.
func (b *GoogleBuilder) WithTransport(t Transport) *GoogleBuilder {
	b.transport = t
	return b
}

// Build finalizes a runnable Google OAuth2Provider.
func (b *GoogleBuilder) Build() (*OAuth2Provider, error) {
	spec := OAuth2Spec{
		Name:           "google",
		AuthURL:        GoogleAuthURL,
		TokenURL:       GoogleTokenURL,
		UserURL:        GoogleUserURL,
		DefaultScopes:  []string{"openid", "profile", "email"},
		ScopeSeparator: " ",
		DefaultPKCE:    true,
		ScopeStyle:     ScopeStyleStandard,
		RefreshStyle:   RefreshStyleFormPreserveRefreshToken,
		UserFetcher: func(ctx context.Context, transport Transport, _ ProviderCredentials, _ []string, token string) (map[string]any, error) {
			req := NewGetRequest(GoogleUserURL).
				WithHeader("Accept", "application/json").
				WithHeader("Authorization", "Bearer "+token)
			defer req.Clear()
			resp, err := transport.Send(ctx, req)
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
		},
		UserMapper: mapGoogleUser,
	}

	provider := NewOAuth2ProviderWithTransport(b.credentials, spec, b.transport)
	var err error
	if b.selectAccount {
		provider, err = provider.WithParam("prompt", "select_account")
		if err != nil {
			return nil, err
		}
	}
	if b.hostedDomain != "" {
		provider, err = provider.WithParam("hd", b.hostedDomain)
		if err != nil {
			return nil, err
		}
	}
	return provider, nil
}

func googleFromConfig(cfg DriverConfig, transport Transport) (*OAuth2Provider, error) {
	creds, err := cfg.Credentials("google")
	if err != nil {
		return nil, err
	}
	b := NewGoogle(creds).WithTransport(transport)
	if v, ok := cfg.OptionBool("select_account"); ok && v {
		b.SelectAccount(true)
	}
	if hd, ok := cfg.Option("hd"); ok {
		b.HostedDomain(hd)
	}
	p, err := b.Build()
	if err != nil {
		return nil, err
	}
	if len(cfg.Scopes) > 0 {
		p = p.Scopes(cfg.Scopes...)
	}
	return p, nil
}

func mapGoogleUser(raw map[string]any) (MappedProfile, error) {
	id, ok := jsonString(raw, "sub")
	if !ok {
		return MappedProfile{}, invalidUserErr("Google user missing sub")
	}
	email := jsonOptStr(raw, "email")
	var emailVerified *bool
	if email != "" {
		emailVerified = jsonOptBool(raw, "email_verified")
	}
	return MappedProfile{
		ID:            id,
		Nickname:      jsonOptStr(raw, "nickname"),
		Name:          jsonOptStr(raw, "name"),
		Email:         email,
		EmailVerified: emailVerified,
		Avatar:        jsonOptStr(raw, "picture"),
		Raw:           raw,
	}, nil
}

// GitHubBuilder configures the GitHub OAuth 2.0 driver.
//
// PHP equivalent: Laravel\Socialite\Two\GithubProvider.
type GitHubBuilder struct {
	credentials ProviderCredentials
	transport   Transport
}

// NewGitHub starts configuring a GitHub OAuth 2.0 driver.
func NewGitHub(creds ProviderCredentials) *GitHubBuilder {
	return &GitHubBuilder{credentials: creds.Clone()}
}

// WithTransport attaches a custom Transport.
func (b *GitHubBuilder) WithTransport(t Transport) *GitHubBuilder {
	b.transport = t
	return b
}

// Build finalizes a runnable GitHub OAuth2Provider.
func (b *GitHubBuilder) Build() (*OAuth2Provider, error) {
	spec := OAuth2Spec{
		Name:           "github",
		AuthURL:        GitHubAuthURL,
		TokenURL:       GitHubTokenURL,
		UserURL:        GitHubUserURL,
		DefaultScopes:  []string{"user:email"},
		ScopeSeparator: ",",
		DefaultPKCE:    true,
		ScopeStyle:     ScopeStyleStandard,
		RefreshStyle:   RefreshStyleFormCredentials,
		UserFetcher: func(ctx context.Context, transport Transport, _ ProviderCredentials, scopes []string, token string) (map[string]any, error) {
			req := githubGet(GitHubUserURL, token)
			defer req.Clear()
			resp, err := transport.Send(ctx, req)
			defer resp.Clear()
			if err != nil {
				return nil, err
			}
			if err := resp.EnsureSuccess(); err != nil {
				return nil, err
			}
			user, err := parseJSONObject(resp.Body)
			if err != nil {
				return nil, invalidUserErr(err.Error())
			}

			// PHP parity: with user:email requested, always replace email with the primary
			// verified address from /user/emails, or nil when none exists or the lookup fails.
			if slices.Contains(scopes, "user:email") {
				if primary, ok := fetchPrimaryVerifiedGitHubEmail(ctx, transport, token); ok {
					user["email"] = primary
				} else {
					user["email"] = nil
				}
			}
			return user, nil
		},
		UserMapper: mapGitHubUser,
	}
	return NewOAuth2ProviderWithTransport(b.credentials, spec, b.transport), nil
}

func githubFromConfig(cfg DriverConfig, transport Transport) (*OAuth2Provider, error) {
	creds, err := cfg.Credentials("github")
	if err != nil {
		return nil, err
	}
	p, err := NewGitHub(creds).WithTransport(transport).Build()
	if err != nil {
		return nil, err
	}
	if len(cfg.Scopes) > 0 {
		p = p.Scopes(cfg.Scopes...)
	}
	return p, nil
}

func githubGet(rawURL, token string) HTTPRequest {
	return NewGetRequest(rawURL).
		WithHeader("Accept", "application/vnd.github.v3+json").
		WithHeader("Authorization", "token "+token).
		WithHeader("User-Agent", DefaultUserAgent)
}

func fetchPrimaryVerifiedGitHubEmail(ctx context.Context, transport Transport, token string) (string, bool) {
	req := githubGet(GitHubUserEmailsURL, token)
	defer req.Clear()
	resp, err := transport.Send(ctx, req)
	defer resp.Clear()
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", false
	}
	entries, err := parseJSONArray(resp.Body)
	if err != nil {
		return "", false
	}
	for _, entry := range entries {
		obj, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		primary, okP := obj["primary"].(bool)
		verified, okV := obj["verified"].(bool)
		email, okE := obj["email"].(string)
		if okP && primary && okV && verified && okE && email != "" {
			return email, true
		}
	}
	return "", false
}

func mapGitHubUser(raw map[string]any) (MappedProfile, error) {
	id, ok := jsonString(raw, "id")
	if !ok {
		return MappedProfile{}, invalidUserErr("GitHub user missing id")
	}
	return MappedProfile{
		ID:            id,
		Nickname:      jsonOptStr(raw, "login"),
		Name:          jsonOptStr(raw, "name"),
		Email:         jsonOptStr(raw, "email"),
		EmailVerified: nil,
		Avatar:        jsonOptStr(raw, "avatar_url"),
		Raw:           raw,
	}, nil
}

// SlackBuilder configures the Slack OAuth 2.0 driver.
//
// PHP equivalent: Laravel\Socialite\Two\SlackProvider.
type SlackBuilder struct {
	credentials ProviderCredentials
	asBotUser   bool
	transport   Transport
}

// NewSlack starts configuring a Slack OAuth 2.0 driver.
func NewSlack(creds ProviderCredentials) *SlackBuilder {
	return &SlackBuilder{credentials: creds.Clone()}
}

// AsBotUser requests a bot token using scope instead of user_scope (PHP: asBotUser()).
func (b *SlackBuilder) AsBotUser() *SlackBuilder {
	b.asBotUser = true
	return b
}

// WithTransport attaches a custom Transport.
func (b *SlackBuilder) WithTransport(t Transport) *SlackBuilder {
	b.transport = t
	return b
}

// Build finalizes a runnable Slack OAuth2Provider.
func (b *SlackBuilder) Build() (*OAuth2Provider, error) {
	scopeStyle := ScopeStyleSlackUserScope
	if b.asBotUser {
		scopeStyle = ScopeStyleStandard
	}
	spec := OAuth2Spec{
		Name:           "slack",
		AuthURL:        SlackAuthURL,
		TokenURL:       SlackTokenURL,
		UserURL:        SlackUserURL,
		DefaultScopes:  []string{"identity.basic", "identity.email", "identity.team", "identity.avatar"},
		ScopeSeparator: ",",
		DefaultPKCE:    false,
		ScopeStyle:     scopeStyle,
		RefreshStyle:   RefreshStyleFormCredentials,
		UserMapper:     mapSlackUser,
	}
	return NewOAuth2ProviderWithTransport(b.credentials, spec, b.transport), nil
}

func slackFromConfig(cfg DriverConfig, transport Transport) (*OAuth2Provider, error) {
	creds, err := cfg.Credentials("slack")
	if err != nil {
		return nil, err
	}
	b := NewSlack(creds).WithTransport(transport)
	if v, ok := cfg.OptionBool("as_bot_user"); ok && v {
		b.AsBotUser()
	}
	p, err := b.Build()
	if err != nil {
		return nil, err
	}
	if len(cfg.Scopes) > 0 {
		p = p.Scopes(cfg.Scopes...)
	}
	return p, nil
}

// SlackOpenIDBuilder configures the Slack OpenID Connect driver ("slack-openid").
//
// PHP equivalent: Laravel\Socialite\Two\SlackOpenIdProvider.
type SlackOpenIDBuilder struct {
	credentials ProviderCredentials
	transport   Transport
}

// NewSlackOpenID starts configuring a Slack OpenID Connect driver.
func NewSlackOpenID(creds ProviderCredentials) *SlackOpenIDBuilder {
	return &SlackOpenIDBuilder{credentials: creds.Clone()}
}

// WithTransport attaches a custom Transport.
func (b *SlackOpenIDBuilder) WithTransport(t Transport) *SlackOpenIDBuilder {
	b.transport = t
	return b
}

// Build finalizes a runnable Slack OpenID OAuth2Provider.
func (b *SlackOpenIDBuilder) Build() (*OAuth2Provider, error) {
	spec := OAuth2Spec{
		Name:           "slack-openid",
		AuthURL:        SlackOpenIDAuthURL,
		TokenURL:       SlackOpenIDTokenURL,
		UserURL:        SlackOpenIDUserURL,
		DefaultScopes:  []string{"openid", "email", "profile"},
		ScopeSeparator: " ",
		DefaultPKCE:    true,
		ScopeStyle:     ScopeStyleStandard,
		RefreshStyle:   RefreshStyleFormCredentials,
		UserMapper:     mapSlackOpenIDUser,
	}
	return NewOAuth2ProviderWithTransport(b.credentials, spec, b.transport), nil
}

func slackOpenIDFromConfig(cfg DriverConfig, transport Transport) (*OAuth2Provider, error) {
	creds, err := cfg.Credentials("slack-openid")
	if err != nil {
		return nil, err
	}
	p, err := NewSlackOpenID(creds).WithTransport(transport).Build()
	if err != nil {
		return nil, err
	}
	if len(cfg.Scopes) > 0 {
		p = p.Scopes(cfg.Scopes...)
	}
	return p, nil
}

func mapSlackUser(raw map[string]any) (MappedProfile, error) {
	userObj, ok := raw["user"].(map[string]any)
	if !ok {
		return MappedProfile{}, invalidUserErr("Slack user response missing user")
	}
	id, ok := jsonString(userObj, "id")
	if !ok {
		return MappedProfile{}, invalidUserErr("Slack user missing user.id")
	}
	return MappedProfile{
		ID:            id,
		Name:          jsonOptStr(userObj, "name"),
		Email:         jsonOptStr(userObj, "email"),
		EmailVerified: nil,
		Avatar:        jsonOptStr(userObj, "image_512"),
		Raw:           raw,
	}, nil
}

func mapSlackOpenIDUser(raw map[string]any) (MappedProfile, error) {
	id, ok := jsonString(raw, "sub")
	if !ok {
		return MappedProfile{}, invalidUserErr("Slack OIDC user missing sub")
	}
	email := jsonOptStr(raw, "email")
	var emailVerified *bool
	if email != "" {
		emailVerified = jsonOptBool(raw, "email_verified")
	}
	return MappedProfile{
		ID:            id,
		Name:          jsonOptStr(raw, "name"),
		Email:         email,
		EmailVerified: emailVerified,
		Avatar:        jsonOptStr(raw, "picture"),
		Raw:           raw,
	}, nil
}

// FacebookBuilder configures the Facebook OAuth 2.0 driver.
//
// PHP equivalent: Laravel\Socialite\Two\FacebookProvider.
type FacebookBuilder struct {
	credentials  ProviderCredentials
	graphVersion string
	fields       []string
	popup        bool
	reRequest    bool
	transport    Transport
}

// NewFacebook starts configuring a Facebook OAuth 2.0 driver.
func NewFacebook(creds ProviderCredentials) *FacebookBuilder {
	return &FacebookBuilder{
		credentials:  creds.Clone(),
		graphVersion: DefaultFacebookGraphVersion,
		fields:       DefaultFacebookFields(),
	}
}

// GraphVersion overrides the Graph API version (PHP: usingGraphVersion($version)).
func (b *FacebookBuilder) GraphVersion(version string) *FacebookBuilder {
	b.graphVersion = version
	return b
}

// Fields overrides the user fields requested from /me (PHP: fields($fields)).
func (b *FacebookBuilder) Fields(fields ...string) *FacebookBuilder {
	b.fields = slices.Clone(fields)
	return b
}

// AsPopup displays the login dialog in a popup window (display=popup, PHP: asPopup()).
func (b *FacebookBuilder) AsPopup() *FacebookBuilder {
	b.popup = true
	return b
}

// ReRequest re-requests previously declined permissions (auth_type=rerequest, PHP: reRequest()).
func (b *FacebookBuilder) ReRequest() *FacebookBuilder {
	b.reRequest = true
	return b
}

// WithTransport attaches a custom Transport.
func (b *FacebookBuilder) WithTransport(t Transport) *FacebookBuilder {
	b.transport = t
	return b
}

// Build validates GraphVersion and finalizes a runnable Facebook OAuth2Provider.
func (b *FacebookBuilder) Build() (*OAuth2Provider, error) {
	version, err := ValidatePathSegment(b.graphVersion, "graph_version")
	if err != nil {
		return nil, err
	}
	authURL := "https://www.facebook.com/" + version + "/dialog/oauth"
	tokenURL := "https://graph.facebook.com/" + version + "/oauth/access_token"
	userBase := "https://graph.facebook.com/" + version + "/me"

	var fixed [][2]string
	if b.popup {
		fixed = append(fixed, [2]string{"display", "popup"})
	}
	if b.reRequest {
		fixed = append(fixed, [2]string{"auth_type", "rerequest"})
	}

	fieldsJoined := strings.Join(b.fields, ",")
	spec := OAuth2Spec{
		Name:            "facebook",
		AuthURL:         authURL,
		TokenURL:        tokenURL,
		UserURL:         userBase,
		DefaultScopes:   []string{"email"},
		ScopeSeparator:  ",",
		DefaultPKCE:     false,
		ScopeStyle:      ScopeStyleStandard,
		FixedAuthParams: fixed,
		RefreshStyle:    RefreshStyleFormCredentials,
		UserFetcher: func(ctx context.Context, transport Transport, creds ProviderCredentials, _ []string, token string) (map[string]any, error) {
			params := [][2]string{
				{"access_token", token},
				{"fields", fieldsJoined},
			}
			if secret := creds.ClientSecret(); secret != "" {
				params = append(params, [2]string{"appsecret_proof", HMACSHA256Hex(secret, token)})
			}
			req := NewGetRequest(userBase+"?"+encodeFormBody(params)).
				WithHeader("Accept", "application/json")
			defer req.Clear()
			resp, err := transport.Send(ctx, req)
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
		},
		UserMapper: mapFacebookUser,
	}
	return NewOAuth2ProviderWithTransport(b.credentials, spec, b.transport), nil
}

func facebookFromConfig(cfg DriverConfig, transport Transport) (*OAuth2Provider, error) {
	creds, err := cfg.Credentials("facebook")
	if err != nil {
		return nil, err
	}
	b := NewFacebook(creds).WithTransport(transport)
	if v, ok := cfg.Option("graph_version"); ok {
		b.GraphVersion(v)
	}
	if v, ok := cfg.OptionBool("as_popup"); ok && v {
		b.AsPopup()
	}
	if v, ok := cfg.OptionBool("re_request"); ok && v {
		b.ReRequest()
	}
	p, err := b.Build()
	if err != nil {
		return nil, err
	}
	if len(cfg.Scopes) > 0 {
		p = p.Scopes(cfg.Scopes...)
	}
	return p, nil
}

func mapFacebookUser(raw map[string]any) (MappedProfile, error) {
	id, ok := jsonString(raw, "id")
	if !ok {
		return MappedProfile{}, invalidUserErr("Facebook user missing id")
	}
	avatar := ""
	if pic, ok := raw["picture"].(map[string]any); ok {
		if data, ok := pic["data"].(map[string]any); ok {
			avatar = jsonOptStr(data, "url")
		}
	}
	return MappedProfile{
		ID:            id,
		Name:          jsonOptStr(raw, "name"),
		Email:         jsonOptStr(raw, "email"),
		EmailVerified: nil,
		Avatar:        avatar,
		Raw:           raw,
	}, nil
}
