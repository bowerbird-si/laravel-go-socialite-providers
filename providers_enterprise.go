package socialiteproviders

import "strings"

// Default settings for Azure and GitLab drivers.
const (
	// DefaultAzureTenant is the default Microsoft Entra ID tenant segment.
	DefaultAzureTenant = "common"
	// DefaultAzureGraphURL is the default Microsoft Graph userinfo endpoint.
	DefaultAzureGraphURL = "https://graph.microsoft.com/v1.0/me"
	// DefaultGitLabInstanceURI is the default GitLab instance base URI.
	DefaultGitLabInstanceURI = "https://gitlab.com/"
)

// AzureBuilder configures the Microsoft Azure / Entra ID OAuth 2.0 driver.
//
// PHP equivalent: SocialiteProviders\Azure\Provider.
type AzureBuilder struct {
	credentials       ProviderCredentials
	tenant            string
	graphURL          string
	allowHTTPGraphURL bool
	transport         Transport
}

// NewAzure starts configuring a Microsoft Azure / Entra ID OAuth 2.0 driver.
func NewAzure(creds ProviderCredentials) *AzureBuilder {
	return &AzureBuilder{
		credentials: creds.Clone(),
		tenant:      DefaultAzureTenant,
		graphURL:    DefaultAzureGraphURL,
	}
}

// Tenant sets the Azure tenant ID or domain (AZURE_TENANT).
func (b *AzureBuilder) Tenant(tenant string) *AzureBuilder {
	b.tenant = tenant
	return b
}

// GraphURL overrides the Microsoft Graph userinfo endpoint.
func (b *AzureBuilder) GraphURL(rawURL string) *AzureBuilder {
	b.graphURL = rawURL
	return b
}

// AllowInsecureHTTPForTesting permits http:// for GraphURL in local tests only.
func (b *AzureBuilder) AllowInsecureHTTPForTesting(allow bool) *AzureBuilder {
	b.allowHTTPGraphURL = allow
	return b
}

// WithTransport attaches a custom Transport.
func (b *AzureBuilder) WithTransport(t Transport) *AzureBuilder {
	b.transport = t
	return b
}

// LogoutURL computes the Microsoft Entra ID logout URL for the configured tenant.
//
// PHP equivalent: SocialiteProviders\Azure\Provider::getLogoutUrl(?string $redirectUri).
func (b *AzureBuilder) LogoutURL(postLogoutRedirectURI string) (string, error) {
	tenant, err := ValidatePathSegment(b.tenant, "tenant")
	if err != nil {
		return "", err
	}
	base := "https://login.microsoftonline.com/" + tenant + "/oauth2/logout"
	if postLogoutRedirectURI == "" {
		return base, nil
	}
	if _, err := ValidateRedirectURI(postLogoutRedirectURI); err != nil {
		return "", err
	}
	return base + "?" + encodeFormBody([][2]string{{"post_logout_redirect_uri", postLogoutRedirectURI}}), nil
}

// Build validates Tenant and GraphURL and finalizes a runnable Azure OAuth2Provider.
func (b *AzureBuilder) Build() (*OAuth2Provider, error) {
	tenant, err := ValidatePathSegment(b.tenant, "tenant")
	if err != nil {
		return nil, err
	}
	graphURL, err := ValidateBaseURL(b.graphURL, "graph_url", b.allowHTTPGraphURL)
	if err != nil {
		return nil, err
	}
	base := "https://login.microsoftonline.com/" + tenant
	spec := OAuth2Spec{
		Name:           "azure",
		AuthURL:        base + "/oauth2/v2.0/authorize",
		TokenURL:       base + "/oauth2/v2.0/token",
		UserURL:        graphURL.String(),
		DefaultScopes:  []string{"User.Read"},
		ScopeSeparator: " ",
		DefaultPKCE:    true,
		ScopeStyle:     ScopeStyleStandard,
		RefreshStyle:   RefreshStyleFormCredentials,
		UserMapper:     mapAzureUser,
	}
	return NewOAuth2ProviderWithTransport(b.credentials, spec, b.transport), nil
}

func azureFromConfig(cfg DriverConfig, transport Transport) (*OAuth2Provider, error) {
	creds, err := cfg.Credentials("azure")
	if err != nil {
		return nil, err
	}
	b := NewAzure(creds).WithTransport(transport)
	if tenant, ok := cfg.Option("tenant"); ok {
		b.Tenant(tenant)
	}
	if graphURL, ok := cfg.Option("graph_url"); ok {
		b.GraphURL(graphURL)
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

func mapAzureUser(raw map[string]any) (MappedProfile, error) {
	id, ok := jsonString(raw, "id")
	if !ok {
		return MappedProfile{}, invalidUserErr("Azure user missing id")
	}
	// PHP parity: email maps from userPrincipalName only (mail stays in Raw).
	// Tenant administrators control userPrincipalName, so EmailVerified is always nil.
	return MappedProfile{
		ID:            id,
		Name:          jsonOptStr(raw, "displayName"),
		Email:         jsonOptStr(raw, "userPrincipalName"),
		EmailVerified: nil,
		Raw:           raw,
	}, nil
}

// OktaBuilder configures the Okta OAuth 2.0 / OIDC driver.
//
// PHP equivalent: SocialiteProviders\Okta\Provider.
type OktaBuilder struct {
	credentials  ProviderCredentials
	baseURL      string
	authServerID string
	allowHTTP    bool
	transport    Transport
}

// NewOkta starts configuring an Okta driver with the required tenant baseURL (OKTA_BASE_URL).
func NewOkta(creds ProviderCredentials, baseURL string) *OktaBuilder {
	return &OktaBuilder{
		credentials: creds.Clone(),
		baseURL:     baseURL,
	}
}

// AuthServerID sets a custom Okta Authorization Server ID (for example, "default").
func (b *OktaBuilder) AuthServerID(id string) *OktaBuilder {
	if id != "" {
		b.authServerID = id
	}
	return b
}

// AllowInsecureHTTPForTesting permits http:// for baseURL in local tests only.
func (b *OktaBuilder) AllowInsecureHTTPForTesting(allow bool) *OktaBuilder {
	b.allowHTTP = allow
	return b
}

// WithTransport attaches a custom Transport.
func (b *OktaBuilder) WithTransport(t Transport) *OktaBuilder {
	b.transport = t
	return b
}

func (b *OktaBuilder) serverURL() (string, error) {
	parsed, err := ValidateBaseURL(b.baseURL, "base_url", b.allowHTTP)
	if err != nil {
		return "", err
	}
	base := strings.TrimRight(parsed.String(), "/")
	if b.authServerID != "" {
		seg, err := ValidatePathSegment(b.authServerID, "auth_server_id")
		if err != nil {
			return "", err
		}
		return base + "/oauth2/" + seg + "/", nil
	}
	return base + "/oauth2/", nil
}

// LogoutURL builds the Okta RP-initiated logout URL.
//
// PHP equivalent: SocialiteProviders\Okta\Provider::getLogoutUrl().
func (b *OktaBuilder) LogoutURL(idToken, postLogoutRedirectURI, state string) (string, error) {
	server, err := b.serverURL()
	if err != nil {
		return "", err
	}
	params := [][2]string{{"id_token_hint", idToken}}
	if postLogoutRedirectURI != "" {
		if _, err := ValidateRedirectURI(postLogoutRedirectURI); err != nil {
			return "", err
		}
		params = append(params, [2]string{"post_logout_redirect_uri", postLogoutRedirectURI})
	}
	if state != "" {
		params = append(params, [2]string{"state", state})
	}
	return server + "v1/logout?" + encodeFormBody(params), nil
}

// Build validates baseURL and authServerID and finalizes a runnable Okta OAuth2Provider.
func (b *OktaBuilder) Build() (*OAuth2Provider, error) {
	server, err := b.serverURL()
	if err != nil {
		return nil, err
	}
	spec := OAuth2Spec{
		Name:           "okta",
		AuthURL:        server + "v1/authorize",
		TokenURL:       server + "v1/token",
		UserURL:        server + "v1/userinfo",
		DefaultScopes:  []string{"openid", "profile", "email"},
		ScopeSeparator: " ",
		DefaultPKCE:    true,
		ScopeStyle:     ScopeStyleStandard,
		RefreshStyle:   RefreshStyleBasicAuthWithScopes,
		UserMapper:     mapOktaUser,
	}
	return NewOAuth2ProviderWithTransport(b.credentials, spec, b.transport), nil
}

func oktaFromConfig(cfg DriverConfig, transport Transport) (*OAuth2Provider, error) {
	creds, err := cfg.Credentials("okta")
	if err != nil {
		return nil, err
	}
	baseURL, ok := cfg.Option("base_url")
	if !ok {
		return nil, invalidConfigErr("okta", "missing required base_url configuration option")
	}
	b := NewOkta(creds, baseURL).WithTransport(transport)
	if authID, ok := cfg.Option("auth_server_id"); ok {
		b.AuthServerID(authID)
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

func mapOktaUser(raw map[string]any) (MappedProfile, error) {
	id, ok := jsonString(raw, "sub")
	if !ok {
		return MappedProfile{}, invalidUserErr("Okta user missing sub")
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
		Raw:           raw,
	}, nil
}

// GitLabBuilder configures the GitLab OAuth 2.0 driver (cloud or self-hosted).
//
// PHP equivalent: SocialiteProviders\GitLab\Provider.
type GitLabBuilder struct {
	credentials ProviderCredentials
	instanceURI string
	allowHTTP   bool
	transport   Transport
}

// NewGitLab starts configuring a GitLab OAuth 2.0 driver (defaults to https://gitlab.com/).
func NewGitLab(creds ProviderCredentials) *GitLabBuilder {
	return &GitLabBuilder{
		credentials: creds.Clone(),
		instanceURI: DefaultGitLabInstanceURI,
	}
}

// InstanceURI sets a self-hosted GitLab instance base URI (GITLAB_BASE_URI).
func (b *GitLabBuilder) InstanceURI(uri string) *GitLabBuilder {
	b.instanceURI = uri
	return b
}

// AllowInsecureHTTPForTesting permits http:// for InstanceURI in local tests only.
func (b *GitLabBuilder) AllowInsecureHTTPForTesting(allow bool) *GitLabBuilder {
	b.allowHTTP = allow
	return b
}

// WithTransport attaches a custom Transport.
func (b *GitLabBuilder) WithTransport(t Transport) *GitLabBuilder {
	b.transport = t
	return b
}

// Build validates InstanceURI and finalizes a runnable GitLab OAuth2Provider.
func (b *GitLabBuilder) Build() (*OAuth2Provider, error) {
	parsed, err := ValidateBaseURL(b.instanceURI, "instance_uri", b.allowHTTP)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(parsed.String(), "/") + "/"
	spec := OAuth2Spec{
		Name:           "gitlab",
		AuthURL:        base + "oauth/authorize",
		TokenURL:       base + "oauth/token",
		UserURL:        base + "api/v4/user",
		DefaultScopes:  []string{"read_user"},
		ScopeSeparator: " ",
		DefaultPKCE:    true,
		ScopeStyle:     ScopeStyleStandard,
		RefreshStyle:   RefreshStyleFormCredentials,
		UserMapper:     mapGitLabUser,
	}
	return NewOAuth2ProviderWithTransport(b.credentials, spec, b.transport), nil
}

func gitlabFromConfig(cfg DriverConfig, transport Transport) (*OAuth2Provider, error) {
	creds, err := cfg.Credentials("gitlab")
	if err != nil {
		return nil, err
	}
	b := NewGitLab(creds).WithTransport(transport)
	if uri, ok := cfg.Option("instance_uri"); ok {
		b.InstanceURI(uri)
	} else if host, ok := cfg.Option("host"); ok {
		b.InstanceURI(host)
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

func mapGitLabUser(raw map[string]any) (MappedProfile, error) {
	id, ok := jsonString(raw, "id")
	if !ok {
		return MappedProfile{}, invalidUserErr("GitLab user missing id")
	}
	return MappedProfile{
		ID:            id,
		Nickname:      jsonOptStr(raw, "username"),
		Name:          jsonOptStr(raw, "name"),
		Email:         jsonOptStr(raw, "email"),
		EmailVerified: nil,
		Avatar:        jsonOptStr(raw, "avatar_url"),
		Raw:           raw,
	}, nil
}
