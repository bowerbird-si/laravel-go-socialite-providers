package socialiteproviders

import (
	"context"
	"strings"
)

// Default endpoints and settings for Twitch, Discord, and Twitter (OAuth 1.0a).
const (
	// TwitchAuthURL is Twitch's OAuth 2.0 authorization endpoint.
	TwitchAuthURL = "https://id.twitch.tv/oauth2/authorize"
	// TwitchTokenURL is Twitch's OAuth 2.0 token endpoint.
	TwitchTokenURL = "https://id.twitch.tv/oauth2/token"
	// TwitchUserURL is Twitch's Helix users endpoint.
	TwitchUserURL = "https://api.twitch.tv/helix/users"

	// DiscordAuthURL is Discord's OAuth 2.0 authorization endpoint.
	DiscordAuthURL = "https://discord.com/api/oauth2/authorize"
	// DiscordTokenURL is Discord's OAuth 2.0 token endpoint.
	DiscordTokenURL = "https://discord.com/api/oauth2/token"
	// DiscordUserURL is Discord's current user endpoint.
	DiscordUserURL = "https://discord.com/api/users/@me"
	// DefaultDiscordAvatarExtension matches socialiteproviders/discord 4.2.0.
	DefaultDiscordAvatarExtension = "jpg"

	// TwitterRequestTokenURL is Twitter's OAuth 1.0a temporary credentials endpoint.
	TwitterRequestTokenURL = "https://api.twitter.com/oauth/request_token"
	// TwitterAuthorizeURL is Twitter's OAuth 1.0a user authorization endpoint.
	TwitterAuthorizeURL = "https://api.twitter.com/oauth/authenticate"
	// TwitterAccessTokenURL is Twitter's OAuth 1.0a access token endpoint.
	TwitterAccessTokenURL = "https://api.twitter.com/oauth/access_token"
	// TwitterUserDetailsURL is Twitter's v1.1 account verification endpoint.
	TwitterUserDetailsURL = "https://api.twitter.com/1.1/account/verify_credentials.json?include_email=true"
)

// TwitchBuilder configures the Twitch OAuth 2.0 driver.
//
// PHP equivalent: SocialiteProviders\Twitch\Provider.
type TwitchBuilder struct {
	credentials ProviderCredentials
	transport   Transport
}

// NewTwitch starts configuring a Twitch OAuth 2.0 driver.
func NewTwitch(creds ProviderCredentials) *TwitchBuilder {
	return &TwitchBuilder{credentials: creds.Clone()}
}

// WithTransport attaches a custom Transport.
func (b *TwitchBuilder) WithTransport(t Transport) *TwitchBuilder {
	b.transport = t
	return b
}

// Build finalizes a runnable Twitch OAuth2Provider.
func (b *TwitchBuilder) Build() (*OAuth2Provider, error) {
	spec := OAuth2Spec{
		Name:           "twitch",
		AuthURL:        TwitchAuthURL,
		TokenURL:       TwitchTokenURL,
		UserURL:        TwitchUserURL,
		DefaultScopes:  []string{"user:read:email"},
		ScopeSeparator: " ",
		DefaultPKCE:    false,
		ScopeStyle:     ScopeStyleStandard,
		RefreshStyle:   RefreshStyleFormCredentials,
		UserFetcher: func(ctx context.Context, transport Transport, creds ProviderCredentials, _ []string, token string) (map[string]any, error) {
			req := NewGetRequest(TwitchUserURL).
				WithHeader("Accept", "application/json").
				WithHeader("Authorization", "Bearer "+token).
				WithHeader("Client-Id", creds.ClientID())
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
		UserMapper: mapTwitchUser,
	}
	return NewOAuth2ProviderWithTransport(b.credentials, spec, b.transport), nil
}

func twitchFromConfig(cfg DriverConfig, transport Transport) (*OAuth2Provider, error) {
	creds, err := cfg.Credentials("twitch")
	if err != nil {
		return nil, err
	}
	p, err := NewTwitch(creds).WithTransport(transport).Build()
	if err != nil {
		return nil, err
	}
	if len(cfg.Scopes) > 0 {
		p = p.Scopes(cfg.Scopes...)
	}
	return p, nil
}

func mapTwitchUser(raw map[string]any) (MappedProfile, error) {
	arr, ok := raw["data"].([]any)
	if !ok || len(arr) == 0 {
		return MappedProfile{}, invalidUserErr("Twitch response missing data[0] object")
	}
	first, ok := arr[0].(map[string]any)
	if !ok {
		return MappedProfile{}, invalidUserErr("Twitch response missing data[0] object")
	}
	id, ok := jsonString(first, "id")
	if !ok {
		return MappedProfile{}, invalidUserErr("Twitch user missing id")
	}
	displayName := jsonOptStr(first, "display_name")
	return MappedProfile{
		ID:            id,
		Nickname:      displayName,
		Name:          displayName,
		Email:         jsonOptStr(first, "email"),
		EmailVerified: nil,
		Avatar:        jsonOptStr(first, "profile_image_url"),
		Raw:           first,
	}, nil
}

// DiscordBuilder configures the Discord OAuth 2.0 driver.
//
// PHP equivalent: SocialiteProviders\Discord\Provider.
type DiscordBuilder struct {
	credentials            ProviderCredentials
	consent                bool
	allowGIFAvatars        bool
	avatarDefaultExtension string
	transport              Transport
}

// NewDiscord starts configuring a Discord OAuth 2.0 driver.
func NewDiscord(creds ProviderCredentials) *DiscordBuilder {
	return &DiscordBuilder{
		credentials:            creds.Clone(),
		allowGIFAvatars:        true,
		avatarDefaultExtension: DefaultDiscordAvatarExtension,
	}
}

// WithConsent omits prompt=none so Discord always prompts for consent (PHP: withConsent()).
func (b *DiscordBuilder) WithConsent() *DiscordBuilder {
	b.consent = true
	return b
}

// AllowGIFAvatars enables or disables .gif URLs for animated (a_*) avatars.
// Unlike PHP's empty(false) fallback, setting false disables .gif avatars as configured.
func (b *DiscordBuilder) AllowGIFAvatars(allow bool) *DiscordBuilder {
	b.allowGIFAvatars = allow
	return b
}

// AvatarDefaultExtension sets the default static avatar extension (defaults to "jpg").
func (b *DiscordBuilder) AvatarDefaultExtension(ext string) *DiscordBuilder {
	b.avatarDefaultExtension = ext
	return b
}

// WithTransport attaches a custom Transport.
func (b *DiscordBuilder) WithTransport(t Transport) *DiscordBuilder {
	b.transport = t
	return b
}

// Build validates AvatarDefaultExtension and finalizes a runnable Discord OAuth2Provider.
func (b *DiscordBuilder) Build() (*OAuth2Provider, error) {
	defaultExt, err := validateExtension(b.avatarDefaultExtension, "avatar_default_extension")
	if err != nil {
		return nil, err
	}
	allowGIF := b.allowGIFAvatars

	var fixed [][2]string
	if !b.consent {
		fixed = append(fixed, [2]string{"prompt", "none"})
	}

	spec := OAuth2Spec{
		Name:            "discord",
		AuthURL:         DiscordAuthURL,
		TokenURL:        DiscordTokenURL,
		UserURL:         DiscordUserURL,
		DefaultScopes:   []string{"identify", "email"},
		ScopeSeparator:  " ",
		DefaultPKCE:     true,
		ScopeStyle:      ScopeStyleStandard,
		FixedAuthParams: fixed,
		RefreshStyle:    RefreshStyleFormCredentials,
		UserMapper: func(raw map[string]any) (MappedProfile, error) {
			return mapDiscordUser(raw, allowGIF, defaultExt)
		},
	}
	return NewOAuth2ProviderWithTransport(b.credentials, spec, b.transport), nil
}

func discordFromConfig(cfg DriverConfig, transport Transport) (*OAuth2Provider, error) {
	creds, err := cfg.Credentials("discord")
	if err != nil {
		return nil, err
	}
	b := NewDiscord(creds).WithTransport(transport)
	if v, ok := cfg.OptionBool("with_consent"); ok && v {
		b.WithConsent()
	}
	if v, ok := cfg.OptionBool("allow_gif_avatars"); ok {
		b.AllowGIFAvatars(v)
	}
	if ext, ok := cfg.Option("avatar_default_extension"); ok {
		b.AvatarDefaultExtension(ext)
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

func mapDiscordUser(raw map[string]any, allowGIFAvatars bool, defaultExt string) (MappedProfile, error) {
	id, ok := jsonString(raw, "id")
	if !ok {
		return MappedProfile{}, invalidUserErr("Discord user missing id")
	}
	username := jsonOptStr(raw, "username")
	discriminator := jsonOptStr(raw, "discriminator")
	nickname := username
	if username != "" && discriminator != "" && discriminator != "0" {
		nickname = username + "#" + discriminator
	}
	email := jsonOptStr(raw, "email")
	var emailVerified *bool
	if email != "" {
		emailVerified = jsonOptBool(raw, "verified")
	}
	avatar, err := formatDiscordAvatar(id, jsonOptStr(raw, "avatar"), allowGIFAvatars, defaultExt)
	if err != nil {
		return MappedProfile{}, err
	}
	return MappedProfile{
		ID:            id,
		Nickname:      nickname,
		Name:          username,
		Email:         email,
		EmailVerified: emailVerified,
		Avatar:        avatar,
		Raw:           raw,
	}, nil
}

func formatDiscordAvatar(id, avatarHash string, allowGIFAvatars bool, defaultExt string) (string, error) {
	if avatarHash == "" {
		return "", nil
	}
	safeID, err := ValidatePathSegment(id, "discord.id")
	if err != nil {
		return "", err
	}
	safeHash, err := ValidatePathSegment(avatarHash, "discord.avatar")
	if err != nil {
		return "", err
	}
	idx := strings.Index(safeHash, "a_")
	isGIF := idx >= 0 && len(safeHash) > idx+2
	ext := defaultExt
	if allowGIFAvatars && isGIF {
		ext = "gif"
	}
	return "https://cdn.discordapp.com/avatars/" + safeID + "/" + safeHash + "." + ext, nil
}

// TwitterBuilder configures the Twitter OAuth 1.0a driver (RFC 5849).
//
// PHP equivalent: Laravel\Socialite\One\TwitterProvider backed by
// League\OAuth1\Client\Server\Twitter.
type TwitterBuilder struct {
	credentials ProviderCredentials
	scope       string
	transport   Transport
}

// NewTwitter starts configuring a Twitter OAuth 1.0a driver.
func NewTwitter(creds ProviderCredentials) *TwitterBuilder {
	return &TwitterBuilder{credentials: creds.Clone()}
}

// Scope sets Twitter's x_auth_access_type ("read" or "write", PHP: scope($scope)).
func (b *TwitterBuilder) Scope(scope string) *TwitterBuilder {
	if scope != "" {
		b.scope = scope
	}
	return b
}

// WithTransport attaches a custom Transport.
func (b *TwitterBuilder) WithTransport(t Transport) *TwitterBuilder {
	b.transport = t
	return b
}

// Build finalizes a runnable Twitter OAuth1Provider.
func (b *TwitterBuilder) Build() (*OAuth1Provider, error) {
	requestTokenURL := TwitterRequestTokenURL
	if b.scope != "" {
		requestTokenURL = requestTokenURL + "?" + encodeFormBody([][2]string{{"x_auth_access_type", b.scope}})
	}
	spec := OAuth1Spec{
		Name:            "twitter",
		RequestTokenURL: requestTokenURL,
		AuthorizeURL:    TwitterAuthorizeURL,
		AccessTokenURL:  TwitterAccessTokenURL,
		UserDetailsURL:  TwitterUserDetailsURL,
		UserMapper:      mapTwitterUser,
	}
	return NewOAuth1ProviderWithTransport(b.credentials, spec, b.transport), nil
}

func twitterFromConfig(cfg DriverConfig, transport Transport) (*OAuth1Provider, error) {
	creds, err := cfg.Credentials("twitter")
	if err != nil {
		return nil, err
	}
	b := NewTwitter(creds).WithTransport(transport)
	if scope, ok := cfg.Option("scope"); ok {
		b.Scope(scope)
	}
	return b.Build()
}

func mapTwitterUser(raw map[string]any) (MappedProfile, error) {
	id := jsonOptStr(raw, "id_str")
	if id == "" {
		var ok bool
		id, ok = jsonString(raw, "id")
		if !ok {
			return MappedProfile{}, invalidUserErr("Twitter user missing id_str and id")
		}
	}
	avatar := firstNonEmpty(
		jsonOptStr(raw, "profile_image_url"),
		jsonOptStr(raw, "profile_image_url_https"),
	)
	return MappedProfile{
		ID:            id,
		Nickname:      jsonOptStr(raw, "screen_name"),
		Name:          jsonOptStr(raw, "name"),
		Email:         jsonOptStr(raw, "email"),
		EmailVerified: nil,
		Avatar:        avatar,
		Raw:           raw,
	}, nil
}
