package socialiteproviders

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxOAuth1FormFields = 64

// PercentEncode implements RFC 5849 Section 3.6 percent-encoding.
//
// Leaves RFC 3986 unreserved bytes (A-Z, a-z, 0-9, '-', '.', '_', '~') untouched
// and encodes every other byte as uppercase %XX.
func PercentEncode(input string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(input))
	for i := 0; i < len(input); i++ {
		c := input[i]
		if isASCIIAlnum(c) || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

// HMACSHA1Sign computes the RFC 5849 HMAC-SHA1 signature for an HTTP request.
//
// Excludes oauth_signature from both URI query parameters and explicit params.
// PHP equivalent: League\OAuth1\Client\Signature\HmacSha1Signature::sign().
func HMACSHA1Sign(method, rawURI string, params [][2]string, consumerSecret, tokenSecret string) (string, error) {
	baseString, err := oauth1SignatureBaseString(method, rawURI, params)
	if err != nil {
		return "", err
	}

	encConsumer := PercentEncode(consumerSecret)
	encToken := PercentEncode(tokenSecret)
	keyBuf := make([]byte, 0, len(encConsumer)+1+len(encToken))
	keyBuf = append(keyBuf, encConsumer...)
	keyBuf = append(keyBuf, '&')
	keyBuf = append(keyBuf, encToken...)
	defer clear(keyBuf)

	mac := hmac.New(sha1.New, keyBuf)
	_, _ = mac.Write([]byte(baseString))
	sum := mac.Sum(nil)
	defer clear(sum)
	return base64.StdEncoding.EncodeToString(sum), nil
}

func oauth1SignatureBaseString(method, rawURI string, params [][2]string) (string, error) {
	parsed, err := url.Parse(rawURI)
	if err != nil {
		return "", invalidURLErr("oauth1_uri", "malformed URI")
	}
	host := parsed.Hostname()
	if host == "" {
		return "", invalidURLErr("oauth1_uri", "URI must contain a host")
	}

	scheme := strings.ToLower(parsed.Scheme)
	hostLower := strings.ToLower(host)
	// Preserve IPv6 bracket formatting if needed.
	if strings.ContainsRune(hostLower, ':') {
		hostLower = "[" + hostLower + "]"
	}
	portPart := ""
	if port := parsed.Port(); port != "" {
		if !((scheme == "http" && port == "80") || (scheme == "https" && port == "443")) {
			portPart = ":" + port
		}
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	baseURI := scheme + "://" + hostLower + portPart + path

	encodedPairs := make([][2]string, 0, len(params)+4)
	if parsed.RawQuery != "" {
		for _, pair := range strings.Split(parsed.RawQuery, "&") {
			if pair == "" {
				continue
			}
			rawK, rawV, _ := strings.Cut(pair, "=")
			k, err := url.QueryUnescape(rawK)
			if err != nil {
				return "", invalidURLErr("oauth1_uri", "malformed query encoding")
			}
			v, err := url.QueryUnescape(rawV)
			if err != nil {
				return "", invalidURLErr("oauth1_uri", "malformed query encoding")
			}
			if k == "oauth_signature" {
				continue
			}
			encodedPairs = append(encodedPairs, [2]string{PercentEncode(k), PercentEncode(v)})
		}
	}

	for _, kv := range params {
		if kv[0] == "oauth_signature" {
			continue
		}
		encodedPairs = append(encodedPairs, [2]string{PercentEncode(kv[0]), PercentEncode(kv[1])})
	}

	slices.SortFunc(encodedPairs, func(a, b [2]string) int {
		if c := cmp.Compare(a[0], b[0]); c != 0 {
			return c
		}
		return cmp.Compare(a[1], b[1])
	})

	var norm strings.Builder
	for i, kv := range encodedPairs {
		if i > 0 {
			norm.WriteByte('&')
		}
		norm.WriteString(kv[0])
		norm.WriteByte('=')
		norm.WriteString(kv[1])
	}

	return strings.ToUpper(method) + "&" + PercentEncode(baseURI) + "&" + PercentEncode(norm.String()), nil
}

// BuildAuthorizationHeader formats an RFC 5849 Section 3.5.1 "OAuth ..." Authorization header value.
func BuildAuthorizationHeader(oauthParams [][2]string) string {
	sorted := slices.Clone(oauthParams)
	slices.SortFunc(sorted, func(a, b [2]string) int {
		return cmp.Compare(a[0], b[0])
	})
	var b strings.Builder
	b.WriteString("OAuth ")
	for i, kv := range sorted {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(PercentEncode(kv[0]))
		b.WriteString(`="`)
		b.WriteString(PercentEncode(kv[1]))
		b.WriteByte('"')
	}
	return b.String()
}

// OAuth1Spec describes an OAuth 1.0a provider's endpoints and profile mapper.
type OAuth1Spec struct {
	// Name is the canonical driver name (for example, "twitter").
	Name string
	// RequestTokenURL is the temporary credentials endpoint URL.
	RequestTokenURL string
	// AuthorizeURL is the user authorization redirect endpoint URL.
	AuthorizeURL string
	// AccessTokenURL is the access token exchange endpoint URL.
	AccessTokenURL string
	// UserDetailsURL is the authenticated user profile endpoint URL.
	UserDetailsURL string
	// UserMapper maps raw user JSON to MappedProfile.
	UserMapper UserMapper
}

// OAuth1Provider implements three-legged OAuth 1.0a (RFC 5849 HMAC-SHA1).
//
// PHP equivalent: Laravel\Socialite\One\AbstractProvider backed by
// League\OAuth1\Client\Server\Server.
type OAuth1Provider struct {
	credentials ProviderCredentials
	spec        OAuth1Spec
	transport   Transport
}

// NewOAuth1Provider constructs an OAuth1Provider with the hardened default HTTPTransport.
func NewOAuth1Provider(creds ProviderCredentials, spec OAuth1Spec) *OAuth1Provider {
	return NewOAuth1ProviderWithTransport(creds, spec, defaultTransport())
}

// NewOAuth1ProviderWithTransport constructs an OAuth1Provider with an explicit Transport.
func NewOAuth1ProviderWithTransport(creds ProviderCredentials, spec OAuth1Spec, transport Transport) *OAuth1Provider {
	if transport == nil {
		transport = defaultTransport()
	}
	if spec.UserMapper == nil {
		spec.UserMapper = defaultOIDCUserMapper
	}
	return &OAuth1Provider{
		credentials: creds.Clone(),
		spec:        spec,
		transport:   transport,
	}
}

// WithTransport returns a clone using transport.
func (p *OAuth1Provider) WithTransport(transport Transport) *OAuth1Provider {
	out := &OAuth1Provider{
		credentials: p.credentials.Clone(),
		spec:        p.spec,
		transport:   p.transport,
	}
	if transport != nil {
		out.transport = transport
	}
	return out
}

// String returns a redacted representation of p with endpoint userinfo/query stripped.
func (p OAuth1Provider) String() string {
	return fmt.Sprintf("OAuth1Provider{Name:%q, Credentials:%s, RequestTokenURL:%q, AuthorizeURL:%q, AccessTokenURL:%q, UserDetailsURL:%q}",
		p.spec.Name, p.credentials.String(),
		redactURLForDiag(p.spec.RequestTokenURL), redactURLForDiag(p.spec.AuthorizeURL),
		redactURLForDiag(p.spec.AccessTokenURL), redactURLForDiag(p.spec.UserDetailsURL))
}

// GoString returns a redacted representation of p.
func (p OAuth1Provider) GoString() string { return p.String() }

// Format writes the redacted representation for every format verb.
func (p OAuth1Provider) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, p.String()) }

// LogValue returns a redacted slog representation of p.
func (p OAuth1Provider) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", p.spec.Name),
		slog.Any("credentials", p.credentials),
		slog.String("request_token_url", redactURLForDiag(p.spec.RequestTokenURL)),
		slog.String("authorize_url", redactURLForDiag(p.spec.AuthorizeURL)),
		slog.String("access_token_url", redactURLForDiag(p.spec.AccessTokenURL)),
		slog.String("user_details_url", redactURLForDiag(p.spec.UserDetailsURL)),
	)
}

// MarshalJSON encodes only redacted provider metadata.
func (p OAuth1Provider) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Name            string              `json:"name"`
		Credentials     ProviderCredentials `json:"credentials"`
		RequestTokenURL string              `json:"request_token_url"`
		AuthorizeURL    string              `json:"authorize_url"`
		AccessTokenURL  string              `json:"access_token_url"`
		UserDetailsURL  string              `json:"user_details_url"`
	}{
		Name:            p.spec.Name,
		Credentials:     p.credentials,
		RequestTokenURL: redactURLForDiag(p.spec.RequestTokenURL),
		AuthorizeURL:    redactURLForDiag(p.spec.AuthorizeURL),
		AccessTokenURL:  redactURLForDiag(p.spec.AccessTokenURL),
		UserDetailsURL:  redactURLForDiag(p.spec.UserDetailsURL),
	})
}

// Name returns the canonical driver name.
func (p *OAuth1Provider) Name() string { return p.spec.Name }

// RequestTokenURL returns the request token endpoint URL.
func (p *OAuth1Provider) RequestTokenURL() string { return p.spec.RequestTokenURL }

// AccessTokenURL returns the access token endpoint URL.
func (p *OAuth1Provider) AccessTokenURL() string { return p.spec.AccessTokenURL }

// UserDetailsURL returns the user details endpoint URL.
func (p *OAuth1Provider) UserDetailsURL() string { return p.spec.UserDetailsURL }

func (p *OAuth1Provider) validateAuthorizeURL() (*url.URL, error) {
	parsed, err := ValidateRequestURL(p.spec.AuthorizeURL, "authorize_url", transportAllowsInsecureHTTP(p.transport))
	if err != nil {
		return nil, err
	}
	if parsed.RawQuery != "" {
		if strings.ContainsRune(parsed.RawQuery, ';') {
			return nil, invalidURLErr("authorize_url", "authorize URL query must not contain unescaped semicolons")
		}
		for _, pair := range strings.Split(parsed.RawQuery, "&") {
			if pair == "" {
				continue
			}
			rawKey, _, _ := strings.Cut(pair, "=")
			key, err := url.QueryUnescape(rawKey)
			if err != nil {
				return nil, invalidURLErr("authorize_url", "authorize URL contains malformed query parameter")
			}
			if strings.EqualFold(key, "oauth_token") || CheckNotReservedParam(key) != nil {
				return nil, invalidURLErr("authorize_url", "authorize URL query contains reserved or invalid parameter")
			}
		}
	}
	return parsed, nil
}

// AuthorizationURL validates the configured AuthorizeURL (HTTPS-only by default,
// no userinfo or fragment) and builds the user-facing authorization redirect URL
// for oauthToken.
//
// PHP equivalent: League\OAuth1\Client\Server\Server::getAuthorizationUrl().
func (p *OAuth1Provider) AuthorizationURL(oauthToken string) (string, error) {
	parsed, err := p.validateAuthorizeURL()
	if err != nil {
		return "", err
	}
	baseURL := parsed.String()
	sep := "?"
	if strings.ContainsRune(baseURL, '?') {
		sep = "&"
	}
	return baseURL + sep + encodeFormBody([][2]string{{"oauth_token", oauthToken}}), nil
}

// RequestToken executes Step 1 of OAuth 1.0a: obtains a temporary request token
// and builds the redirect URL. Requires oauth_callback_confirmed=true per RFC 5849 Section 2.1.
//
// PHP equivalent: Laravel\Socialite\One\AbstractProvider::redirect().
func (p *OAuth1Provider) RequestToken(ctx context.Context) (OAuth1Authorization, error) {
	if _, err := p.validateAuthorizeURL(); err != nil {
		return OAuth1Authorization{}, err
	}
	nonce, err := randomHex(16)
	if err != nil {
		return OAuth1Authorization{}, err
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)

	oauthParams := [][2]string{
		{"oauth_callback", p.credentials.RedirectURI()},
		{"oauth_consumer_key", p.credentials.ClientID()},
		{"oauth_nonce", nonce},
		{"oauth_signature_method", "HMAC-SHA1"},
		{"oauth_timestamp", timestamp},
		{"oauth_version", "1.0"},
	}

	sig, err := HMACSHA1Sign(http.MethodPost, p.spec.RequestTokenURL, oauthParams, p.credentials.ClientSecret(), "")
	if err != nil {
		return OAuth1Authorization{}, err
	}
	headerParams := append(oauthParams, [2]string{"oauth_signature", sig})

	req := NewPostRequest(p.spec.RequestTokenURL).
		WithHeader("Authorization", BuildAuthorizationHeader(headerParams)).
		WithHeader("Accept", "application/x-www-form-urlencoded")
	defer req.Clear()

	resp, err := p.transport.Send(ctx, req)
	defer resp.Clear()
	if err != nil {
		return OAuth1Authorization{}, err
	}
	if err := resp.EnsureSuccess(); err != nil {
		return OAuth1Authorization{}, err
	}

	token, tokenSecret, confirmed, err := ParseTokenResponse(resp.Body)
	if err != nil {
		return OAuth1Authorization{}, err
	}
	if !confirmed {
		tokenSecret.Clear()
		return OAuth1Authorization{}, ErrCallbackNotConfirmed
	}
	if token == "" {
		tokenSecret.Clear()
		return OAuth1Authorization{}, invalidTokenErr("OAuth 1.0a request_token response missing oauth_token")
	}
	if tokenSecret.IsEmpty() {
		return OAuth1Authorization{}, invalidTokenErr("OAuth 1.0a request_token response missing oauth_token_secret")
	}

	authURL, err := p.AuthorizationURL(token)
	if err != nil {
		tokenSecret.Clear()
		return OAuth1Authorization{}, err
	}
	return OAuth1Authorization{
		URL: authURL,
		RequestToken: OAuth1RequestToken{
			Token:       token,
			TokenSecret: tokenSecret,
		},
	}, nil
}

// UserFromCallback executes Steps 2 & 3 of OAuth 1.0a: verifies callbackToken against
// stored in constant time, exchanges callbackVerifier for access credentials, and fetches
// the normalized SocialUser.
//
// stored is always cleared (its token and secret wiped) before UserFromCallback returns,
// on both success and failure. Remove stored from the user's atomic server-side session
// before calling UserFromCallback so a request token can be used at most once.
//
// PHP equivalent: Laravel\Socialite\One\AbstractProvider::user().
func (p *OAuth1Provider) UserFromCallback(ctx context.Context, callbackToken, callbackVerifier string, stored *OAuth1RequestToken) (*SocialUser, error) {
	defer stored.Clear()

	if strings.TrimSpace(callbackToken) == "" || strings.TrimSpace(callbackVerifier) == "" {
		return nil, ErrMissingOAuth1Verifier
	}
	if stored == nil || stored.Token == "" || !ConstantTimeEqual(stored.Token, callbackToken) {
		return nil, ErrStateMismatch
	}

	nonce, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)

	oauthParams := [][2]string{
		{"oauth_consumer_key", p.credentials.ClientID()},
		{"oauth_nonce", nonce},
		{"oauth_signature_method", "HMAC-SHA1"},
		{"oauth_timestamp", timestamp},
		{"oauth_token", stored.Token},
		{"oauth_verifier", callbackVerifier},
		{"oauth_version", "1.0"},
	}

	sig, err := HMACSHA1Sign(http.MethodPost, p.spec.AccessTokenURL, oauthParams, p.credentials.ClientSecret(), stored.TokenSecret.Value())
	if err != nil {
		return nil, err
	}
	headerParams := append(oauthParams, [2]string{"oauth_signature", sig})

	req := NewPostRequest(p.spec.AccessTokenURL).
		WithHeader("Authorization", BuildAuthorizationHeader(headerParams)).
		WithHeader("Accept", "application/x-www-form-urlencoded")
	defer req.Clear()

	resp, err := p.transport.Send(ctx, req)
	defer resp.Clear()
	if err != nil {
		return nil, err
	}
	if err := resp.EnsureSuccess(); err != nil {
		return nil, err
	}
	stored.Clear()

	accessToken, accessSecret, _, err := ParseTokenResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	defer accessSecret.Clear()
	if accessToken == "" {
		return nil, invalidTokenErr("OAuth 1.0a access_token response missing oauth_token")
	}
	if accessSecret.IsEmpty() {
		return nil, invalidTokenErr("OAuth 1.0a access_token response missing oauth_token_secret")
	}

	return p.UserFromTokenAndSecret(ctx, accessToken, accessSecret.Value())
}

// UserFromTokenAndSecret fetches the normalized SocialUser from an already-known
// OAuth 1.0a access token and secret.
//
// PHP equivalent: Laravel\Socialite\One\AbstractProvider::userFromTokenAndSecret().
func (p *OAuth1Provider) UserFromTokenAndSecret(ctx context.Context, token, tokenSecret string) (*SocialUser, error) {
	if strings.TrimSpace(token) == "" || strings.TrimSpace(tokenSecret) == "" {
		return nil, invalidTokenErr("OAuth 1.0a token and token_secret must not be empty")
	}

	nonce, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)

	oauthParams := [][2]string{
		{"oauth_consumer_key", p.credentials.ClientID()},
		{"oauth_nonce", nonce},
		{"oauth_signature_method", "HMAC-SHA1"},
		{"oauth_timestamp", timestamp},
		{"oauth_token", token},
		{"oauth_version", "1.0"},
	}

	sig, err := HMACSHA1Sign(http.MethodGet, p.spec.UserDetailsURL, oauthParams, p.credentials.ClientSecret(), tokenSecret)
	if err != nil {
		return nil, err
	}
	headerParams := append(oauthParams, [2]string{"oauth_signature", sig})

	req := NewGetRequest(p.spec.UserDetailsURL).
		WithHeader("Authorization", BuildAuthorizationHeader(headerParams)).
		WithHeader("Accept", "application/json")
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
	profile, err := mapChecked(p.spec.UserMapper, raw)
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
		TokenSecret:   NewSecret(tokenSecret),
		Raw:           profile.Raw,
	}, nil
}

// MapRawUser maps a raw user JSON object into MappedProfile without network I/O.
func (p *OAuth1Provider) MapRawUser(raw map[string]any) (MappedProfile, error) {
	return mapChecked(p.spec.UserMapper, raw)
}

func decodeHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func decodeFormComponent(raw []byte) ([]byte, error) {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		switch raw[i] {
		case '+':
			out = append(out, ' ')
			i++
		case '%':
			if i+2 >= len(raw) {
				clear(out)
				return nil, invalidTokenErr("OAuth 1.0a token response contains truncated percent-encoding")
			}
			hi, okHi := decodeHexNibble(raw[i+1])
			lo, okLo := decodeHexNibble(raw[i+2])
			if !okHi || !okLo {
				clear(out)
				return nil, invalidTokenErr("OAuth 1.0a token response contains invalid percent-encoding")
			}
			out = append(out, (hi<<4)|lo)
			i += 3
		default:
			out = append(out, raw[i])
			i++
		}
	}
	if !utf8.Valid(out) {
		clear(out)
		return nil, invalidTokenErr("OAuth 1.0a token response decoded parameter is not valid UTF-8")
	}
	return out, nil
}

// ParseTokenResponse strictly parses an application/x-www-form-urlencoded OAuth 1.0a
// token response in O(n) time.
//
// Rejects non-UTF-8 raw or percent-decoded bytes, malformed percent-encoding, repeated
// parameters, and more than 64 parameters with ErrInvalidTokenResponse.
func ParseTokenResponse(body []byte) (token string, secret Secret, confirmed bool, err error) {
	if !utf8.Valid(body) {
		return "", Secret{}, false, invalidTokenErr("OAuth 1.0a token response is not valid UTF-8")
	}
	seen := make(map[string]struct{})
	count := 0
	for pair := range bytes.SplitSeq(body, []byte{'&'}) {
		if len(pair) == 0 {
			continue
		}
		if count >= maxOAuth1FormFields {
			secret.Clear()
			return "", Secret{}, false, invalidTokenErr("OAuth 1.0a token response exceeds maximum parameter count")
		}
		count++

		var rawKey, rawVal []byte
		if eq := bytes.IndexByte(pair, '='); eq >= 0 {
			rawKey = pair[:eq]
			rawVal = pair[eq+1:]
		} else {
			rawKey = pair
		}

		keyBytes, decErr := decodeFormComponent(rawKey)
		if decErr != nil {
			secret.Clear()
			return "", Secret{}, false, decErr
		}
		key := string(keyBytes)
		clear(keyBytes)

		valBytes, decErr := decodeFormComponent(rawVal)
		if decErr != nil {
			secret.Clear()
			return "", Secret{}, false, decErr
		}

		if _, dup := seen[key]; dup {
			clear(valBytes)
			secret.Clear()
			return "", Secret{}, false, invalidTokenErr("OAuth 1.0a token response repeats a parameter")
		}
		seen[key] = struct{}{}

		switch key {
		case "oauth_token":
			if len(valBytes) > 0 {
				token = string(valBytes)
			}
			clear(valBytes)
		case "oauth_token_secret":
			if len(valBytes) > 0 {
				secret = Secret{buffer: &secretBuffer{bytes: valBytes}}
			} else {
				clear(valBytes)
			}
		case "oauth_callback_confirmed":
			confirmed = string(valBytes) == "true"
			clear(valBytes)
		default:
			clear(valBytes)
		}
	}
	return token, secret, confirmed, nil
}
