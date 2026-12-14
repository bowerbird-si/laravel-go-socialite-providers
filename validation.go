package socialiteproviders

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxErrorExcerptBytes = 256

var reservedOAuth2Params = map[string]struct{}{
	"client_id":             {},
	"client_secret":         {},
	"redirect_uri":          {},
	"response_type":         {},
	"state":                 {},
	"code_challenge":        {},
	"code_challenge_method": {},
	"code":                  {},
	"code_verifier":         {},
	"grant_type":            {},
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// CheckNotReservedParam rejects empty keys, keys with ASCII control characters,
// and reserved OAuth 2.0 protocol parameters (case-insensitively).
func CheckNotReservedParam(key string) error {
	if key == "" || hasASCIIControl(key) {
		return reservedParamErr(sanitizeText(key, 64))
	}
	if _, reserved := reservedOAuth2Params[strings.ToLower(key)]; reserved {
		return reservedParamErr(key)
	}
	return nil
}

// ValidateBaseURL validates an endpoint or base URL for custom OAuth providers
// (Okta base_url, GitLab instance_uri, Azure graph_url).
//
// Enforces:
//   - No ASCII control characters or backslashes.
//   - Explicit "://" scheme delimiter with https:// (or http:// only when allowHTTP is true).
//   - Present host and no embedded userinfo.
//   - No query string or fragment.
//   - No "." or ".." raw path segments or percent-encoded traversal (%2e, %2f, %5c, %00).
func ValidateBaseURL(raw, field string, allowHTTP bool) (*url.URL, error) {
	if hasASCIIControl(raw) {
		return nil, invalidURLErr(field, "URL must not contain control characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, invalidURLErr(field, "URL must not be empty")
	}
	if strings.ContainsRune(trimmed, '\\') {
		return nil, invalidURLErr(field, "URL must not contain backslashes")
	}

	lower := strings.ToLower(trimmed)
	for _, forbidden := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(lower, forbidden) {
			return nil, invalidURLErr(field, fmt.Sprintf("URL must not contain encoded traversal sequence %q", forbidden))
		}
	}

	rawScheme, afterScheme, hasDelim := strings.Cut(trimmed, "://")
	if !hasDelim {
		return nil, invalidURLErr(field, "URL must include an explicit :// scheme delimiter")
	}
	if !strings.EqualFold(rawScheme, "https") && !(allowHTTP && strings.EqualFold(rawScheme, "http")) {
		return nil, invalidURLErr(field, "URL scheme is not allowed; expected https://")
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, invalidURLErr(field, "malformed URL syntax")
	}
	if parsed.Opaque != "" {
		return nil, invalidURLErr(field, "URL must not be opaque")
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return nil, invalidURLErr(field, fmt.Sprintf("URL scheme %q is not allowed; expected https", parsed.Scheme))
	}
	if parsed.Hostname() == "" {
		return nil, invalidURLErr(field, "URL must include a host")
	}
	if parsed.User != nil {
		return nil, invalidURLErr(field, "URL must not contain userinfo credentials")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.ContainsAny(trimmed, "?#") {
		return nil, invalidURLErr(field, "base URL must not contain a query string or fragment")
	}

	// Check the complete raw path before any normalization (handles extra "://" inside paths).
	if slashIdx := strings.IndexByte(afterScheme, '/'); slashIdx >= 0 {
		pathPart := afterScheme[slashIdx:]
		for _, seg := range strings.Split(pathPart, "/") {
			if seg == "." || seg == ".." {
				return nil, invalidURLErr(field, "URL must not contain path traversal segments")
			}
		}
	}

	parsed.Scheme = scheme
	return parsed, nil
}

// ValidateRequestURL validates an outbound HTTP request URL.
// Allows query strings; forbids control characters, backslashes, userinfo, fragments,
// missing hosts, and non-HTTPS schemes unless allowHTTP is true.
func ValidateRequestURL(raw, field string, allowHTTP bool) (*url.URL, error) {
	if hasASCIIControl(raw) {
		return nil, invalidURLErr(field, "URL must not contain control characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, invalidURLErr(field, "URL must not be empty")
	}
	if strings.ContainsRune(trimmed, '\\') {
		return nil, invalidURLErr(field, "URL must not contain backslashes")
	}
	rawScheme, _, hasDelim := strings.Cut(trimmed, "://")
	if !hasDelim {
		return nil, invalidURLErr(field, "URL must include an explicit :// scheme delimiter")
	}
	if !strings.EqualFold(rawScheme, "https") && !(allowHTTP && strings.EqualFold(rawScheme, "http")) {
		return nil, invalidURLErr(field, "URL scheme is not allowed; expected https://")
	}
	if strings.ContainsRune(trimmed, '#') {
		return nil, invalidURLErr(field, "request URL must not contain a fragment")
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, invalidURLErr(field, "malformed URL syntax")
	}
	if parsed.Opaque != "" {
		return nil, invalidURLErr(field, "URL must not be opaque")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return nil, invalidURLErr(field, fmt.Sprintf("URL scheme %q is not allowed; expected https", parsed.Scheme))
	}
	if parsed.Hostname() == "" {
		return nil, invalidURLErr(field, "URL must include a host")
	}
	if parsed.User != nil {
		return nil, invalidURLErr(field, "URL must not contain userinfo credentials")
	}
	if parsed.Fragment != "" {
		return nil, invalidURLErr(field, "request URL must not contain a fragment")
	}
	parsed.Scheme = scheme
	return parsed, nil
}

// ValidateRedirectURI validates an OAuth redirect URI (http:// or https://,
// no control characters, backslashes, userinfo, or fragments).
func ValidateRedirectURI(raw string) (*url.URL, error) {
	if hasASCIIControl(raw) {
		return nil, invalidURLErr("redirect_uri", "redirect_uri must not contain control characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, invalidURLErr("redirect_uri", "redirect_uri must not be empty")
	}
	if strings.ContainsRune(trimmed, '\\') {
		return nil, invalidURLErr("redirect_uri", "redirect_uri must not contain backslashes")
	}
	rawScheme, _, hasDelim := strings.Cut(trimmed, "://")
	if !hasDelim {
		return nil, invalidURLErr("redirect_uri", "redirect_uri must include an explicit :// scheme delimiter")
	}
	if !strings.EqualFold(rawScheme, "https") && !strings.EqualFold(rawScheme, "http") {
		return nil, invalidURLErr("redirect_uri", fmt.Sprintf("unsupported redirect_uri scheme %q", rawScheme))
	}
	if strings.ContainsRune(trimmed, '#') {
		return nil, invalidURLErr("redirect_uri", "redirect_uri must not contain a fragment")
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, invalidURLErr("redirect_uri", "malformed redirect_uri syntax")
	}
	if parsed.Opaque != "" {
		return nil, invalidURLErr("redirect_uri", "redirect_uri must not be opaque")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, invalidURLErr("redirect_uri", fmt.Sprintf("unsupported redirect_uri scheme %q", parsed.Scheme))
	}
	if parsed.Hostname() == "" {
		return nil, invalidURLErr("redirect_uri", "redirect_uri must include a host")
	}
	if parsed.User != nil {
		return nil, invalidURLErr("redirect_uri", "redirect_uri must not contain userinfo")
	}
	if parsed.Fragment != "" {
		return nil, invalidURLErr("redirect_uri", "redirect_uri must not contain a fragment")
	}
	parsed.Scheme = scheme
	return parsed, nil
}

// ValidatePathSegment validates a single URL path segment (such as Azure tenant,
// Okta auth_server_id, Facebook graph_version, or Discord CDN avatar segments).
//
// Accepts only ASCII [A-Za-z0-9._-], length 1..=128, and forbids "." and ".." traversal.
func ValidatePathSegment(segment, field string) (string, error) {
	if len(segment) == 0 || len(segment) > 128 {
		return "", invalidURLErr(field, "path segment must be between 1 and 128 bytes")
	}
	if segment == "." || segment == ".." || strings.Contains(segment, "..") {
		return "", invalidURLErr(field, "path segment must not contain traversal sequences")
	}
	for i := 0; i < len(segment); i++ {
		b := segment[i]
		if !(isASCIIAlnum(b) || b == '-' || b == '_' || b == '.') {
			return "", invalidURLErr(field, "path segment contains disallowed characters")
		}
	}
	return segment, nil
}

func validateExtension(ext, field string) (string, error) {
	if len(ext) == 0 || len(ext) > 8 {
		return "", invalidConfigErr("discord", fmt.Sprintf("invalid %q extension", field))
	}
	for i := 0; i < len(ext); i++ {
		if !isASCIIAlnum(ext[i]) {
			return "", invalidConfigErr("discord", fmt.Sprintf("invalid %q extension", field))
		}
	}
	return ext, nil
}

// IsValidPKCEVerifier reports whether verifier satisfies RFC 7636 Section 4.1:
// 43 to 128 characters from [A-Za-z0-9-._~].
func IsValidPKCEVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		b := verifier[i]
		if !(isASCIIAlnum(b) || b == '-' || b == '.' || b == '_' || b == '~') {
			return false
		}
	}
	return true
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isInvisibleFormatRune(r rune) bool {
	return (r >= 0x200B && r <= 0x200F) ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2060 && r <= 0x2064) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0xFEFF
}

func sanitizeText(text string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(text), maxBytes))
	for _, r := range text {
		mapped := r
		if unicode.IsControl(r) || isInvisibleFormatRune(r) {
			mapped = ' '
		}
		if b.Len()+utf8.RuneLen(mapped) > maxBytes {
			break
		}
		b.WriteRune(mapped)
	}
	return strings.TrimSpace(b.String())
}

// sanitizeTransportError converts a net/http error into a secret-free ErrTransport
// without ever formatting the request URL, query parameters, headers, or body.
func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if urlErr.Timeout() {
			return transportErr("request timed out")
		}
		if urlErr.Err != nil {
			// Strip the URL completely; classify the underlying cause safely.
			inner := urlErr.Err
			var nested *url.Error
			for errors.As(inner, &nested) && nested.Err != nil {
				inner = nested.Err
			}
			return transportErr(sanitizeText(inner.Error(), maxErrorExcerptBytes))
		}
		return transportErr("request failed")
	}
	return transportErr(sanitizeText(err.Error(), maxErrorExcerptBytes))
}
