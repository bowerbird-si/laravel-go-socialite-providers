package socialiteproviders

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultMaxResponseBytes is the default upstream HTTP response body cap (1 MiB).
	DefaultMaxResponseBytes = 1_048_576
	// DefaultConnectTimeout is the default TCP and TLS handshake timeout.
	DefaultConnectTimeout = 10 * time.Second
	// DefaultRequestTimeout is the default per-request timeout.
	DefaultRequestTimeout = 30 * time.Second
)

// DefaultUserAgent is the User-Agent header sent by the default HTTP transport and GitHub driver.
const DefaultUserAgent = "laravel-go-socialite-providers/" + Version

// HTTPRequest describes an outbound HTTP request executed by a Transport.
//
// Its formatting, logging, and JSON marshaling methods redact sensitive headers
// (Authorization, Proxy-Authorization, Cookie, Set-Cookie), all query values,
// any fragment, and all form body values.
type HTTPRequest struct {
	// Method is the HTTP method ("GET" or "POST").
	Method string
	// URL is the target URL, validated by the transport before sending.
	URL string
	// Headers holds ordered (name, value) request header pairs.
	Headers [][2]string
	// FormBody holds optional application/x-www-form-urlencoded POST fields.
	FormBody [][2]string
}

// NewGetRequest constructs a GET HTTPRequest.
func NewGetRequest(rawURL string) HTTPRequest {
	return HTTPRequest{Method: http.MethodGet, URL: rawURL}
}

// NewPostRequest constructs a POST HTTPRequest.
func NewPostRequest(rawURL string) HTTPRequest {
	return HTTPRequest{Method: http.MethodPost, URL: rawURL}
}

// WithHeader appends a header pair to a copy of the request.
func (r HTTPRequest) WithHeader(name, value string) HTTPRequest {
	headers := make([][2]string, len(r.Headers)+1)
	copy(headers, r.Headers)
	headers[len(r.Headers)] = [2]string{name, value}
	r.Headers = headers
	return r
}

// WithForm attaches URL-encoded form parameters to a copy of the request.
func (r HTTPRequest) WithForm(params [][2]string) HTTPRequest {
	form := make([][2]string, len(params))
	copy(form, params)
	r.FormBody = form
	return r
}

// Clear drops references to sensitive fields on r.
func (r *HTTPRequest) Clear() {
	if r == nil {
		return
	}
	r.URL = ""
	clear(r.Headers)
	r.Headers = nil
	clear(r.FormBody)
	r.FormBody = nil
}

func isSensitiveHeader(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return true
	default:
		return false
	}
}

func redactURLQuery(raw string) string {
	withoutFragment, _, _ := strings.Cut(raw, "#")
	base, query, hasQuery := strings.Cut(withoutFragment, "?")
	if !hasQuery {
		return withoutFragment
	}
	parts := strings.Split(query, "&")
	for i, pair := range parts {
		if key, _, hasEq := strings.Cut(pair, "="); hasEq {
			parts[i] = key + "=" + redactedMarker
		}
	}
	return base + "?" + strings.Join(parts, "&")
}

func (r HTTPRequest) redactedView() (redactedURL string, headers [][2]string, formKeys []string) {
	redactedURL = redactURLQuery(r.URL)
	headers = make([][2]string, len(r.Headers))
	for i, h := range r.Headers {
		if isSensitiveHeader(h[0]) {
			headers[i] = [2]string{h[0], redactedMarker}
		} else {
			headers[i] = h
		}
	}
	if len(r.FormBody) > 0 {
		formKeys = make([]string, len(r.FormBody))
		for i, kv := range r.FormBody {
			formKeys[i] = kv[0]
		}
	}
	return redactedURL, headers, formKeys
}

// String returns a redacted summary of r.
func (r HTTPRequest) String() string {
	u, h, keys := r.redactedView()
	return fmt.Sprintf("HTTPRequest{Method:%q, URL:%q, Headers:%v, FormBodyKeys:%v}", r.Method, u, h, keys)
}

// GoString returns a redacted summary of r.
func (r HTTPRequest) GoString() string { return r.String() }

// Format writes the redacted summary for every format verb.
func (r HTTPRequest) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, r.String()) }

// LogValue returns a redacted slog representation of r.
func (r HTTPRequest) LogValue() slog.Value {
	u, _, keys := r.redactedView()
	return slog.GroupValue(
		slog.String("method", r.Method),
		slog.String("url", u),
		slog.Int("header_count", len(r.Headers)),
		slog.Any("form_body_keys", keys),
	)
}

// MarshalJSON encodes only redacted request metadata.
func (r HTTPRequest) MarshalJSON() ([]byte, error) {
	u, h, keys := r.redactedView()
	return json.Marshal(struct {
		Method       string      `json:"method"`
		URL          string      `json:"url"`
		Headers      [][2]string `json:"headers,omitempty"`
		FormBodyKeys []string    `json:"form_body_keys,omitempty"`
	}{
		Method:       r.Method,
		URL:          u,
		Headers:      h,
		FormBodyKeys: keys,
	})
}

// HTTPResponse holds a bounded HTTP response returned by a Transport.
//
// Its formatting, logging, and JSON marshaling methods report only StatusCode and BodyLen
// and never include raw response bytes.
type HTTPResponse struct {
	// StatusCode is the numeric HTTP status code (for example, 200).
	StatusCode int
	// Body holds the raw response body bytes (bounded by the transport's size cap).
	Body []byte
}

// Clear zeros and releases Body so token-bearing responses do not linger in memory.
func (r *HTTPResponse) Clear() {
	if r == nil {
		return
	}
	clear(r.Body)
	r.Body = nil
}

// String returns a redacted summary containing only StatusCode and BodyLen.
func (r HTTPResponse) String() string {
	return fmt.Sprintf("HTTPResponse{StatusCode:%d, BodyLen:%d}", r.StatusCode, len(r.Body))
}

// GoString returns a redacted summary containing only StatusCode and BodyLen.
func (r HTTPResponse) GoString() string { return r.String() }

// Format writes the redacted summary for every format verb.
func (r HTTPResponse) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, r.String()) }

// LogValue returns a redacted slog representation of r.
func (r HTTPResponse) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int("status_code", r.StatusCode),
		slog.Int("body_len", len(r.Body)),
	)
}

// MarshalJSON encodes only StatusCode and BodyLen.
func (r HTTPResponse) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		StatusCode int `json:"status_code"`
		BodyLen    int `json:"body_len"`
	}{
		StatusCode: r.StatusCode,
		BodyLen:    len(r.Body),
	})
}

func httpStatusCategory(status int) string {
	switch {
	case status >= 300 && status <= 399:
		return "redirect"
	case status == 400:
		return "bad request"
	case status == 401:
		return "unauthorized"
	case status == 403:
		return "forbidden"
	case status == 404:
		return "not found"
	case status == 429:
		return "rate limited"
	case status >= 400 && status <= 499:
		return "client error"
	case status >= 500 && status <= 599:
		return "server error"
	default:
		return "unexpected status"
	}
}

// EnsureSuccess returns an *HTTPStatusError when StatusCode is outside 200..299.
//
// Provider-controlled response text is omitted so echoed credentials or tokens
// cannot leak into logs.
func (r HTTPResponse) EnsureSuccess() error {
	if r.StatusCode >= 200 && r.StatusCode < 300 {
		return nil
	}
	return &HTTPStatusError{
		StatusCode: r.StatusCode,
		Category:   httpStatusCategory(r.StatusCode),
	}
}

// Transport sends outbound HTTP requests for OAuth 2.0 and OAuth 1.0a providers.
//
// PHP equivalent: setHttpClient(\GuzzleHttp\Client $client) on AbstractProvider.
// Implementations must respect context cancellation, enforce TLS verification in
// production, and avoid following HTTP redirects.
type Transport interface {
	Send(ctx context.Context, req HTTPRequest) (HTTPResponse, error)
}

// TransportFunc adapts a function to Transport, for example in offline tests.
type TransportFunc func(ctx context.Context, req HTTPRequest) (HTTPResponse, error)

// Send calls f(ctx, req).
func (f TransportFunc) Send(ctx context.Context, req HTTPRequest) (HTTPResponse, error) {
	return f(ctx, req)
}

// HTTPTransport is the hardened default Transport backed by net/http and crypto/tls.
//
// On every Send call (including requests from custom drivers), it enforces:
//   - https:// URLs only (plain http:// requires AllowInsecureHTTPForTesting).
//   - No HTTP redirects (CheckRedirect returns http.ErrUseLastResponse).
//   - Connect and per-request timeouts (defaults: 10s connect, 30s total).
//   - Streaming response body cap (default: 1 MiB, returning *ResponseTooLargeError).
//   - Disabled automatic gzip decompression (prevents decompression bombs).
//   - TLS 1.2 minimum version with standard certificate verification.
type HTTPTransport struct {
	// AllowInsecureHTTPForTesting permits plain http:// URLs for local mock servers only.
	// Never enable in production.
	AllowInsecureHTTPForTesting bool
	// ConnectTimeout bounds TCP dial and TLS handshake time (default: DefaultConnectTimeout).
	ConnectTimeout time.Duration
	// Timeout bounds the total request duration (default: DefaultRequestTimeout).
	Timeout time.Duration
	// MaxResponseBytes caps response body reads (default: DefaultMaxResponseBytes).
	MaxResponseBytes int
	// UserAgent sets the default User-Agent header when not specified on a request.
	UserAgent string
	// RoundTripper optionally overrides the underlying net/http RoundTripper
	// (for example, httptest.Server.Client().Transport in tests).
	RoundTripper http.RoundTripper
}

// NewHTTPTransport returns a hardened HTTPTransport with default timeouts and size cap.
func NewHTTPTransport() *HTTPTransport {
	return &HTTPTransport{
		ConnectTimeout:   DefaultConnectTimeout,
		Timeout:          DefaultRequestTimeout,
		MaxResponseBytes: DefaultMaxResponseBytes,
		UserAgent:        DefaultUserAgent,
	}
}

// AllowsInsecureHTTP reports whether plain http:// URLs are permitted.
func (t *HTTPTransport) AllowsInsecureHTTP() bool {
	return t != nil && t.AllowInsecureHTTPForTesting
}

// EffectiveMaxResponseBytes returns the active response body limit in bytes.
func (t *HTTPTransport) EffectiveMaxResponseBytes() int {
	if t == nil || t.MaxResponseBytes <= 0 {
		return DefaultMaxResponseBytes
	}
	return t.MaxResponseBytes
}

func (t *HTTPTransport) effectiveConnectTimeout() time.Duration {
	if t == nil || t.ConnectTimeout <= 0 {
		return DefaultConnectTimeout
	}
	return t.ConnectTimeout
}

func (t *HTTPTransport) effectiveTimeout() time.Duration {
	if t == nil || t.Timeout <= 0 {
		return DefaultRequestTimeout
	}
	return t.Timeout
}

func (t *HTTPTransport) effectiveUserAgent() string {
	if t == nil || t.UserAgent == "" {
		return DefaultUserAgent
	}
	return t.UserAgent
}

func (t *HTTPTransport) roundTripper() http.RoundTripper {
	if t != nil && t.RoundTripper != nil {
		return t.RoundTripper
	}
	connectTimeout := t.effectiveConnectTimeout()
	base, ok := http.DefaultTransport.(*http.Transport)
	var tr *http.Transport
	if ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	tr.DialContext = (&net.Dialer{
		Timeout:   connectTimeout,
		KeepAlive: 30 * time.Second,
	}).DialContext
	tr.TLSHandshakeTimeout = connectTimeout
	tr.DisableCompression = true
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
			tr.TLSClientConfig.MinVersion = tls.VersionTLS12
		}
	}
	return tr
}

// Send validates req.URL, executes req without following redirects, and enforces the body cap.
func (t *HTTPTransport) Send(ctx context.Context, req HTTPRequest) (HTTPResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	parsed, err := ValidateRequestURL(req.URL, "url", t.AllowsInsecureHTTP())
	if err != nil {
		return HTTPResponse{}, err
	}

	var bodyBytes []byte
	var bodyReader io.Reader
	if req.FormBody != nil {
		encoded := encodeFormBody(req.FormBody)
		bodyBytes = []byte(encoded)
		defer clear(bodyBytes)
		bodyReader = bytes.NewReader(bodyBytes)
	}

	httpReq, err := http.NewRequestWithContext(ctx, req.Method, parsed.String(), bodyReader)
	if err != nil {
		return HTTPResponse{}, sanitizeTransportError(err)
	}

	hasUserAgent := false
	for _, h := range req.Headers {
		if h[0] == "" || hasASCIIControl(h[0]) || strings.ContainsAny(h[0], " \t:") {
			return HTTPResponse{}, transportErr("invalid header name")
		}
		if hasASCIIControl(h[1]) {
			return HTTPResponse{}, transportErr("invalid header value")
		}
		if strings.EqualFold(h[0], "User-Agent") {
			hasUserAgent = true
		}
		httpReq.Header.Add(h[0], h[1])
	}
	if !hasUserAgent {
		httpReq.Header.Set("User-Agent", t.effectiveUserAgent())
	}
	if req.FormBody != nil {
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	client := http.Client{
		Transport: t.roundTripper(),
		Timeout:   t.effectiveTimeout(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return HTTPResponse{}, sanitizeTransportError(err)
	}
	defer resp.Body.Close()

	maxBytes := t.EffectiveMaxResponseBytes()
	if resp.ContentLength > int64(maxBytes) {
		return HTTPResponse{}, &ResponseTooLargeError{Limit: maxBytes}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		clear(body)
		return HTTPResponse{}, sanitizeTransportError(err)
	}
	if len(body) > maxBytes {
		clear(body)
		return HTTPResponse{}, &ResponseTooLargeError{Limit: maxBytes}
	}

	return HTTPResponse{
		StatusCode: resp.StatusCode,
		Body:       body,
	}, nil
}

// encodeFormBody encodes ordered key-value pairs as application/x-www-form-urlencoded
// preserving exact insertion order (matching PHP http_build_query).
func encodeFormBody(pairs [][2]string) string {
	var b strings.Builder
	for i, kv := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(kv[0]))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(kv[1]))
	}
	return b.String()
}

func defaultTransport() Transport {
	return NewHTTPTransport()
}
