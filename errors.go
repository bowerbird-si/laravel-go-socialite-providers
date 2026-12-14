package socialiteproviders

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// Sentinel errors returned by OAuth providers, HTTP transports, and the driver manager.
//
// Callers match categories with errors.Is and inspect structured details with errors.As.
var (
	// ErrInvalidConfig reports missing or invalid driver configuration.
	//
	// PHP equivalents: SocialiteProviders\Manager\Exception\MissingConfigException,
	// Laravel\Socialite\Exceptions\DriverMissingConfigurationException.
	ErrInvalidConfig = errors.New("invalid driver configuration")

	// ErrInvalidURL reports a URL or URL path segment that failed security or syntax validation.
	ErrInvalidURL = errors.New("invalid URL or path segment")

	// ErrReservedParameter reports an attempt to override a reserved OAuth protocol parameter.
	ErrReservedParameter = errors.New("reserved OAuth parameter")

	// ErrStateMismatch reports a missing, empty, or mismatched OAuth 2.0 state or OAuth 1.0a oauth_token.
	//
	// PHP equivalent: Laravel\Socialite\Two\InvalidStateException.
	ErrStateMismatch = errors.New("OAuth state verification failed")

	// ErrMissingPKCEVerifier reports that PKCE is enabled but no code_verifier was supplied.
	ErrMissingPKCEVerifier = errors.New("PKCE is enabled but no code_verifier was supplied")

	// ErrInvalidPKCEVerifier reports a PKCE code_verifier outside RFC 7636 Section 4.1
	// (43 to 128 characters from [A-Za-z0-9-._~]).
	ErrInvalidPKCEVerifier = errors.New("PKCE code_verifier is malformed")

	// ErrMissingOAuth1Verifier reports a missing OAuth 1.0a callback token or verifier.
	//
	// PHP equivalent: Laravel\Socialite\One\MissingVerifierException.
	ErrMissingOAuth1Verifier = errors.New("missing OAuth 1.0a callback verifier or token")

	// ErrCallbackNotConfirmed reports that an OAuth 1.0a provider did not return oauth_callback_confirmed=true.
	ErrCallbackNotConfirmed = errors.New("OAuth 1.0a provider did not confirm callback URL")

	// ErrHTTPStatus reports a non-2xx HTTP status code from an upstream provider.
	ErrHTTPStatus = errors.New("provider returned non-2xx HTTP status")

	// ErrTransport reports an HTTP transport failure (never containing request URLs).
	ErrTransport = errors.New("HTTP transport error")

	// ErrResponseTooLarge reports an upstream response exceeding the configured byte limit.
	ErrResponseTooLarge = errors.New("provider response exceeded maximum allowed size")

	// ErrInvalidTokenResponse reports a malformed or incomplete token endpoint response.
	ErrInvalidTokenResponse = errors.New("invalid token response from provider")

	// ErrInvalidUserResponse reports a malformed or incomplete userinfo response.
	ErrInvalidUserResponse = errors.New("invalid user response from provider")

	// ErrUnknownDriver reports a lookup for a driver name with no registered factory.
	//
	// PHP equivalent: InvalidArgumentException("Driver [...] not supported.").
	ErrUnknownDriver = errors.New("unknown social driver")

	// ErrDriverNotConfigured reports a registered driver without configured credentials.
	ErrDriverNotConfigured = errors.New("social driver is not configured")

	// ErrProtocolMismatch reports requesting OAuth 2.0 on an OAuth 1.0a driver or vice versa.
	ErrProtocolMismatch = errors.New("social driver protocol mismatch")

	// ErrRandomFailed reports an operating system CSPRNG failure.
	ErrRandomFailed = errors.New("failed to generate cryptographic random bytes")
)

// HTTPStatusError describes a non-2xx HTTP response from an upstream provider.
//
// Provider-controlled response bodies are omitted from Error, String, GoString, Format,
// LogValue, and MarshalJSON so echoed credentials or tokens never leak into logs.
type HTTPStatusError struct {
	// StatusCode is the numeric HTTP status code returned by the provider.
	StatusCode int
	// Category is a locally defined status label (never provider-controlled text).
	Category string
}

// Error returns the secret-free error description.
func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("provider returned HTTP status %d (%s)", e.StatusCode, e.Category)
}

// Unwrap allows errors.Is(err, ErrHTTPStatus).
func (e *HTTPStatusError) Unwrap() error { return ErrHTTPStatus }

// String returns the secret-free error description.
func (e *HTTPStatusError) String() string { return e.Error() }

// GoString returns a redacted Go syntax representation.
func (e *HTTPStatusError) GoString() string {
	return fmt.Sprintf("socialiteproviders.HTTPStatusError{StatusCode:%d, Category:%q}", e.StatusCode, e.Category)
}

// Format writes the secret-free error description for every format verb.
func (e *HTTPStatusError) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, e.Error()) }

// LogValue returns a structured log representation without response body content.
func (e *HTTPStatusError) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int("status_code", e.StatusCode),
		slog.String("category", e.Category),
	)
}

// MarshalJSON encodes only StatusCode and Category.
func (e *HTTPStatusError) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		StatusCode int    `json:"status_code"`
		Category   string `json:"category"`
	}{
		StatusCode: e.StatusCode,
		Category:   e.Category,
	})
}

// ResponseTooLargeError reports that a provider response exceeded the byte limit.
type ResponseTooLargeError struct {
	// Limit is the configured response cap in bytes.
	Limit int
}

// Error returns the error description.
func (e *ResponseTooLargeError) Error() string {
	return fmt.Sprintf("provider response exceeded maximum allowed size of %d bytes", e.Limit)
}

// Unwrap allows errors.Is(err, ErrResponseTooLarge).
func (e *ResponseTooLargeError) Unwrap() error { return ErrResponseTooLarge }

// ProtocolMismatchError reports resolving a driver with the wrong OAuth protocol accessor.
type ProtocolMismatchError struct {
	// Driver is the canonical driver name.
	Driver string
	// Expected is the protocol requested by the caller.
	Expected string
	// Actual is the protocol implemented by the driver.
	Actual string
}

// Error returns the error description.
func (e *ProtocolMismatchError) Error() string {
	return fmt.Sprintf("social driver %q uses %s, not %s", e.Driver, e.Actual, e.Expected)
}

// Unwrap allows errors.Is(err, ErrProtocolMismatch).
func (e *ProtocolMismatchError) Unwrap() error { return ErrProtocolMismatch }

func invalidConfigErr(driver, message string) error {
	return fmt.Errorf("%w for %q: %s", ErrInvalidConfig, driver, message)
}

func invalidURLErr(field, message string) error {
	return fmt.Errorf("%w for %q: %s", ErrInvalidURL, field, message)
}

func reservedParamErr(parameter string) error {
	return fmt.Errorf("%w %q cannot be overridden via custom parameters", ErrReservedParameter, parameter)
}

func invalidTokenErr(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidTokenResponse, message)
}

func invalidUserErr(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidUserResponse, message)
}

func transportErr(message string) error {
	return fmt.Errorf("%w: %s", ErrTransport, message)
}
