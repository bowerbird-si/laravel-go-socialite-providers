package socialiteproviders

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
)

const redactedMarker = "[REDACTED]"

type secretBuffer struct {
	mu    sync.RWMutex
	bytes []byte
}

// Secret holds a sensitive string (client secret, OAuth token, refresh token,
// token secret, CSRF state, or PKCE verifier) that redacts itself in String,
// GoString, Format, MarshalText, MarshalJSON, and LogValue output.
//
// Copies share the underlying mutable buffer wiped by Clear.
type Secret struct {
	buffer *secretBuffer
}

// NewSecret copies value into a redacted, clearable Secret.
func NewSecret(value string) Secret {
	if value == "" {
		return Secret{}
	}
	return Secret{buffer: &secretBuffer{bytes: []byte(value)}}
}

// Value returns a string copy of the underlying secret.
func (s Secret) Value() string {
	if s.buffer == nil {
		return ""
	}
	s.buffer.mu.RLock()
	defer s.buffer.mu.RUnlock()
	return string(s.buffer.bytes)
}

// IsEmpty reports whether the secret is unset, empty, or cleared.
func (s Secret) IsEmpty() bool {
	return s.Len() == 0
}

// Len returns the byte length of the secret.
func (s Secret) Len() int {
	if s.buffer == nil {
		return 0
	}
	s.buffer.mu.RLock()
	defer s.buffer.mu.RUnlock()
	return len(s.buffer.bytes)
}

// Clear zeros the mutable backing buffer. Previously returned string copies are unaffected.
func (s Secret) Clear() {
	if s.buffer == nil {
		return
	}
	s.buffer.mu.Lock()
	defer s.buffer.mu.Unlock()
	clear(s.buffer.bytes)
	s.buffer.bytes = nil
}

// Clone returns an independent Secret holding a copy of s's bytes.
func (s Secret) Clone() Secret {
	if s.buffer == nil {
		return Secret{}
	}
	s.buffer.mu.RLock()
	defer s.buffer.mu.RUnlock()
	if len(s.buffer.bytes) == 0 {
		return Secret{}
	}
	copied := make([]byte, len(s.buffer.bytes))
	copy(copied, s.buffer.bytes)
	return Secret{buffer: &secretBuffer{bytes: copied}}
}

// Equal compares two secrets in constant time with respect to their bytes.
func (s Secret) Equal(other Secret) bool {
	return ConstantTimeEqual(s.Value(), other.Value())
}

// String returns the redaction marker.
func (Secret) String() string { return redactedMarker }

// GoString returns the redaction marker.
func (Secret) GoString() string { return redactedMarker }

// Format writes the redaction marker for every format verb.
func (Secret) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, redactedMarker) }

// MarshalText encodes the redaction marker.
func (Secret) MarshalText() ([]byte, error) { return []byte(redactedMarker), nil }

// MarshalJSON encodes the redaction marker as a JSON string.
func (Secret) MarshalJSON() ([]byte, error) { return json.Marshal(redactedMarker) }

// LogValue returns the redaction marker for log/slog.
func (Secret) LogValue() slog.Value { return slog.StringValue(redactedMarker) }

// ConstantTimeEqual compares two strings in constant time with respect to their bytes.
//
// Returns false if their lengths differ. Mirrors PHP's hash_equals().
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// PKCES256Challenge computes the RFC 7636 PKCE S256 code challenge from a code_verifier.
//
// PHP equivalent: Laravel\Socialite\Two\AbstractProvider::getCodeChallenge().
func PKCES256Challenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// HMACSHA256Hex computes lowercase hexadecimal HMAC-SHA256, used for Facebook's appsecret_proof.
//
// PHP equivalent: hash_hmac('sha256', $token, $this->clientSecret).
func HMACSHA256Hex(secret, message string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(message))
	sum := mac.Sum(nil)
	defer clear(sum)
	return hex.EncodeToString(sum)
}

func randomURLSafeToken(byteLen int) (Secret, error) {
	buf := make([]byte, byteLen)
	defer clear(buf)
	if _, err := rand.Read(buf); err != nil {
		return Secret{}, fmt.Errorf("%w: %s", ErrRandomFailed, sanitizeText(err.Error(), maxErrorExcerptBytes))
	}
	encoded := make([]byte, base64.RawURLEncoding.EncodedLen(len(buf)))
	base64.RawURLEncoding.Encode(encoded, buf)
	return Secret{buffer: &secretBuffer{bytes: encoded}}, nil
}

func randomHex(byteLen int) (string, error) {
	buf := make([]byte, byteLen)
	defer clear(buf)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("%w: %s", ErrRandomFailed, sanitizeText(err.Error(), maxErrorExcerptBytes))
	}
	return hex.EncodeToString(buf), nil
}
