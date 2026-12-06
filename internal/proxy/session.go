package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/proxierhq/open-scraping-benchmark/internal/config"
)

const (
	// SessionTokenBytes is the number of cryptographic random bytes used to generate
	// each attempt's unique session identifier (16 bytes -> 32 lowercase hex chars).
	SessionTokenBytes = 16

	// MaxSessionIDLength caps custom session IDs accepted by BuildForSession.
	MaxSessionIDLength = 128

	sessionPlaceholder = "{session}"
	sampleSessionID    = "0123456789abcdef0123456789abcdef"
)

var (
	// ErrInvalidTemplate indicates that PROXY_URL_TEMPLATE is missing, malformed,
	// or lacks the required -session-{session} placeholder.
	ErrInvalidTemplate = errors.New("proxy: invalid proxy URL template")

	// ErrInvalidSessionID indicates that a caller-provided session identifier
	// contains disallowed characters or has an invalid length.
	ErrInvalidSessionID = errors.New("proxy: invalid session ID")
)

// SessionBuilder constructs per-attempt proxy URLs with isolated session tokens
// from a validated PROXY_URL_TEMPLATE.
type SessionBuilder struct {
	template   string
	scrubbed   string
	randReader io.Reader
}

// NewSessionBuilder validates a PROXY_URL_TEMPLATE and returns a SessionBuilder.
// All validation errors redact credentials via config.ScrubProxyURL so proxy
// secrets are never leaked in errors or logs.
func NewSessionBuilder(rawTemplate string) (*SessionBuilder, error) {
	trimmed := strings.TrimSpace(rawTemplate)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: template is empty", ErrInvalidTemplate)
	}

	scrubbed := config.ScrubProxyURL(trimmed)

	if strings.IndexFunc(trimmed, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) != -1 {
		return nil, fmt.Errorf("%w: template (%s) contains whitespace or control characters", ErrInvalidTemplate, scrubbed)
	}

	if strings.ContainsAny(trimmed, "?#") {
		return nil, fmt.Errorf("%w: template (%s) must not contain query or fragment delimiters", ErrInvalidTemplate, scrubbed)
	}

	if strings.Count(trimmed, "@") > 1 {
		return nil, fmt.Errorf("%w: template (%s) contains unescaped '@' in credentials (percent-encode as %%40)", ErrInvalidTemplate, scrubbed)
	}

	if !strings.Contains(trimmed, config.SessionTemplateMarker) {
		return nil, fmt.Errorf("%w: template (%s) must contain %q", ErrInvalidTemplate, scrubbed, config.SessionTemplateMarker)
	}

	if strings.Count(trimmed, sessionPlaceholder) != 1 {
		return nil, fmt.Errorf("%w: template (%s) must contain exactly one %q placeholder", ErrInvalidTemplate, scrubbed, sessionPlaceholder)
	}

	if scrubbed == "" || scrubbed == "[redacted-invalid-proxy-url]" {
		return nil, fmt.Errorf("%w: template (%s) failed credential-safe validation", ErrInvalidTemplate, scrubbed)
	}

	sample := strings.Replace(trimmed, sessionPlaceholder, sampleSessionID, 1)
	u, err := url.Parse(sample)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
		// Never include err (url.Error contains the raw URL with credentials).
		return nil, fmt.Errorf("%w: template (%s) is not a valid proxy URL", ErrInvalidTemplate, scrubbed)
	}

	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("%w: template (%s) has unsupported scheme %q", ErrInvalidTemplate, scrubbed, u.Scheme)
	}

	if portStr := u.Port(); portStr != "" {
		port, portErr := strconv.Atoi(portStr)
		if portErr != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: template (%s) has invalid port", ErrInvalidTemplate, scrubbed)
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("%w: template (%s) has empty port", ErrInvalidTemplate, scrubbed)
	}

	// Ensure substituting the session token does not alter scheme or host.
	altSample := strings.Replace(trimmed, sessionPlaceholder, "fedcba9876543210fedcba9876543210", 1)
	altU, altErr := url.Parse(altSample)
	if altErr != nil || altU.Scheme != u.Scheme || altU.Host != u.Host {
		return nil, fmt.Errorf("%w: template (%s) must place %q outside scheme and host", ErrInvalidTemplate, scrubbed, sessionPlaceholder)
	}

	return &SessionBuilder{
		template:   trimmed,
		scrubbed:   scrubbed,
		randReader: rand.Reader,
	}, nil
}

// ScrubbedTemplate returns the credential-redacted template safe for logs.
func (b *SessionBuilder) ScrubbedTemplate() string {
	if b == nil {
		return ""
	}
	return b.scrubbed
}

// NextSession generates a cryptographically random URL-safe session identifier
// (32 lowercase hex characters) and returns the corresponding proxy URL and
// session identifier.
func (b *SessionBuilder) NextSession() (proxyURL string, sessionID string, err error) {
	if b == nil || b.template == "" {
		return "", "", ErrInvalidTemplate
	}

	reader := b.randReader
	if reader == nil {
		reader = rand.Reader
	}

	var buf [SessionTokenBytes]byte
	if _, err := io.ReadFull(reader, buf[:]); err != nil {
		return "", "", fmt.Errorf("proxy: generate session token: %w", err)
	}

	sessionID = hex.EncodeToString(buf[:])
	proxyURL, err = b.BuildForSession(sessionID)
	if err != nil {
		return "", "", err
	}
	return proxyURL, sessionID, nil
}

// BuildForSession builds a proxy URL for an explicit session identifier.
// The session identifier must be 1..128 bytes containing only [a-zA-Z0-9_-].
func (b *SessionBuilder) BuildForSession(sessionID string) (string, error) {
	if b == nil || b.template == "" {
		return "", ErrInvalidTemplate
	}
	if !IsValidSessionID(sessionID) {
		return "", fmt.Errorf("%w: must be 1-%d characters matching [a-zA-Z0-9_-]", ErrInvalidSessionID, MaxSessionIDLength)
	}
	return strings.Replace(b.template, sessionPlaceholder, sessionID, 1), nil
}

// IsValidSessionID reports whether sessionID is non-empty, within
// MaxSessionIDLength, and contains only ASCII [a-zA-Z0-9_-].
func IsValidSessionID(sessionID string) bool {
	if len(sessionID) == 0 || len(sessionID) > MaxSessionIDLength {
		return false
	}
	for i := 0; i < len(sessionID); i++ {
		c := sessionID[i]
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isUpper && !isDigit && c != '_' && c != '-' {
			return false
		}
	}
	return true
}
