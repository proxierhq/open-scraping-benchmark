package proxy

import (
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

func TestNewSessionBuilderValidTemplates(t *testing.T) {
	cases := []struct {
		name         string
		template     string
		wantScrubbed string
	}{
		{
			name:         "http user pass",
			template:     "http://user-session-{session}:s3cr3tPass@proxy.example.com:8000",
			wantScrubbed: "http://***:***@proxy.example.com:8000",
		},
		{
			name:         "http user pass with root slash",
			template:     "http://user-session-{session}:s3cr3tPass@proxy.example.com:8000/",
			wantScrubbed: "http://***:***@proxy.example.com:8000",
		},
		{
			name:         "https user only",
			template:     "https://acct-session-{session}@proxy.example.com:8443",
			wantScrubbed: "https://***@proxy.example.com:8443",
		},
		{
			name:         "socks5h with password",
			template:     "socks5h://gw-session-{session}:mySecretToken@gw.example.net:1080",
			wantScrubbed: "socks5h://***:***@gw.example.net:1080",
		},
		{
			name:         "socks5 default port",
			template:     "socks5://gw-session-{session}:tok@gw.example.net",
			wantScrubbed: "socks5://***:***@gw.example.net",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewSessionBuilder(tc.template)
			if err != nil {
				t.Fatalf("NewSessionBuilder(%q) unexpected error: %v", tc.template, err)
			}
			if got := b.ScrubbedTemplate(); got != tc.wantScrubbed {
				t.Fatalf("ScrubbedTemplate() = %q, want %q", got, tc.wantScrubbed)
			}
		})
	}
}

func TestNewSessionBuilderRejectsMalformedWithoutLeakingCredentialsOrPaths(t *testing.T) {
	const (
		secretUser = "superSecretUser99"
		secretPass = "ultraSecretPass42"
		secretPath = "privatePathToken88"
	)

	cases := []struct {
		name     string
		template string
	}{
		{
			name:     "empty",
			template: "",
		},
		{
			name:     "whitespace only",
			template: "   \t\n ",
		},
		{
			name:     "missing session marker",
			template: "http://" + secretUser + ":" + secretPass + "@proxy.example.com:8000",
		},
		{
			name:     "password-only session marker rejected",
			template: "http://" + secretUser + ":" + secretPass + "-session-{session}@proxy.example.com:8000",
		},
		{
			name:     "path-only session marker rejected",
			template: "http://" + secretUser + ":" + secretPass + "@proxy.example.com:8000/" + secretPath + "-session-{session}",
		},
		{
			name:     "non-root path with valid username marker rejected",
			template: "http://" + secretUser + "-session-{session}:" + secretPass + "@proxy.example.com:8000/" + secretPath,
		},
		{
			name:     "duplicate session placeholder",
			template: "http://" + secretUser + "-session-{session}:" + secretPass + "-{session}@proxy.example.com:8000",
		},
		{
			name:     "unsupported scheme",
			template: "ftp://" + secretUser + "-session-{session}:" + secretPass + "@proxy.example.com:21",
		},
		{
			name:     "missing host",
			template: "http://" + secretUser + "-session-{session}:" + secretPass + "@",
		},
		{
			name:     "invalid port out of range",
			template: "http://" + secretUser + "-session-{session}:" + secretPass + "@proxy.example.com:99999",
		},
		{
			name:     "empty trailing colon port",
			template: "http://" + secretUser + "-session-{session}:" + secretPass + "@proxy.example.com:",
		},
		{
			name:     "query delimiter",
			template: "http://" + secretUser + "-session-{session}:" + secretPass + "@proxy.example.com:8000?foo=bar",
		},
		{
			name:     "fragment delimiter",
			template: "http://" + secretUser + "-session-{session}:" + secretPass + "@proxy.example.com:8000#frag",
		},
		{
			name:     "embedded whitespace",
			template: "http://" + secretUser + "-session-{session}:" + secretPass + "@proxy.example.com:8000 extra",
		},
		{
			name:     "control character",
			template: "http://" + secretUser + "-session-{session}:" + secretPass + "\x00@proxy.example.com:8000",
		},
		{
			name:     "session placeholder inside host",
			template: "http://" + secretUser + ":" + secretPass + "@node-session-{session}.proxy.example.com:8000",
		},
		{
			name:     "unescaped at sign in password fails closed",
			template: "http://" + secretUser + "-session-{session}:" + secretPass + "@extra@proxy.example.com:8000",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewSessionBuilder(tc.template)
			if err == nil {
				t.Fatalf("NewSessionBuilder(%q) expected error, got builder %+v", tc.template, b)
			}
			if !errors.Is(err, ErrInvalidTemplate) {
				t.Fatalf("expected ErrInvalidTemplate, got: %v", err)
			}
			msg := err.Error()
			if strings.Contains(msg, secretUser) || strings.Contains(msg, secretPass) || strings.Contains(msg, secretPath) {
				t.Fatalf("error leaked credentials or raw path: %q", msg)
			}
		})
	}
}

func TestNextSessionGeneratesUniqueSubstitutedSessions(t *testing.T) {
	b, err := NewSessionBuilder("http://proxyuser-session-{session}:proxypass@gate.example.com:9000")
	if err != nil {
		t.Fatalf("NewSessionBuilder: %v", err)
	}

	const count = 64
	seenIDs := make(map[string]struct{}, count)
	seenURLs := make(map[string]struct{}, count)

	for i := 0; i < count; i++ {
		proxyURL, sessionID, err := b.NextSession()
		if err != nil {
			t.Fatalf("NextSession() iteration %d failed: %v", i, err)
		}
		if len(sessionID) != SessionTokenBytes*2 {
			t.Fatalf("sessionID length = %d, want %d (%q)", len(sessionID), SessionTokenBytes*2, sessionID)
		}
		if !IsValidSessionID(sessionID) {
			t.Fatalf("sessionID %q is not valid", sessionID)
		}
		if strings.Contains(proxyURL, "{session}") {
			t.Fatalf("proxyURL still contains placeholder: %q", proxyURL)
		}
		if _, dup := seenIDs[sessionID]; dup {
			t.Fatalf("duplicate sessionID generated: %q", sessionID)
		}
		if _, dup := seenURLs[proxyURL]; dup {
			t.Fatalf("duplicate proxyURL generated: %q", proxyURL)
		}
		seenIDs[sessionID] = struct{}{}
		seenURLs[proxyURL] = struct{}{}

		parsed, err := url.Parse(proxyURL)
		if err != nil {
			t.Fatalf("generated proxyURL failed url.Parse: %v", err)
		}
		if gotUser := parsed.User.Username(); gotUser != "proxyuser-session-"+sessionID {
			t.Fatalf("parsed username = %q, want %q", gotUser, "proxyuser-session-"+sessionID)
		}
		if gotPass, ok := parsed.User.Password(); !ok || gotPass != "proxypass" {
			t.Fatalf("parsed password = (%q, %v), want (%q, true)", gotPass, ok, "proxypass")
		}
		if parsed.Host != "gate.example.com:9000" {
			t.Fatalf("parsed host = %q, want gate.example.com:9000", parsed.Host)
		}
	}
}

func TestBuildForSessionValidation(t *testing.T) {
	b, err := NewSessionBuilder("http://u-session-{session}:p@gate.example.com:8080")
	if err != nil {
		t.Fatalf("NewSessionBuilder: %v", err)
	}

	got, err := b.BuildForSession("Run_2026-abcXYZ09")
	if err != nil {
		t.Fatalf("BuildForSession valid ID failed: %v", err)
	}
	want := "http://u-session-Run_2026-abcXYZ09:p@gate.example.com:8080"
	if got != want {
		t.Fatalf("BuildForSession() = %q, want %q", got, want)
	}

	invalidIDs := []string{
		"",
		strings.Repeat("a", MaxSessionIDLength+1),
		"bad space",
		"bad@evil.com",
		"bad:pass",
		"bad/path",
		"bad?query",
		"bad#frag",
		"bad\nline",
		"bad.dot",
		"bad%20pct",
	}
	for _, id := range invalidIDs {
		if _, err := b.BuildForSession(id); !errors.Is(err, ErrInvalidSessionID) {
			t.Errorf("BuildForSession(%q) error = %v, want ErrInvalidSessionID", id, err)
		}
	}
}

func TestSessionBuilderEntropyAndNilGuards(t *testing.T) {
	var nilBuilder *SessionBuilder
	if _, _, err := nilBuilder.NextSession(); !errors.Is(err, ErrInvalidTemplate) {
		t.Fatalf("nil NextSession() error = %v, want ErrInvalidTemplate", err)
	}
	if _, err := nilBuilder.BuildForSession("abc"); !errors.Is(err, ErrInvalidTemplate) {
		t.Fatalf("nil BuildForSession() error = %v, want ErrInvalidTemplate", err)
	}
	if got := nilBuilder.ScrubbedTemplate(); got != "" {
		t.Fatalf("nil ScrubbedTemplate() = %q, want empty", got)
	}

	b, err := NewSessionBuilder("http://u-session-{session}:p@gate.example.com:8080")
	if err != nil {
		t.Fatalf("NewSessionBuilder: %v", err)
	}
	b.randReader = failingReader{}
	if _, _, err := b.NextSession(); err == nil {
		t.Fatal("expected error when entropy source fails")
	}
}
