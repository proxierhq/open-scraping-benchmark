package config

import (
	"strings"
	"testing"
)

func lookupMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := LoadFromLookup(lookupMap(map[string]string{}))
	if err != nil {
		t.Fatalf("LoadFromLookup(empty) unexpected error: %v", err)
	}
	if cfg.APIBindAddr != "127.0.0.1:8080" {
		t.Errorf("APIBindAddr = %q, want %q", cfg.APIBindAddr, "127.0.0.1:8080")
	}
	if cfg.RunnerMode != "mock" {
		t.Errorf("RunnerMode = %q, want %q", cfg.RunnerMode, "mock")
	}
	if cfg.VerdictJudge != "none" {
		t.Errorf("VerdictJudge = %q, want %q", cfg.VerdictJudge, "none")
	}
	if cfg.JevModel != "jev-1.14.0" {
		t.Errorf("JevModel = %q, want %q", cfg.JevModel, "jev-1.14.0")
	}
	if cfg.RunnerLocation != "EU (Helsinki)" {
		t.Errorf("RunnerLocation = %q, want %q", cfg.RunnerLocation, "EU (Helsinki)")
	}
}

func TestVerdictJudgeValidation(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{
			name: "invalid judge mode",
			env: map[string]string{
				"VERDICT_JUDGE": "other",
			},
			wantErr: "invalid VERDICT_JUDGE",
		},
		{
			name: "jev requires api key",
			env: map[string]string{
				"VERDICT_JUDGE": "jev",
				"JEV_MODEL":     "jev-1.14.0",
			},
			wantErr: "TYPESAFE_API_KEY is required",
		},
		{
			name: "jev rejects jev-latest",
			env: map[string]string{
				"VERDICT_JUDGE":    "jev",
				"TYPESAFE_API_KEY": "ts_test_key",
				"JEV_MODEL":        "jev-latest",
			},
			wantErr: "*-latest",
		},
		{
			name: "jev rejects uppercase LATEST alias",
			env: map[string]string{
				"VERDICT_JUDGE":    "jev",
				"TYPESAFE_API_KEY": "ts_test_key",
				"JEV_MODEL":        "JEV-LATEST",
			},
			wantErr: "*-latest",
		},
		{
			name: "jev rejects empty model",
			env: map[string]string{
				"VERDICT_JUDGE":    "jev",
				"TYPESAFE_API_KEY": "ts_test_key",
				"JEV_MODEL":        "",
			},
			wantErr: "JEV_MODEL must be an explicit pinned model ID",
		},
		{
			name: "jev accepts pinned model with key",
			env: map[string]string{
				"VERDICT_JUDGE":    "jev",
				"TYPESAFE_API_KEY": "ts_test_key",
				"JEV_MODEL":        "jev-1.14.0",
			},
			wantErr: "",
		},
		{
			name: "jev uses default pinned model when JEV_MODEL unset",
			env: map[string]string{
				"VERDICT_JUDGE":    "jev",
				"TYPESAFE_API_KEY": "ts_test_key",
			},
			wantErr: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadFromLookup(lookupMap(tc.env))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestLiveModeProxyValidation(t *testing.T) {
	t.Run("missing proxy template fails", func(t *testing.T) {
		_, err := LoadFromLookup(lookupMap(map[string]string{
			"RUNNER_MODE": "live",
		}))
		if err == nil || !strings.Contains(err.Error(), "PROXY_URL_TEMPLATE is required") {
			t.Fatalf("expected missing PROXY_URL_TEMPLATE error, got: %v", err)
		}
	})

	t.Run("missing -session-{session} fails and scrubs credentials", func(t *testing.T) {
		_, err := LoadFromLookup(lookupMap(map[string]string{
			"RUNNER_MODE":        "live",
			"PROXY_URL_TEMPLATE": "http://secretuser:supersecretpass@proxy.example.com:8000",
		}))
		if err == nil {
			t.Fatal("expected error when -session-{session} is missing")
		}
		if !strings.Contains(err.Error(), "-session-{session}") {
			t.Errorf("error = %q, expected -session-{session} message", err.Error())
		}
		if strings.Contains(err.Error(), "secretuser") || strings.Contains(err.Error(), "supersecretpass") {
			t.Errorf("error leaked proxy credentials: %q", err.Error())
		}
	})

	t.Run("valid live proxy template succeeds", func(t *testing.T) {
		cfg, err := LoadFromLookup(lookupMap(map[string]string{
			"RUNNER_MODE":        "live",
			"PROXY_URL_TEMPLATE": "http://acct-session-{session}-country-US:pass123@proxy.example.com:8000",
		}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.RunnerMode != "live" {
			t.Errorf("RunnerMode = %q, want live", cfg.RunnerMode)
		}
	})

	t.Run("rejects session placeholder in password and scrubs credentials", func(t *testing.T) {
		_, err := LoadFromLookup(lookupMap(map[string]string{
			"RUNNER_MODE":        "live",
			"PROXY_URL_TEMPLATE": "http://secretuser:pass-session-{session}@proxy.example.com:8000",
		}))
		if err == nil {
			t.Fatal("expected error when -session-{session} is in password instead of username")
		}
		if strings.Contains(err.Error(), "secretuser") || strings.Contains(err.Error(), "pass-session-") {
			t.Errorf("error leaked proxy credentials: %q", err.Error())
		}
	})

	t.Run("rejects non-root path and omits path text in error", func(t *testing.T) {
		_, err := LoadFromLookup(lookupMap(map[string]string{
			"RUNNER_MODE":        "live",
			"PROXY_URL_TEMPLATE": "http://user-session-{session}:secretpass@proxy.example.com:8000/internal-secret-path",
		}))
		if err == nil {
			t.Fatal("expected error for non-root proxy path")
		}
		if strings.Contains(err.Error(), "secretpass") || strings.Contains(err.Error(), "internal-secret-path") {
			t.Errorf("error leaked credentials or path: %q", err.Error())
		}
	})

	t.Run("rejects multiple session placeholders", func(t *testing.T) {
		_, err := LoadFromLookup(lookupMap(map[string]string{
			"RUNNER_MODE":        "live",
			"PROXY_URL_TEMPLATE": "http://user-session-{session}-{session}:pass@proxy.example.com:8000",
		}))
		if err == nil || !strings.Contains(err.Error(), "exactly one") {
			t.Fatalf("expected exactly one placeholder error, got: %v", err)
		}
	})
}

func TestScrubProxyURL(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty",
			in:   "",
			want: "",
		},
		{
			name: "no credentials",
			in:   "http://proxy.example.com:8080",
			want: "http://proxy.example.com:8080",
		},
		{
			name: "user and password",
			in:   "http://alice-session-xyz:topsecret@proxy.example.com:8080",
			want: "http://***:***@proxy.example.com:8080",
		},
		{
			name: "template with session placeholder",
			in:   "http://acct-session-{session}-country-US:p@ssword@proxy.example.com:9000",
			want: "http://***:***@proxy.example.com:9000",
		},
		{
			name: "username only",
			in:   "socks5://tokenonly@proxy.example.com:1080",
			want: "socks5://***@proxy.example.com:1080",
		},
		{
			name: "missing scheme fails closed",
			in:   "alice:topsecret@proxy.example.com:8080",
			want: "[redacted-invalid-proxy-url]",
		},
		{
			name: "unescaped fragment delimiter in password fails closed",
			in:   "http://alice:top#secret@proxy.example.com:8080",
			want: "[redacted-invalid-proxy-url]",
		},
		{
			name: "unescaped query delimiter in password fails closed",
			in:   "http://alice:top?secret@proxy.example.com:8080",
			want: "[redacted-invalid-proxy-url]",
		},
		{
			name: "unescaped whitespace fails closed",
			in:   "http://alice:top secret@proxy.example.com:8080",
			want: "[redacted-invalid-proxy-url]",
		},
		{
			name: "bare opaque credential string fails closed",
			in:   "raw-secret-token",
			want: "[redacted-invalid-proxy-url]",
		},
		{
			name: "nonnumeric port in fallback fails closed",
			in:   "http://alice:p@ss@proxy.example.com:secretport",
			want: "[redacted-invalid-proxy-url]",
		},
		{
			name: "unicode whitespace fails closed",
			in:   "http://alice:top\u00a0secret@proxy.example.com:8080",
			want: "[redacted-invalid-proxy-url]",
		},
		{
			name: "credential text after query delimiter with earlier at fails closed",
			in:   "http://alice@proxy.example.com:8080?secret=topsecret",
			want: "[redacted-invalid-proxy-url]",
		},
		{
			name: "credential text after fragment delimiter with earlier at fails closed",
			in:   "http://alice@proxy.example.com:8080#topsecret",
			want: "[redacted-invalid-proxy-url]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ScrubProxyURL(tc.in)
			if got != tc.want {
				t.Errorf("ScrubProxyURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestTrustedProxyCIDRsParsing(t *testing.T) {
	t.Run("empty defaults to nil", func(t *testing.T) {
		cfg, err := LoadFromLookup(lookupMap(map[string]string{}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.TrustedProxyCIDRs) != 0 {
			t.Fatalf("TrustedProxyCIDRs = %v, want empty", cfg.TrustedProxyCIDRs)
		}
	})

	t.Run("parses multiple IPv4 and IPv6 CIDRs", func(t *testing.T) {
		cfg, err := LoadFromLookup(lookupMap(map[string]string{
			"TRUSTED_PROXY_CIDRS": "127.0.0.1/32, ::1/128, 10.0.0.0/8",
		}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.TrustedProxyCIDRs) != 3 {
			t.Fatalf("len(TrustedProxyCIDRs) = %d, want 3", len(cfg.TrustedProxyCIDRs))
		}
	})

	t.Run("rejects malformed CIDR", func(t *testing.T) {
		_, err := LoadFromLookup(lookupMap(map[string]string{
			"TRUSTED_PROXY_CIDRS": "127.0.0.1/32,not-a-cidr",
		}))
		if err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXY_CIDRS") {
			t.Fatalf("expected TRUSTED_PROXY_CIDRS parse error, got: %v", err)
		}
	})
}
