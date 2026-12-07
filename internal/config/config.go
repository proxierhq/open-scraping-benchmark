package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"
)

const (
	DefaultAPIBindAddr            = "127.0.0.1:8080"
	DefaultRunnerLocation         = "EU (Helsinki)"
	DefaultRunnerMode             = "mock"
	DefaultVerdictJudge           = "none"
	DefaultJevModel               = "jev-1.14.0"
	DefaultJevTimeoutMS           = 3000
	DefaultJevDailyCallCap        = 5000
	DefaultScreenshotStorageDir   = "/data/screenshots"
	DefaultScreenshotDailyTTL     = 168
	DefaultScreenshotLiveTTL      = 24
	DefaultLiveTestHostCacheHours = 24
	DefaultLiveTestIPLimitPerHour = 3
	DefaultLiveTestMaxConcurrent  = 2
	DefaultSnapshotGitBranch      = "main"
	DefaultAdapterMockURL         = "http://mock-adapter:8090"
	DefaultAdapterURLTemplate     = "http://adapter-{slug}:8090"
	DefaultDailyScheduleUTCHour   = 2
	DefaultDailyScheduleUTCMinute = 0
	DefaultEgressProxyBindAddr    = "127.0.0.1:0"

	SessionTemplateMarker = "-session-{session}"
)

// Config holds runtime configuration parsed from environment variables.
type Config struct {
	DatabaseURL string

	APIBindAddr       string
	InternalAPISecret string

	ProxyURLTemplate string

	RunnerLocation           string
	RunnerMode               string
	AdapterMockURL           string
	AdapterURLTemplate       string
	DailyScheduleUTCHour     int
	DailyScheduleUTCMinute   int
	TrustedProxyCIDRs        []netip.Prefix
	TrustCloudflareHeader    bool
	EgressProxyBindAddr      string
	EgressProxyAdvertiseAddr string

	VerdictJudge    string
	TypesafeAPIKey  string
	JevModel        string
	JevTimeoutMS    int
	JevDailyCallCap int

	ScreenshotStorageDir   string
	ScreenshotDailyTTL     int
	ScreenshotLiveTTL      int
	TurnstileSecretKey     string
	LiveTestHostCacheHours int
	LiveTestIPLimitPerHour int
	LiveTestMaxConcurrent  int

	SnapshotGitEnabled  bool
	SnapshotGitRepoURL  string
	SnapshotGitBranch   string
	SnapshotGitBotName  string
	SnapshotGitBotEmail string
	SnapshotGitToken    string
}

// Load reads and validates configuration from process environment variables.
func Load() (Config, error) {
	return LoadFromLookup(os.LookupEnv)
}

// LoadFromLookup reads and validates configuration using the provided lookup function.
func LoadFromLookup(lookup func(string) (string, bool)) (Config, error) {
	getStr := func(key, fallback string) string {
		if v, ok := lookup(key); ok {
			trimmed := strings.TrimSpace(v)
			if trimmed != "" {
				return trimmed
			}
		}
		return fallback
	}

	getInt := func(key string, fallback int) (int, error) {
		v, ok := lookup(key)
		if !ok || strings.TrimSpace(v) == "" {
			return fallback, nil
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("%s must be an integer: %w", key, err)
		}
		return parsed, nil
	}

	getBool := func(key string, fallback bool) (bool, error) {
		v, ok := lookup(key)
		if !ok || strings.TrimSpace(v) == "" {
			return fallback, nil
		}
		parsed, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return false, fmt.Errorf("%s must be a boolean: %w", key, err)
		}
		return parsed, nil
	}

	jevTimeoutMS, err := getInt("JEV_TIMEOUT_MS", DefaultJevTimeoutMS)
	if err != nil {
		return Config{}, err
	}
	jevDailyCallCap, err := getInt("JEV_DAILY_CALL_CAP", DefaultJevDailyCallCap)
	if err != nil {
		return Config{}, err
	}
	screenshotDailyTTL, err := getInt("SCREENSHOT_DAILY_TTL_HOURS", DefaultScreenshotDailyTTL)
	if err != nil {
		return Config{}, err
	}
	screenshotLiveTTL, err := getInt("SCREENSHOT_LIVE_TTL_HOURS", DefaultScreenshotLiveTTL)
	if err != nil {
		return Config{}, err
	}
	liveHostCacheHours, err := getInt("LIVE_TEST_HOST_CACHE_HOURS", DefaultLiveTestHostCacheHours)
	if err != nil {
		return Config{}, err
	}
	liveIPLimit, err := getInt("LIVE_TEST_IP_LIMIT_PER_HOUR", DefaultLiveTestIPLimitPerHour)
	if err != nil {
		return Config{}, err
	}
	liveMaxConcurrent, err := getInt("LIVE_TEST_MAX_CONCURRENT", DefaultLiveTestMaxConcurrent)
	if err != nil {
		return Config{}, err
	}
	snapshotEnabled, err := getBool("SNAPSHOT_GIT_ENABLED", false)
	if err != nil {
		return Config{}, err
	}
	dailyUTCHour, err := getInt("DAILY_SCHEDULE_UTC_HOUR", DefaultDailyScheduleUTCHour)
	if err != nil {
		return Config{}, err
	}
	dailyUTCMinute, err := getInt("DAILY_SCHEDULE_UTC_MINUTE", DefaultDailyScheduleUTCMinute)
	if err != nil {
		return Config{}, err
	}
	trustedProxyCIDRs, err := ParseTrustedProxyCIDRs(getStr("TRUSTED_PROXY_CIDRS", ""))
	if err != nil {
		return Config{}, err
	}
	trustCloudflareHeader, err := getBool("TRUST_CLOUDFLARE_HEADER", false)
	if err != nil {
		return Config{}, err
	}

	// Preserve explicit empty string for JEV_MODEL when set so empty values fail validation under VERDICT_JUDGE=jev.
	jevModel := DefaultJevModel
	if rawModel, ok := lookup("JEV_MODEL"); ok {
		jevModel = strings.TrimSpace(rawModel)
	}

	cfg := Config{
		DatabaseURL:              getStr("DATABASE_URL", ""),
		APIBindAddr:              getStr("API_BIND_ADDR", DefaultAPIBindAddr),
		InternalAPISecret:        getStr("INTERNAL_API_SECRET", ""),
		ProxyURLTemplate:         getStr("PROXY_URL_TEMPLATE", ""),
		RunnerLocation:           getStr("RUNNER_LOCATION", DefaultRunnerLocation),
		RunnerMode:               strings.ToLower(getStr("RUNNER_MODE", DefaultRunnerMode)),
		AdapterMockURL:           getStr("ADAPTER_MOCK_URL", DefaultAdapterMockURL),
		AdapterURLTemplate:       getStr("ADAPTER_URL_TEMPLATE", DefaultAdapterURLTemplate),
		DailyScheduleUTCHour:     dailyUTCHour,
		DailyScheduleUTCMinute:   dailyUTCMinute,
		TrustedProxyCIDRs:        trustedProxyCIDRs,
		TrustCloudflareHeader:    trustCloudflareHeader,
		EgressProxyBindAddr:      getStr("EGRESS_PROXY_BIND_ADDR", DefaultEgressProxyBindAddr),
		EgressProxyAdvertiseAddr: getStr("EGRESS_PROXY_ADVERTISE_ADDR", ""),
		VerdictJudge:             strings.ToLower(getStr("VERDICT_JUDGE", DefaultVerdictJudge)),
		TypesafeAPIKey:           getStr("TYPESAFE_API_KEY", ""),
		JevModel:                 jevModel,
		JevTimeoutMS:             jevTimeoutMS,
		JevDailyCallCap:          jevDailyCallCap,
		ScreenshotStorageDir:     getStr("SCREENSHOT_STORAGE_DIR", DefaultScreenshotStorageDir),
		ScreenshotDailyTTL:       screenshotDailyTTL,
		ScreenshotLiveTTL:        screenshotLiveTTL,
		TurnstileSecretKey:       getStr("TURNSTILE_SECRET_KEY", ""),
		LiveTestHostCacheHours:   liveHostCacheHours,
		LiveTestIPLimitPerHour:   liveIPLimit,
		LiveTestMaxConcurrent:    liveMaxConcurrent,
		SnapshotGitEnabled:       snapshotEnabled,
		SnapshotGitRepoURL:       getStr("SNAPSHOT_GIT_REPO_URL", ""),
		SnapshotGitBranch:        getStr("SNAPSHOT_GIT_BRANCH", DefaultSnapshotGitBranch),
		SnapshotGitBotName:       getStr("SNAPSHOT_GIT_BOT_NAME", ""),
		SnapshotGitBotEmail:      getStr("SNAPSHOT_GIT_BOT_EMAIL", ""),
		SnapshotGitToken:         getStr("SNAPSHOT_GIT_TOKEN", ""),
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks invariants across all configuration fields.
func (c Config) Validate() error {
	switch c.RunnerMode {
	case "mock", "live":
	default:
		return fmt.Errorf("invalid RUNNER_MODE %q: must be \"mock\" or \"live\"", c.RunnerMode)
	}

	switch c.VerdictJudge {
	case "none", "jev":
	default:
		return fmt.Errorf("invalid VERDICT_JUDGE %q: must be \"none\" or \"jev\"", c.VerdictJudge)
	}

	if c.VerdictJudge == "jev" {
		if strings.TrimSpace(c.TypesafeAPIKey) == "" {
			return errors.New("TYPESAFE_API_KEY is required when VERDICT_JUDGE=jev")
		}
		model := strings.TrimSpace(c.JevModel)
		if model == "" {
			return errors.New("JEV_MODEL must be an explicit pinned model ID when VERDICT_JUDGE=jev")
		}
		lowerModel := strings.ToLower(model)
		if lowerModel == "latest" || strings.HasSuffix(lowerModel, "-latest") {
			return fmt.Errorf("JEV_MODEL %q must be an explicit pinned model ID (floating *-latest aliases are not allowed)", model)
		}
	}

	if c.RunnerMode == "live" {
		if err := ValidateProxyURLTemplate(c.ProxyURLTemplate); err != nil {
			return err
		}
	}

	if c.DailyScheduleUTCHour < 0 || c.DailyScheduleUTCHour > 23 {
		return errors.New("DAILY_SCHEDULE_UTC_HOUR must be between 0 and 23")
	}
	if c.DailyScheduleUTCMinute < 0 || c.DailyScheduleUTCMinute > 59 {
		return errors.New("DAILY_SCHEDULE_UTC_MINUTE must be between 0 and 59")
	}

	if c.JevTimeoutMS <= 0 {
		return errors.New("JEV_TIMEOUT_MS must be positive")
	}
	if c.JevDailyCallCap <= 0 {
		return errors.New("JEV_DAILY_CALL_CAP must be positive")
	}
	if c.ScreenshotDailyTTL <= 0 || c.ScreenshotLiveTTL <= 0 {
		return errors.New("screenshot TTL hours must be positive")
	}
	if c.LiveTestHostCacheHours <= 0 || c.LiveTestIPLimitPerHour <= 0 || c.LiveTestMaxConcurrent <= 0 {
		return errors.New("live test limits must be positive")
	}

	return nil
}

// ParseTrustedProxyCIDRs parses a comma-separated list of CIDR prefixes (e.g.,
// "127.0.0.1/32,::1/128,173.245.48.0/20") for trusted reverse proxy hops.
func ParseTrustedProxyCIDRs(raw string) ([]netip.Prefix, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			return nil, errors.New("TRUSTED_PROXY_CIDRS contains an empty entry")
		}
		prefix, err := netip.ParsePrefix(token)
		if err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXY_CIDRS invalid CIDR %q: %w", token, err)
		}
		if prefix.Addr().Is4In6() {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

// ScrubProxyURL masks credentials (username and password) in a proxy URL or
// proxy URL template so secrets are never written to logs, errors, or responses.
// If the proxy URL or authority cannot be parsed safely, it fails closed with a
// fixed redaction placeholder so malformed inputs can never leak credentials.
func ScrubProxyURL(raw string) string {
	const redactedInvalid = "[redacted-invalid-proxy-url]"

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	// Reject any Unicode whitespace or query/fragment delimiters anywhere in proxy URLs
	// so unescaped credentials can never survive into parsed paths, queries, or fragments.
	if strings.IndexFunc(trimmed, unicode.IsSpace) != -1 || strings.ContainsAny(trimmed, "?#") {
		return redactedInvalid
	}

	const placeholder = "__SESSION_PLACEHOLDER__"
	normalized := strings.ReplaceAll(trimmed, "{session}", placeholder)

	u, err := url.Parse(normalized)
	if err == nil && u.Scheme != "" && u.Host != "" && isSafeProxyHost(u.Host) {
		if u.User == nil {
			if strings.Contains(trimmed, "@") {
				return redactedInvalid
			}
			return trimmed
		}
		_, hasPass := u.User.Password()
		u.User = nil
		redactedAuth := "***"
		if hasPass {
			redactedAuth = "***:***"
		}
		rest := strings.TrimPrefix(u.String(), u.Scheme+"://")
		rest = strings.ReplaceAll(rest, placeholder, "{session}")
		return u.Scheme + "://" + redactedAuth + "@" + rest
	}

	// Controlled fallback only for scheme://userinfo@host inputs whose userinfo
	// contains an unescaped '@' (e.g., password containing '@'), validating that
	// the extracted scheme + host parses cleanly with a valid port.
	if schemeIdx := strings.Index(trimmed, "://"); schemeIdx > 0 {
		scheme := trimmed[:schemeIdx]
		afterScheme := trimmed[schemeIdx+3:]
		pathStart := strings.IndexByte(afterScheme, '/')
		authority := afterScheme
		pathSuffix := ""
		if pathStart != -1 {
			authority = afterScheme[:pathStart]
			pathSuffix = afterScheme[pathStart:]
		}
		if atIdx := strings.LastIndex(authority, "@"); atIdx != -1 {
			userinfo := authority[:atIdx]
			host := authority[atIdx+1:]
			if !strings.Contains(host, "@") && !strings.Contains(pathSuffix, "@") {
				if parsedHostURL, hostErr := url.Parse(scheme + "://" + host + pathSuffix); hostErr == nil &&
					parsedHostURL.Scheme != "" &&
					parsedHostURL.Host == host &&
					isSafeProxyHost(parsedHostURL.Host) {
					if strings.Contains(userinfo, ":") {
						return scheme + "://***:***@" + host + pathSuffix
					}
					return scheme + "://***@" + host + pathSuffix
				}
			}
		}
	}

	return redactedInvalid
}

func isSafeProxyHost(host string) bool {
	if host == "" {
		return false
	}
	u, err := url.Parse("http://" + host)
	if err != nil || u.Hostname() == "" {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// ValidateProxyURLTemplate validates PROXY_URL_TEMPLATE with the exact same
// invariants enforced by internal/proxy.NewSessionBuilder:
//   - -session-{session} must appear strictly in the proxy username (exactly one {session})
//   - only http/https/socks5/socks5h schemes with valid host/port
//   - no non-root path, query, fragment, whitespace/control chars, or unescaped '@'
//   - all validation errors scrub credentials and omit any raw path text
func ValidateProxyURLTemplate(rawTemplate string) error {
	const (
		sessionPlaceholder = "{session}"
		sampleSessionID    = "0123456789abcdef0123456789abcdef"
		altSampleSessionID = "fedcba9876543210fedcba9876543210"
	)

	trimmed := strings.TrimSpace(rawTemplate)
	if trimmed == "" {
		return errors.New("PROXY_URL_TEMPLATE is required when RUNNER_MODE=live")
	}

	scrubbed := scrubProxyWithoutPath(trimmed)

	if strings.IndexFunc(trimmed, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) != -1 {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) must not contain whitespace or control characters", scrubbed)
	}

	if strings.ContainsAny(trimmed, "?#") {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) must not contain query or fragment delimiters", scrubbed)
	}

	if strings.Count(trimmed, "@") > 1 {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) contains unescaped '@' in credentials (percent-encode as %%40)", scrubbed)
	}

	if !strings.Contains(trimmed, SessionTemplateMarker) {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) must contain %q in username so each attempt receives a fresh session", scrubbed, SessionTemplateMarker)
	}

	if strings.Count(trimmed, sessionPlaceholder) != 1 {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) must contain exactly one %q placeholder", scrubbed, sessionPlaceholder)
	}

	if scrubbed == "" || scrubbed == "[redacted-invalid-proxy-url]" {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) failed credential-safe validation", scrubbed)
	}

	sample := strings.Replace(trimmed, sessionPlaceholder, sampleSessionID, 1)
	u, err := url.Parse(sample)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) must be a valid proxy URL with scheme and host", scrubbed)
	}

	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) has unsupported scheme %q", scrubbed, u.Scheme)
	}

	if portStr := u.Port(); portStr != "" {
		port, portErr := strconv.Atoi(portStr)
		if portErr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("PROXY_URL_TEMPLATE (%s) has invalid port", scrubbed)
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) has empty port", scrubbed)
	}

	if (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) must not include a non-root path", scrubbed)
	}

	if u.User == nil {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) must include username with %q", scrubbed, SessionTemplateMarker)
	}

	if !strings.Contains(u.User.Username(), "-session-"+sampleSessionID) {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) must place %q inside the proxy username", scrubbed, SessionTemplateMarker)
	}

	altSample := strings.Replace(trimmed, sessionPlaceholder, altSampleSessionID, 1)
	altU, altErr := url.Parse(altSample)
	if altErr != nil || altU.User == nil ||
		altU.Scheme != u.Scheme ||
		altU.Host != u.Host ||
		altU.Path != u.Path {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) must place %q strictly inside the proxy username", scrubbed, SessionTemplateMarker)
	}

	samplePass, sampleHasPass := u.User.Password()
	altPass, altHasPass := altU.User.Password()
	if sampleHasPass != altHasPass || samplePass != altPass || !strings.Contains(altU.User.Username(), "-session-"+altSampleSessionID) {
		return fmt.Errorf("PROXY_URL_TEMPLATE (%s) must place %q strictly inside the proxy username", scrubbed, SessionTemplateMarker)
	}

	return nil
}

func scrubProxyWithoutPath(raw string) string {
	scrubbed := ScrubProxyURL(raw)
	if scrubbed == "" || scrubbed == "[redacted-invalid-proxy-url]" {
		return scrubbed
	}
	schemeIdx := strings.Index(scrubbed, "://")
	if schemeIdx == -1 {
		return "[redacted-invalid-proxy-url]"
	}
	afterScheme := scrubbed[schemeIdx+3:]
	if slashIdx := strings.IndexByte(afterScheme, '/'); slashIdx != -1 {
		return scrubbed[:schemeIdx+3+slashIdx]
	}
	return scrubbed
}
