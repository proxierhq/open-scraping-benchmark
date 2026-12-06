package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

const (
	// DefaultMaxRedirects caps redirect chains re-validated by Validator.
	DefaultMaxRedirects = 5

	maxHostnameLength = 253
	maxLabelLength    = 63
)

var (
	// ErrInvalidURL indicates a syntactically invalid or empty URL/hostname.
	ErrInvalidURL = errors.New("ssrf: invalid target URL")

	// ErrUnsupportedScheme indicates a scheme other than http or https.
	ErrUnsupportedScheme = errors.New("ssrf: unsupported URL scheme")

	// ErrUserinfoNotAllowed indicates embedded credentials (user:pass@host).
	ErrUserinfoNotAllowed = errors.New("ssrf: embedded userinfo is not allowed")

	// ErrDisallowedPort indicates an explicit port other than 80 (http) or 443 (https).
	ErrDisallowedPort = errors.New("ssrf: disallowed target port")

	// ErrIPAddressNotAllowed indicates a raw IP address literal was provided as host.
	ErrIPAddressNotAllowed = errors.New("ssrf: literal IP address hosts are not allowed")

	// ErrRestrictedDomain indicates a restricted TLD or single-label hostname.
	ErrRestrictedDomain = errors.New("ssrf: restricted target domain")

	// ErrBlocklistedDomain indicates a domain matched the configured blocklist.
	ErrBlocklistedDomain = errors.New("ssrf: target domain is blocklisted")

	// ErrDNSResolutionFailed indicates DNS lookup failed or returned no addresses.
	ErrDNSResolutionFailed = errors.New("ssrf: DNS resolution failed")

	// ErrDisallowedIP indicates a resolved IP is private, loopback, reserved, or non-public.
	ErrDisallowedIP = errors.New("ssrf: disallowed target IP address")

	// ErrTooManyRedirects indicates a redirect chain exceeded the configured maximum.
	ErrTooManyRedirects = errors.New("ssrf: too many redirects")
)

var restrictedTLDs = map[string]struct{}{
	"gov":       {},
	"mil":       {},
	"local":     {},
	"internal":  {},
	"localhost": {},
	"arpa":      {},
	"onion":     {},
}

var knownSchemes = map[string]struct{}{
	"http":       {},
	"https":      {},
	"ftp":        {},
	"ftps":       {},
	"file":       {},
	"gopher":     {},
	"data":       {},
	"javascript": {},
	"mailto":     {},
	"ws":         {},
	"wss":        {},
	"ssh":        {},
	"telnet":     {},
	"dict":       {},
	"ldap":       {},
	"ldaps":      {},
	"blob":       {},
	"about":      {},
	"chrome":     {},
	"view-source": {},
}

// NormalizedTarget holds the canonicalized URL, scheme, hostname, and port.
type NormalizedTarget struct {
	URL    string
	Scheme string
	Host   string
	Port   string
}

// BlocklistMatcher checks whether a normalized domain is blocklisted.
type BlocklistMatcher interface {
	IsBlocklisted(ctx context.Context, host string) (bool, error)
}

// Resolver resolves a hostname to IP addresses. *net.Resolver implements this interface.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// NormalizeTarget parses and canonicalizes a bare domain or HTTP(S) URL.
// Bare domains default to https://. Fragments are stripped, hostnames are
// lowercased and IDNA/punycode-normalized, and non-HTTP(S) schemes, userinfo,
// control characters/whitespace, literal IP hosts, and ports other than
// 80 (http) / 443 (https) are rejected.
func NormalizeTarget(rawInput string) (NormalizedTarget, error) {
	if rawInput == "" {
		return NormalizedTarget{}, fmt.Errorf("%w: target is empty", ErrInvalidURL)
	}

	if strings.IndexFunc(rawInput, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) != -1 {
		return NormalizedTarget{}, fmt.Errorf("%w: target contains whitespace or control characters", ErrInvalidURL)
	}

	// Reject scheme-relative or path-only inputs before defaulting scheme.
	if strings.HasPrefix(rawInput, "/") {
		return NormalizedTarget{}, fmt.Errorf("%w: relative or scheme-relative URLs are not allowed", ErrInvalidURL)
	}

	candidate, err := attachDefaultScheme(rawInput)
	if err != nil {
		return NormalizedTarget{}, err
	}

	// Reject backslashes before query/fragment to prevent parser-differential SSRF.
	beforeQF := candidate
	if idx := strings.IndexAny(beforeQF, "?#"); idx != -1 {
		beforeQF = beforeQF[:idx]
	}
	if strings.ContainsRune(beforeQF, '\\') {
		return NormalizedTarget{}, fmt.Errorf("%w: backslashes are not allowed in URL authority or path", ErrInvalidURL)
	}

	u, err := url.Parse(candidate)
	if err != nil {
		return NormalizedTarget{}, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return NormalizedTarget{}, fmt.Errorf("%w: %q", ErrUnsupportedScheme, u.Scheme)
	}

	if u.Opaque != "" {
		return NormalizedTarget{}, fmt.Errorf("%w: opaque URLs are not allowed", ErrInvalidURL)
	}

	if u.User != nil {
		return NormalizedTarget{}, ErrUserinfoNotAllowed
	}

	if u.Host == "" {
		return NormalizedTarget{}, fmt.Errorf("%w: missing host", ErrInvalidURL)
	}

	// Reject malformed trailing empty port (e.g., https://example.com:).
	if strings.HasSuffix(u.Host, ":") {
		return NormalizedTarget{}, fmt.Errorf("%w: empty port", ErrDisallowedPort)
	}

	rawHost := u.Hostname()
	rawPort := u.Port()

	port, err := validatePort(scheme, rawPort)
	if err != nil {
		return NormalizedTarget{}, err
	}

	normalizedHost, err := NormalizeHostname(rawHost)
	if err != nil {
		return NormalizedTarget{}, err
	}

	u.Scheme = scheme
	u.Host = normalizedHost // default port 80/443 omitted in canonical URL
	u.Fragment = ""
	u.RawFragment = ""

	return NormalizedTarget{
		URL:    u.String(),
		Scheme: scheme,
		Host:   normalizedHost,
		Port:   port,
	}, nil
}

func attachDefaultScheme(rawInput string) (string, error) {
	// Check for explicit scheme:// before the first path/query/fragment delimiter.
	delimIdx := strings.IndexAny(rawInput, "/?#")
	schemeDelim := strings.Index(rawInput, "://")
	if schemeDelim != -1 && (delimIdx == -1 || schemeDelim < delimIdx) {
		scheme := strings.ToLower(rawInput[:schemeDelim])
		if scheme != "http" && scheme != "https" {
			return "", fmt.Errorf("%w: %q", ErrUnsupportedScheme, rawInput[:schemeDelim])
		}
		return rawInput, nil
	}

	// Inspect the authority-like prefix before the first '/', '?', or '#'.
	head := rawInput
	if delimIdx != -1 {
		head = rawInput[:delimIdx]
	}

	// Bracketed IPv6 literal (e.g., [::1] or [::1]:443) -> prepend https:// so
	// IP literal rejection fires cleanly.
	if strings.HasPrefix(head, "[") {
		return "https://" + rawInput, nil
	}

	if colonIdx := strings.IndexByte(head, ':'); colonIdx != -1 {
		left := head[:colonIdx]
		right := head[colonIdx+1:]

		// Known schemes without "://" (e.g., data:, javascript:, mailto:, file:, http:foo)
		// are always unsupported or malformed schemes.
		if _, isScheme := knownSchemes[strings.ToLower(left)]; isScheme {
			return "", fmt.Errorf("%w: %q", ErrUnsupportedScheme, left)
		}

		// Reject embedded userinfo like user:pass@example.com explicitly.
		if strings.ContainsRune(right, '@') {
			return "", ErrUserinfoNotAllowed
		}

		// Bare host:port (e.g., example.com:443 or example.com:8080) defaults to https://
		// so port validation applies cleanly.
		if isBareHostPort(left, right) {
			return "https://" + rawInput, nil
		}

		// Otherwise treat prefix before ':' as an unsupported or malformed scheme
		// (e.g., data:..., javascript:..., file:/etc/passwd, mailto:..., http:example.com).
		return "", fmt.Errorf("%w: %q", ErrUnsupportedScheme, left)
	}

	return "https://" + rawInput, nil
}

func isBareHostPort(left, right string) bool {
	if left == "" || right == "" {
		return false
	}
	if _, isScheme := knownSchemes[strings.ToLower(left)]; isScheme {
		return false
	}
	for i := 0; i < len(right); i++ {
		if right[i] < '0' || right[i] > '9' {
			return false
		}
	}
	return strings.ContainsRune(left, '.') || strings.EqualFold(left, "localhost")
}

func validatePort(scheme, rawPort string) (string, error) {
	switch scheme {
	case "http":
		if rawPort == "" || rawPort == "80" {
			return "80", nil
		}
		return "", fmt.Errorf("%w: port %q is not allowed for http (only 80)", ErrDisallowedPort, rawPort)
	case "https":
		if rawPort == "" || rawPort == "443" {
			return "443", nil
		}
		return "", fmt.Errorf("%w: port %q is not allowed for https (only 443)", ErrDisallowedPort, rawPort)
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedScheme, scheme)
	}
}

// NormalizeHostname lowercases, IDNA/punycode-normalizes, and validates a
// hostname. Literal IP addresses (including IPv4, IPv6, fullwidth Unicode IPs,
// and octal/hex/integer IPv4 encodings) are rejected.
func NormalizeHostname(rawHost string) (string, error) {
	if rawHost == "" {
		return "", fmt.Errorf("%w: empty hostname", ErrInvalidURL)
	}

	if strings.IndexFunc(rawHost, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) != -1 {
		return "", fmt.Errorf("%w: hostname contains whitespace or control characters", ErrInvalidURL)
	}

	// Reject raw IPv6/IPv4 literals before IDNA conversion.
	if strings.ContainsRune(rawHost, ':') {
		return "", fmt.Errorf("%w: %q", ErrIPAddressNotAllowed, rawHost)
	}
	if _, err := netip.ParseAddr(rawHost); err == nil {
		return "", fmt.Errorf("%w: %q", ErrIPAddressNotAllowed, rawHost)
	}

	// Reject multiple trailing dots (e.g., example.com..), strip at most one FQDN dot.
	host := rawHost
	if strings.HasSuffix(host, ".") {
		host = strings.TrimSuffix(host, ".")
		if strings.HasSuffix(host, ".") {
			return "", fmt.Errorf("%w: invalid trailing dots in hostname", ErrInvalidURL)
		}
	}
	if host == "" || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return "", fmt.Errorf("%w: invalid hostname %q", ErrInvalidURL, rawHost)
	}

	asciiHost, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", fmt.Errorf("%w: IDNA normalization failed: %v", ErrInvalidURL, err)
	}

	asciiHost = strings.ToLower(asciiHost)
	if strings.HasSuffix(asciiHost, ".") {
		asciiHost = strings.TrimSuffix(asciiHost, ".")
		if strings.HasSuffix(asciiHost, ".") {
			return "", fmt.Errorf("%w: invalid trailing dots in hostname", ErrInvalidURL)
		}
	}
	if asciiHost == "" || len(asciiHost) > maxHostnameLength || strings.HasPrefix(asciiHost, ".") || strings.Contains(asciiHost, "..") {
		return "", fmt.Errorf("%w: invalid normalized hostname", ErrInvalidURL)
	}

	// Catch IP literals revealed by Unicode/fullwidth mapping (e.g., １２７。０。０。１).
	if _, err := netip.ParseAddr(asciiHost); err == nil {
		return "", fmt.Errorf("%w: %q", ErrIPAddressNotAllowed, asciiHost)
	}

	labels := strings.Split(asciiHost, ".")
	if isNumericIPLiteral(labels) {
		return "", fmt.Errorf("%w: %q", ErrIPAddressNotAllowed, asciiHost)
	}

	for _, label := range labels {
		if !isValidDNSLabel(label) {
			return "", fmt.Errorf("%w: invalid hostname label %q", ErrInvalidURL, label)
		}
	}

	return asciiHost, nil
}

// isNumericIPLiteral detects alternate IPv4 literal forms such as integer
// (2130706433), hex (0x7f000001 / 0x7f.0.0.1), octal (0177.0.0.1), or
// shorthand (127.1) where every label parses as an unsigned integer literal.
func isNumericIPLiteral(labels []string) bool {
	if len(labels) == 0 || len(labels) > 4 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
		if _, err := strconv.ParseUint(label, 0, 64); err != nil {
			return false
		}
	}
	return true
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > maxLabelLength {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

// DomainCandidates returns host followed by each parent domain suffix
// (e.g., "a.b.example.com" -> ["a.b.example.com", "b.example.com", "example.com", "com"]).
func DomainCandidates(host string) []string {
	if host == "" {
		return nil
	}
	var out []string
	cur := host
	for {
		out = append(out, cur)
		dot := strings.IndexByte(cur, '.')
		if dot == -1 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
	}
	return out
}

// StaticBlocklist is an in-memory BlocklistMatcher supporting exact host and
// parent domain suffix matching.
type StaticBlocklist struct {
	domains map[string]struct{}
}

// NewStaticBlocklist creates a StaticBlocklist from domain entries.
// Leading "*." or "." prefixes and trailing "." are normalized automatically.
func NewStaticBlocklist(domains ...string) *StaticBlocklist {
	set := make(map[string]struct{}, len(domains))
	for _, raw := range domains {
		d := strings.TrimSpace(raw)
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" {
			continue
		}
		if normalized, err := NormalizeHostname(d); err == nil {
			set[normalized] = struct{}{}
		} else {
			set[strings.ToLower(d)] = struct{}{}
		}
	}
	return &StaticBlocklist{domains: set}
}

// IsBlocklisted reports whether host or any of its parent domains is present in the blocklist.
func (b *StaticBlocklist) IsBlocklisted(_ context.Context, host string) (bool, error) {
	if b == nil || len(b.domains) == 0 {
		return false, nil
	}
	normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, candidate := range DomainCandidates(normalized) {
		if _, ok := b.domains[candidate]; ok {
			return true, nil
		}
	}
	return false, nil
}

// PolicyChecker enforces domain-level restrictions (restricted TLDs,
// single-label hostnames, and pluggable blocklists).
type PolicyChecker struct {
	blocklist BlocklistMatcher
}

// NewPolicyChecker constructs a PolicyChecker with an optional BlocklistMatcher.
func NewPolicyChecker(blocklist BlocklistMatcher) *PolicyChecker {
	return &PolicyChecker{blocklist: blocklist}
}

// CheckHost normalizes host and checks it against restricted TLDs, single-label
// rules, and the configured BlocklistMatcher (matching exact host and parent
// domain suffixes).
func (p *PolicyChecker) CheckHost(ctx context.Context, host string) error {
	normalized, err := NormalizeHostname(host)
	if err != nil {
		return err
	}

	if !strings.ContainsRune(normalized, '.') {
		return fmt.Errorf("%w: single-label hostname %q is not allowed", ErrRestrictedDomain, normalized)
	}

	lastDot := strings.LastIndexByte(normalized, '.')
	tld := normalized[lastDot+1:]
	if _, restricted := restrictedTLDs[tld]; restricted {
		return fmt.Errorf("%w: TLD .%s is not allowed", ErrRestrictedDomain, tld)
	}

	if p != nil && p.blocklist != nil {
		for _, candidate := range DomainCandidates(normalized) {
			blocked, err := p.blocklist.IsBlocklisted(ctx, candidate)
			if err != nil {
				return fmt.Errorf("ssrf: blocklist lookup for %q: %w", normalized, err)
			}
			if blocked {
				return fmt.Errorf("%w: %q matched blocklist rule %q", ErrBlocklistedDomain, normalized, candidate)
			}
		}
	}

	return nil
}

// ValidatorOptions configures a Validator.
type ValidatorOptions struct {
	Resolver     Resolver
	Blocklist    BlocklistMatcher
	MaxRedirects int
}

// Validator performs full URL normalization, domain policy enforcement,
// post-DNS IP guarding, and HTTP redirect hop re-validation.
type Validator struct {
	policy       *PolicyChecker
	resolver     Resolver
	maxRedirects int
}

// NewValidator constructs a Validator with safe defaults (net.DefaultResolver
// and DefaultMaxRedirects = 5).
func NewValidator(opts ValidatorOptions) *Validator {
	res := opts.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	maxRedirects := opts.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = DefaultMaxRedirects
	}
	return &Validator{
		policy:       NewPolicyChecker(opts.Blocklist),
		resolver:     res,
		maxRedirects: maxRedirects,
	}
}

// CheckPolicy validates a hostname against restricted TLD and blocklist policies
// without performing DNS resolution.
func (v *Validator) CheckPolicy(ctx context.Context, host string) error {
	return v.policy.CheckHost(ctx, host)
}

// ValidateHost enforces hostname normalization, domain policy, and post-DNS IP
// validation. Every resolved IP must be a globally routable public unicast IP;
// empty DNS responses or any single disallowed IP cause rejection.
func (v *Validator) ValidateHost(ctx context.Context, host string) ([]netip.Addr, error) {
	normalized, err := NormalizeHostname(host)
	if err != nil {
		return nil, err
	}

	if err := v.policy.CheckHost(ctx, normalized); err != nil {
		return nil, err
	}

	ipAddrs, err := v.resolver.LookupIPAddr(ctx, normalized)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDNSResolutionFailed, err)
	}
	if len(ipAddrs) == 0 {
		return nil, fmt.Errorf("%w: no IP addresses returned for %q", ErrDNSResolutionFailed, normalized)
	}

	validated := make([]netip.Addr, 0, len(ipAddrs))
	for _, ipAddr := range ipAddrs {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return nil, fmt.Errorf("%w: invalid IP returned for %q", ErrDisallowedIP, normalized)
		}
		if ipAddr.Zone != "" {
			addr = addr.WithZone(ipAddr.Zone)
		}
		if err := ValidateAddr(addr); err != nil {
			return nil, err
		}
		validated = append(validated, addr.Unmap())
	}

	return validated, nil
}

// ValidateURL normalizes rawURL, enforces domain policy, and performs post-DNS
// IP validation on the target host.
func (v *Validator) ValidateURL(ctx context.Context, rawURL string) (NormalizedTarget, []netip.Addr, error) {
	target, err := NormalizeTarget(rawURL)
	if err != nil {
		return NormalizedTarget{}, nil, err
	}

	addrs, err := v.ValidateHost(ctx, target.Host)
	if err != nil {
		return NormalizedTarget{}, nil, err
	}

	return target, addrs, nil
}

// ValidateRedirectHop enforces the redirect limit and re-runs full target
// normalization, policy checks, and post-DNS IP validation for a redirect hop.
// redirectCount is the 1-based redirect hop count (e.g., len(via) in http.Client.CheckRedirect).
func (v *Validator) ValidateRedirectHop(ctx context.Context, targetURL string, redirectCount int) (NormalizedTarget, []netip.Addr, error) {
	if redirectCount > v.maxRedirects {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: exceeded limit of %d", ErrTooManyRedirects, v.maxRedirects)
	}
	return v.ValidateURL(ctx, targetURL)
}

// CheckRedirect returns an http.Client.CheckRedirect callback that enforces
// MaxRedirects and re-validates every redirect hop through normalization,
// domain policy, blocklist, and post-DNS IP checks.
func (v *Validator) CheckRedirect(ctx context.Context) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		checkCtx := ctx
		if checkCtx == nil {
			checkCtx = req.Context()
		}
		if err := checkCtx.Err(); err != nil {
			return err
		}
		if req.URL == nil {
			return fmt.Errorf("%w: redirect target URL is nil", ErrInvalidURL)
		}
		_, _, err := v.ValidateRedirectHop(checkCtx, req.URL.String(), len(via))
		return err
	}
}
