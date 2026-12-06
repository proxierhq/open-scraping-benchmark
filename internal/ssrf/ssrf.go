package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"
)

const (
	// DefaultMaxRedirects caps redirect chains re-validated by Validator.
	DefaultMaxRedirects = 5

	defaultDialTimeout   = 10 * time.Second
	defaultDialKeepAlive = 30 * time.Second
	defaultHTTPTimeout   = 30 * time.Second

	maxHostnameLength = 253
	maxLabelLength    = 63
)

var (
	// ErrInvalidURL indicates a syntactically invalid or empty URL/hostname.
	ErrInvalidURL = errors.New("ssrf: invalid target URL")

	// ErrUnsupportedScheme indicates a scheme other than http or https.
	ErrUnsupportedScheme = errors.New("ssrf: unsupported URL scheme")

	// ErrDisallowedPort indicates an explicit port other than 80 (http) or 443 (https).
	ErrDisallowedPort = errors.New("ssrf: disallowed target port")

	// ErrIPAddressNotAllowed indicates a raw or legacy numeric IP address literal was provided as host.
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
	"http":        {},
	"https":       {},
	"ftp":         {},
	"ftps":        {},
	"file":        {},
	"gopher":      {},
	"data":        {},
	"javascript":  {},
	"mailto":      {},
	"ws":          {},
	"wss":         {},
	"ssh":         {},
	"telnet":      {},
	"dict":        {},
	"ldap":        {},
	"ldaps":       {},
	"blob":        {},
	"about":       {},
	"chrome":      {},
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

// DialContextFunc matches net.Dialer.DialContext for injectable transport dialing.
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// NormalizeTarget parses and canonicalizes a bare domain or HTTP(S) URL.
// Bare domains default to https://. Fragments and embedded userinfo credentials
// are stripped, hostnames are lowercased and IDNA/punycode-normalized, and
// non-HTTP(S) schemes, whitespace/control chars, backslashes, literal/legacy
// numeric IP hosts, and ports other than 80 (http) / 443 (https) are rejected.
// All returned errors are input-free so credentials or raw URLs are never echoed.
func NormalizeTarget(rawInput string) (NormalizedTarget, error) {
	if rawInput == "" {
		return NormalizedTarget{}, fmt.Errorf("%w: target is empty", ErrInvalidURL)
	}

	if hasSpaceOrControl(rawInput) {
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
		// Never wrap url.Parse err directly: *url.Error embeds raw input / credentials.
		return NormalizedTarget{}, fmt.Errorf("%w: malformed URL", ErrInvalidURL)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return NormalizedTarget{}, fmt.Errorf("%w: only http and https are allowed", ErrUnsupportedScheme)
	}

	if u.Opaque != "" {
		return NormalizedTarget{}, fmt.Errorf("%w: opaque URLs are not allowed", ErrInvalidURL)
	}

	// Strip embedded credentials so normalized targets and redirects never carry userinfo.
	u.User = nil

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

func hasSpaceOrControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) != -1
}

func hasAbsoluteHTTPSScheme(raw string) (scheme string, hasScheme bool) {
	delimIdx := strings.IndexAny(raw, "/?#")
	schemeDelim := strings.Index(raw, "://")
	if schemeDelim == -1 || (delimIdx != -1 && schemeDelim >= delimIdx) {
		return "", false
	}
	return strings.ToLower(raw[:schemeDelim]), true
}

func attachDefaultScheme(rawInput string) (string, error) {
	if scheme, ok := hasAbsoluteHTTPSScheme(rawInput); ok {
		if scheme != "http" && scheme != "https" {
			return "", fmt.Errorf("%w: only http and https are allowed", ErrUnsupportedScheme)
		}
		return rawInput, nil
	}

	// Inspect the authority-like prefix before the first '/', '?', or '#'.
	delimIdx := strings.IndexAny(rawInput, "/?#")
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
			return "", fmt.Errorf("%w: only http and https are allowed", ErrUnsupportedScheme)
		}

		// Bare user:pass@host inputs default to https:// so userinfo is parsed and stripped.
		if strings.ContainsRune(right, '@') {
			return "https://" + rawInput, nil
		}

		// Bare host:port (e.g., example.com:443 or example.com:8080) defaults to https://
		// so port validation applies cleanly.
		if isBareHostPort(left, right) {
			return "https://" + rawInput, nil
		}

		// Otherwise treat prefix before ':' as an unsupported or malformed scheme.
		return "", fmt.Errorf("%w: only http and https are allowed", ErrUnsupportedScheme)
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
	return strings.ContainsRune(left, '.') ||
		strings.EqualFold(left, "localhost") ||
		isNumericOrHexLabel(strings.ToLower(left))
}

func validatePort(scheme, rawPort string) (string, error) {
	switch scheme {
	case "http":
		if rawPort == "" || rawPort == "80" {
			return "80", nil
		}
		return "", fmt.Errorf("%w: only port 80 is allowed for http", ErrDisallowedPort)
	case "https":
		if rawPort == "" || rawPort == "443" {
			return "443", nil
		}
		return "", fmt.Errorf("%w: only port 443 is allowed for https", ErrDisallowedPort)
	default:
		return "", fmt.Errorf("%w: only http and https are allowed", ErrUnsupportedScheme)
	}
}

// NormalizeHostname lowercases, IDNA/punycode-normalizes, and validates a
// hostname. Literal IP addresses (IPv4, IPv6, fullwidth Unicode IPs, and
// WHATWG/browser-recognized legacy numeric/octal/hex/shorthand IPv4 forms)
// are rejected.
func NormalizeHostname(rawHost string) (string, error) {
	if rawHost == "" {
		return "", fmt.Errorf("%w: empty hostname", ErrInvalidURL)
	}

	if hasSpaceOrControl(rawHost) {
		return "", fmt.Errorf("%w: hostname contains whitespace or control characters", ErrInvalidURL)
	}

	// Reject raw IPv6/IPv4 literals before IDNA conversion.
	if strings.ContainsRune(rawHost, ':') {
		return "", fmt.Errorf("%w: IPv6 literal is not allowed", ErrIPAddressNotAllowed)
	}
	if _, err := netip.ParseAddr(rawHost); err == nil {
		return "", fmt.Errorf("%w: IPv4 literal is not allowed", ErrIPAddressNotAllowed)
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
		return "", fmt.Errorf("%w: invalid hostname", ErrInvalidURL)
	}

	asciiHost, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", fmt.Errorf("%w: IDNA normalization failed", ErrInvalidURL)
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
		return "", fmt.Errorf("%w: IP literal is not allowed", ErrIPAddressNotAllowed)
	}

	labels := strings.Split(asciiHost, ".")
	if isLegacyIPv4OrNumericTLD(labels) {
		return "", fmt.Errorf("%w: numeric or legacy IPv4 host is not allowed", ErrIPAddressNotAllowed)
	}

	for _, label := range labels {
		if !isValidDNSLabel(label) {
			return "", fmt.Errorf("%w: invalid hostname label", ErrInvalidURL)
		}
	}

	return asciiHost, nil
}

// isLegacyIPv4OrNumericTLD rejects WHATWG/browser-recognized legacy IPv4 forms
// (decimal/octal/hex/shorthand such as 0x7f.1, 0177.0.0.1, 127.1, 127.0.1,
// 0x7f000001, 2130706433, 127.0.0.0x, 08.0.0.1) as well as any host whose
// final label ends in a number per the WHATWG URL Standard §3.5.
func isLegacyIPv4OrNumericTLD(labels []string) bool {
	if len(labels) == 0 {
		return false
	}

	// WHATWG "ends in a number" checker: no valid public TLD is purely numeric
	// or a 0x-prefixed hexadecimal token (including bare "0x").
	if isNumericOrHexLabel(labels[len(labels)-1]) {
		return true
	}

	if len(labels) <= 4 {
		allNumeric := true
		for _, label := range labels {
			if !isNumericOrHexLabel(label) {
				allNumeric = false
				break
			}
		}
		if allNumeric {
			return true
		}
	}

	return false
}

// isNumericOrHexLabel reports whether label (already lowercased) is all ASCII
// digits ([0-9]+) or a hexadecimal token (0x[0-9a-f]*, including bare "0x").
func isNumericOrHexLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") {
		for i := 2; i < len(label); i++ {
			c := label[i]
			isDigit := c >= '0' && c <= '9'
			isHex := c >= 'a' && c <= 'f'
			if !isDigit && !isHex {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(label); i++ {
		if label[i] < '0' || label[i] > '9' {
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
	DialContext  DialContextFunc
}

// Validator performs full URL normalization, domain policy enforcement,
// post-DNS IP guarding, DNS-rebinding-safe connection pinning, and HTTP
// redirect hop re-validation.
type Validator struct {
	policy       *PolicyChecker
	resolver     Resolver
	maxRedirects int
	dialContext  DialContextFunc
}

// NewValidator constructs a Validator with safe defaults (net.DefaultResolver,
// DefaultMaxRedirects = 5, and a standard net.Dialer).
func NewValidator(opts ValidatorOptions) *Validator {
	res := opts.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	maxRedirects := opts.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = DefaultMaxRedirects
	}
	dialFn := opts.DialContext
	if dialFn == nil {
		d := &net.Dialer{
			Timeout:   defaultDialTimeout,
			KeepAlive: defaultDialKeepAlive,
		}
		dialFn = d.DialContext
	}
	return &Validator{
		policy:       NewPolicyChecker(opts.Blocklist),
		resolver:     res,
		maxRedirects: maxRedirects,
		dialContext:  dialFn,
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

// ValidateRedirectHop enforces a positive redirect hop count within MaxRedirects,
// requires an absolute HTTP(S) target URL, and re-runs full target normalization,
// policy checks, and post-DNS IP validation.
// redirectCount is the 1-based redirect hop count (e.g., len(via) in http.Client.CheckRedirect).
func (v *Validator) ValidateRedirectHop(ctx context.Context, targetURL string, redirectCount int) (NormalizedTarget, []netip.Addr, error) {
	if redirectCount <= 0 {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: redirect hop count must be positive", ErrInvalidURL)
	}
	if redirectCount > v.maxRedirects {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: exceeded limit of %d", ErrTooManyRedirects, v.maxRedirects)
	}
	if targetURL == "" || hasSpaceOrControl(targetURL) {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: redirect target must be a valid absolute http(s) URL", ErrInvalidURL)
	}

	scheme, hasScheme := hasAbsoluteHTTPSScheme(targetURL)
	if !hasScheme {
		// Distinguish non-HTTP(S) opaque schemes (e.g. javascript:, data:, file:/etc/passwd)
		// from relative references or bare domains.
		delimIdx := strings.IndexAny(targetURL, "/?#")
		head := targetURL
		if delimIdx != -1 {
			head = targetURL[:delimIdx]
		}
		if colonIdx := strings.IndexByte(head, ':'); colonIdx != -1 {
			if _, isScheme := knownSchemes[strings.ToLower(head[:colonIdx])]; isScheme {
				return NormalizedTarget{}, nil, fmt.Errorf("%w: only http and https are allowed", ErrUnsupportedScheme)
			}
		}
		return NormalizedTarget{}, nil, fmt.Errorf("%w: redirect target must be an absolute http(s) URL", ErrInvalidURL)
	}
	if scheme != "http" && scheme != "https" {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: only http and https are allowed", ErrUnsupportedScheme)
	}

	return v.ValidateURL(ctx, targetURL)
}

// ResolveAndValidateRedirect resolves a (possibly relative) Location header
// reference against an absolute HTTP(S) baseURL and validates the resulting
// redirect hop through ValidateRedirectHop.
func (v *Validator) ResolveAndValidateRedirect(ctx context.Context, baseURL string, location string, redirectCount int) (NormalizedTarget, []netip.Addr, error) {
	if redirectCount <= 0 {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: redirect hop count must be positive", ErrInvalidURL)
	}
	if redirectCount > v.maxRedirects {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: exceeded limit of %d", ErrTooManyRedirects, v.maxRedirects)
	}
	if baseURL == "" || hasSpaceOrControl(baseURL) {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: invalid base URL", ErrInvalidURL)
	}
	scheme, hasScheme := hasAbsoluteHTTPSScheme(baseURL)
	if !hasScheme || (scheme != "http" && scheme != "https") {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: base URL must be an absolute http(s) URL", ErrInvalidURL)
	}
	if location == "" || hasSpaceOrControl(location) {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: invalid redirect location", ErrInvalidURL)
	}

	normBase, err := NormalizeTarget(baseURL)
	if err != nil {
		return NormalizedTarget{}, nil, err
	}
	parsedBase, err := url.Parse(normBase.URL)
	if err != nil {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: malformed base URL", ErrInvalidURL)
	}
	parsedLoc, err := url.Parse(location)
	if err != nil {
		return NormalizedTarget{}, nil, fmt.Errorf("%w: malformed redirect location", ErrInvalidURL)
	}

	resolved := parsedBase.ResolveReference(parsedLoc)
	return v.ValidateRedirectHop(ctx, resolved.String(), redirectCount)
}

type pinnedAddrsKey struct{}

type pinnedResolution struct {
	host  string
	addrs []netip.Addr
}

func withPinnedAddrs(ctx context.Context, host string, addrs []netip.Addr) context.Context {
	copied := make([]netip.Addr, len(addrs))
	copy(copied, addrs)
	return context.WithValue(ctx, pinnedAddrsKey{}, pinnedResolution{
		host:  host,
		addrs: copied,
	})
}

func pinnedAddrsFromContext(ctx context.Context, host string) ([]netip.Addr, bool) {
	if ctx == nil {
		return nil, false
	}
	pinned, ok := ctx.Value(pinnedAddrsKey{}).(pinnedResolution)
	if !ok || pinned.host != host || len(pinned.addrs) == 0 {
		return nil, false
	}
	return pinned.addrs, true
}

// CheckRedirect returns an http.Client.CheckRedirect callback that enforces
// MaxRedirects, strips embedded userinfo/fragments, re-validates every redirect
// hop through normalization, domain policy, blocklist, and post-DNS IP checks,
// and pins the validated IPs on the request context so DialContext dials them
// directly without a second DNS lookup.
func (v *Validator) CheckRedirect(ctx context.Context) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		checkCtx := ctx
		if checkCtx == nil {
			checkCtx = req.Context()
		}
		if err := checkCtx.Err(); err != nil {
			return err
		}
		if req == nil || req.URL == nil {
			return fmt.Errorf("%w: redirect target URL is nil", ErrInvalidURL)
		}
		target, addrs, err := v.ValidateRedirectHop(checkCtx, req.URL.String(), len(via))
		if err != nil {
			return err
		}

		// Strip any userinfo/fragment from the outgoing redirect request and pin
		// the validated IPs on the request context to prevent TOCTOU DNS rebinding.
		normalizedURL, err := url.Parse(target.URL)
		if err != nil {
			return fmt.Errorf("%w: malformed normalized redirect URL", ErrInvalidURL)
		}
		req.URL = normalizedURL
		req.Host = target.Host
		*req = *req.WithContext(withPinnedAddrs(req.Context(), target.Host, addrs))
		return nil
	}
}

// DialContext enforces SSRF policy and dials only validated public unicast IPs
// directly, preventing DNS rebinding while preserving the original hostname for
// TLS ServerName and certificate verification in http.Transport.
func (v *Validator) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid dial address", ErrInvalidURL)
	}
	if port != "80" && port != "443" {
		return nil, fmt.Errorf("%w: only ports 80 and 443 may be dialed", ErrDisallowedPort)
	}

	normalizedHost, err := NormalizeHostname(host)
	if err != nil {
		return nil, err
	}

	addrs, pinned := pinnedAddrsFromContext(ctx, normalizedHost)
	if pinned {
		for _, ip := range addrs {
			if err := ValidateAddr(ip); err != nil {
				return nil, err
			}
		}
	} else {
		addrs, err = v.ValidateHost(ctx, normalizedHost)
		if err != nil {
			return nil, err
		}
	}

	var lastErr error
	for _, ip := range addrs {
		conn, dialErr := v.dialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("%w: no reachable validated IP addresses", ErrDNSResolutionFailed)
}

// SafeTransport returns a cloned http.Transport configured with DialContext
// connection pinning, Proxy disabled, custom TLS dialers cleared, and forced
// hostname certificate verification so supplied transports cannot bypass
// SSRF pinning or TLS verification.
func (v *Validator) SafeTransport(base *http.Transport) *http.Transport {
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else if def, ok := http.DefaultTransport.(*http.Transport); ok && def != nil {
		tr = def.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	tr.Dial = nil
	tr.DialTLS = nil
	tr.DialTLSContext = nil
	tr.DialContext = v.DialContext
	if tr.TLSClientConfig != nil {
		tlsCfg := tr.TLSClientConfig.Clone()
		tlsCfg.ServerName = ""
		tlsCfg.InsecureSkipVerify = false
		tr.TLSClientConfig = tlsCfg
	}
	return tr
}

type safeRoundTripper struct {
	validator *Validator
	base      *http.Transport
}

func (rt *safeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("%w: request URL is nil", ErrInvalidURL)
	}

	scheme, hasScheme := hasAbsoluteHTTPSScheme(req.URL.String())
	if !hasScheme || (scheme != "http" && scheme != "https") {
		return nil, fmt.Errorf("%w: only http and https are allowed", ErrUnsupportedScheme)
	}

	hadUserinfo := req.URL.User != nil
	target, err := NormalizeTarget(req.URL.String())
	if err != nil {
		return nil, err
	}

	ctx := req.Context()
	if _, pinned := pinnedAddrsFromContext(ctx, target.Host); !pinned {
		addrs, err := rt.validator.ValidateHost(ctx, target.Host)
		if err != nil {
			return nil, err
		}
		ctx = withPinnedAddrs(ctx, target.Host, addrs)
	}

	normalizedURL, err := url.Parse(target.URL)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed normalized URL", ErrInvalidURL)
	}

	cloned := req.Clone(ctx)
	cloned.URL = normalizedURL
	cloned.Host = target.Host
	if hadUserinfo {
		// Go's http.Client converts initial URL userinfo into a Basic Authorization
		// header prior to RoundTrip; strip it so embedded URL credentials are never sent.
		cloned.Header.Del("Authorization")
	}

	resp, err := rt.base.RoundTrip(cloned)
	if err != nil {
		return nil, err
	}

	// Pre-validate and sanitize 3xx Location syntax before returning to http.Client
	// so malformed or credential-bearing redirect locations fail with input-free errors
	// and never leak raw Location values through Go's url.Error (while CheckRedirect
	// performs the single DNS lookup and IP pinning for the hop).
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := resp.Header.Get("Location"); loc != "" {
			if strings.IndexFunc(loc, func(r rune) bool { return r == 0 || unicode.IsControl(r) }) != -1 {
				_ = resp.Body.Close()
				return nil, fmt.Errorf("%w: redirect location contains control characters", ErrInvalidURL)
			}
			ref, parseErr := url.Parse(strings.TrimSpace(loc))
			if parseErr != nil {
				_ = resp.Body.Close()
				return nil, fmt.Errorf("%w: malformed redirect location", ErrInvalidURL)
			}
			resolved := normalizedURL.ResolveReference(ref)
			nextTarget, normErr := NormalizeTarget(resolved.String())
			if normErr != nil {
				_ = resp.Body.Close()
				return nil, normErr
			}
			resp.Header.Set("Location", nextTarget.URL)
		}
	}

	return resp, nil
}

// SafeHTTPClient returns an *http.Client that normalizes URLs (stripping
// userinfo/fragments), resolves DNS once per hop, pins the validated public IP
// into DialContext (preserving the original hostname for TLS ServerName), and
// re-validates + pins every redirect hop via CheckRedirect.
func (v *Validator) SafeHTTPClient(ctx context.Context, base *http.Client) *http.Client {
	var baseTransport *http.Transport
	timeout := defaultHTTPTimeout
	if base != nil {
		if base.Timeout > 0 {
			timeout = base.Timeout
		}
		if tr, ok := base.Transport.(*http.Transport); ok {
			baseTransport = tr
		}
	}

	return &http.Client{
		Timeout: timeout,
		Transport: &safeRoundTripper{
			validator: v,
			base:      v.SafeTransport(baseTransport),
		},
		CheckRedirect: v.CheckRedirect(ctx),
	}
}
