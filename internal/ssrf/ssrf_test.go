package ssrf

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
)

type fakeResolver struct {
	records map[string][]net.IPAddr
	err     error
}

func (f fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.records[host], nil
}

// sequenceResolver returns a different IP list on each successive lookup per host
// to simulate DNS rebinding attacks.
type sequenceResolver struct {
	mu      sync.Mutex
	answers map[string][][]net.IPAddr
	calls   map[string]int
}

func (r *sequenceResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == nil {
		r.calls = make(map[string]int)
	}
	idx := r.calls[host]
	r.calls[host] = idx + 1

	seq := r.answers[host]
	if len(seq) == 0 {
		return nil, nil
	}
	if idx >= len(seq) {
		return seq[len(seq)-1], nil
	}
	return seq[idx], nil
}

func (r *sequenceResolver) callCount(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

type exactBlocklist map[string]bool

func (b exactBlocklist) IsBlocklisted(_ context.Context, host string) (bool, error) {
	return b[host], nil
}

type failingBlocklist struct{ err error }

func (f failingBlocklist) IsBlocklisted(context.Context, string) (bool, error) {
	return false, f.err
}

func mustIPAddr(t *testing.T, s string) net.IPAddr {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("netip.ParseAddr(%q): %v", s, err)
	}
	return net.IPAddr{
		IP:   addr.AsSlice(),
		Zone: addr.Zone(),
	}
}

func TestNormalizeTargetValidAndStripsUserinfo(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  NormalizedTarget
	}{
		{
			name:  "bare domain defaults to https",
			input: "example.com",
			want: NormalizedTarget{
				URL:    "https://example.com",
				Scheme: "https",
				Host:   "example.com",
				Port:   "443",
			},
		},
		{
			name:  "bare subdomain with path and query strips fragment",
			input: "Sub.Example.COM/shoes?size=10#reviews",
			want: NormalizedTarget{
				URL:    "https://sub.example.com/shoes?size=10",
				Scheme: "https",
				Host:   "sub.example.com",
				Port:   "443",
			},
		},
		{
			name:  "explicit https port 443 normalized away",
			input: "HTTPS://EXAMPLE.COM:443/products#top",
			want: NormalizedTarget{
				URL:    "https://example.com/products",
				Scheme: "https",
				Host:   "example.com",
				Port:   "443",
			},
		},
		{
			name:  "explicit http port 80 normalized away",
			input: "HTTP://Example.Org:80/index.html",
			want: NormalizedTarget{
				URL:    "http://example.org/index.html",
				Scheme: "http",
				Host:   "example.org",
				Port:   "80",
			},
		},
		{
			name:  "bare domain with explicit 443",
			input: "example.com:443/api",
			want: NormalizedTarget{
				URL:    "https://example.com/api",
				Scheme: "https",
				Host:   "example.com",
				Port:   "443",
			},
		},
		{
			name:  "trailing FQDN dot stripped",
			input: "https://example.com./path",
			want: NormalizedTarget{
				URL:    "https://example.com/path",
				Scheme: "https",
				Host:   "example.com",
				Port:   "443",
			},
		},
		{
			name:  "embedded userinfo with password stripped",
			input: "https://secretUser:secretPass@example.com/shoes#top",
			want: NormalizedTarget{
				URL:    "https://example.com/shoes",
				Scheme: "https",
				Host:   "example.com",
				Port:   "443",
			},
		},
		{
			name:  "embedded username only stripped",
			input: "https://secretUser@example.com/path",
			want: NormalizedTarget{
				URL:    "https://example.com/path",
				Scheme: "https",
				Host:   "example.com",
				Port:   "443",
			},
		},
		{
			name:  "bare user:pass@domain defaults to https and strips userinfo",
			input: "secretUser:secretPass@example.com/items",
			want: NormalizedTarget{
				URL:    "https://example.com/items",
				Scheme: "https",
				Host:   "example.com",
				Port:   "443",
			},
		},
		{
			name:  "bare user@domain defaults to https and strips userinfo",
			input: "secretUser@example.com",
			want: NormalizedTarget{
				URL:    "https://example.com",
				Scheme: "https",
				Host:   "example.com",
				Port:   "443",
			},
		},
		{
			name:  "unicode IDNA domain punycode normalized",
			input: "https://München.de/über",
			want: NormalizedTarget{
				URL:    "https://xn--mnchen-3ya.de/%C3%BCber",
				Scheme: "https",
				Host:   "xn--mnchen-3ya.de",
				Port:   "443",
			},
		},
		{
			name:  "bare unicode domain punycode normalized",
			input: "münchen.de",
			want: NormalizedTarget{
				URL:    "https://xn--mnchen-3ya.de",
				Scheme: "https",
				Host:   "xn--mnchen-3ya.de",
				Port:   "443",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeTarget(tc.input)
			if err != nil {
				t.Fatalf("NormalizeTarget(%q) unexpected error: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizeTarget(%q) = %+v, want %+v", tc.input, got, tc.want)
			}
			if strings.Contains(got.URL, "secretUser") || strings.Contains(got.URL, "secretPass") || strings.Contains(got.URL, "@") {
				t.Fatalf("normalized URL retained userinfo: %q", got.URL)
			}
		})
	}
}

func TestNormalizeTargetParseErrorsAreInputFree(t *testing.T) {
	const (
		secretUser = "leakCheckUser99"
		secretPass = "leakCheckPass88"
	)
	malformedInputs := []string{
		"https://" + secretUser + ":" + secretPass + "@example.com:notaport/path",
		"https://" + secretUser + ":" + secretPass + "@example.com/%zz",
		"https://" + secretUser + ":" + secretPass + "@[::1/",
		"https://" + secretUser + ":" + secretPass + "@127.0.0.1/",
		"https://" + secretUser + ":" + secretPass + "@example.com:8080/",
		"ftp://" + secretUser + ":" + secretPass + "@example.com/",
	}

	for _, raw := range malformedInputs {
		_, err := NormalizeTarget(raw)
		if err == nil {
			t.Fatalf("NormalizeTarget(%q) expected error", raw)
		}
		msg := err.Error()
		if strings.Contains(msg, secretUser) || strings.Contains(msg, secretPass) {
			t.Fatalf("error echoed credentials from input %q: %q", raw, msg)
		}
	}
}

func TestNormalizeTargetRejectsInvalidAndLegacyIPv4Inputs(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr error
	}{
		{"empty", "", ErrInvalidURL},
		{"leading space", " example.com", ErrInvalidURL},
		{"interior space", "https://example.com/a b", ErrInvalidURL},
		{"newline", "https://example.com\r\n", ErrInvalidURL},
		{"null byte", "https://example.com/\x00", ErrInvalidURL},
		{"relative path", "/etc/passwd", ErrInvalidURL},
		{"scheme relative", "//example.com/path", ErrInvalidURL},
		{"backslash authority", `https://127.0.0.1\@example.com`, ErrInvalidURL},
		{"file scheme", "file:///etc/passwd", ErrUnsupportedScheme},
		{"ftp scheme", "ftp://example.com/file", ErrUnsupportedScheme},
		{"gopher scheme", "gopher://127.0.0.1:70/_GET", ErrUnsupportedScheme},
		{"data scheme", "data:text/html,<h1>hi</h1>", ErrUnsupportedScheme},
		{"javascript scheme", "javascript:alert(1)", ErrUnsupportedScheme},
		{"mailto scheme", "mailto:ops@example.com", ErrUnsupportedScheme},
		{"malformed http without slashes", "http:example.com", ErrUnsupportedScheme},
		{"https non-443 port 8080", "https://example.com:8080/", ErrDisallowedPort},
		{"https port 80 rejected", "https://example.com:80/", ErrDisallowedPort},
		{"http port 443 rejected", "http://example.com:443/", ErrDisallowedPort},
		{"http port 8000 rejected", "http://example.com:8000/", ErrDisallowedPort},
		{"bare domain non-443 port", "example.com:8443/path", ErrDisallowedPort},
		{"trailing empty port", "https://example.com:/path", ErrDisallowedPort},
		{"literal ipv4", "https://93.184.216.34/", ErrIPAddressNotAllowed},
		{"bare literal ipv4 loopback", "127.0.0.1", ErrIPAddressNotAllowed},
		{"literal ipv6", "https://[::1]/", ErrIPAddressNotAllowed},
		{"bare literal ipv6", "[2606:2800:220:1:248:1893:25c8:1946]", ErrIPAddressNotAllowed},
		{"ipv4 mapped ipv6 literal", "https://[::ffff:127.0.0.1]/", ErrIPAddressNotAllowed},
		{"fullwidth unicode ipv4", "https://１２７。０。０。１/", ErrIPAddressNotAllowed},

		// Browser/WHATWG-recognized legacy IPv4 numeric hosts:
		{"legacy hex dotted 0x7f.1", "https://0x7f.1/", ErrIPAddressNotAllowed},
		{"legacy uppercase hex dotted 0X7F.0.0.1", "https://0X7F.0.0.1/", ErrIPAddressNotAllowed},
		{"legacy hex bare 0x label", "https://127.0.0.0x/", ErrIPAddressNotAllowed},
		{"legacy octal 0177.0.0.1", "https://0177.0.0.1/", ErrIPAddressNotAllowed},
		{"legacy octal shorthand 0177.1", "https://0177.1/", ErrIPAddressNotAllowed},
		{"legacy octal integer 017700000001", "https://017700000001/", ErrIPAddressNotAllowed},
		{"legacy shorthand 127.1", "https://127.1/", ErrIPAddressNotAllowed},
		{"legacy shorthand 127.0.1", "https://127.0.1/", ErrIPAddressNotAllowed},
		{"legacy hex integer 0x7f000001", "https://0x7f000001/", ErrIPAddressNotAllowed},
		{"legacy decimal integer 2130706433", "https://2130706433/", ErrIPAddressNotAllowed},
		{"legacy trailing dot ipv4 127.0.0.1.", "https://127.0.0.1./", ErrIPAddressNotAllowed},
		{"legacy trailing dot octal 0177.0.0.1.", "https://0177.0.0.1./", ErrIPAddressNotAllowed},
		{"legacy trailing dot hex 0x7f.1.", "https://0x7f.1./", ErrIPAddressNotAllowed},
		{"legacy trailing dot shorthand 127.1.", "https://127.1./", ErrIPAddressNotAllowed},
		{"legacy leading zero decimal 08.0.0.1", "https://08.0.0.1/", ErrIPAddressNotAllowed},
		{"legacy bare hex with port 443", "0x7f000001:443", ErrIPAddressNotAllowed},
		{"whatwg ends in number tld", "https://example.123/", ErrIPAddressNotAllowed},
		{"whatwg ends in hex tld", "https://example.0x7f/", ErrIPAddressNotAllowed},

		{"double trailing dots", "https://example.com../", ErrInvalidURL},
		{"leading dot", "https://.example.com/", ErrInvalidURL},
		{"empty label", "https://a..example.com/", ErrInvalidURL},
		{"hyphen label start", "https://-bad.example.com/", ErrInvalidURL},
		{"hyphen label end", "https://bad-.example.com/", ErrInvalidURL},
		{"underscore in host", "https://bad_host.example.com/", ErrInvalidURL},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeTarget(tc.input)
			if err == nil {
				t.Fatalf("NormalizeTarget(%q) expected error %v, got %+v", tc.input, tc.wantErr, got)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("NormalizeTarget(%q) error = %v, want %v", tc.input, err, tc.wantErr)
			}
		})
	}
}

func TestPolicyCheckerRestrictedTLDsAndSingleLabels(t *testing.T) {
	checker := NewPolicyChecker(nil)
	ctx := context.Background()

	restricted := []string{
		"whitehouse.gov",
		"sub.agency.gov",
		"army.mil",
		"printer.local",
		"metadata.google.internal",
		"service.internal",
		"app.localhost",
		"1.0.0.127.in-addr.arpa",
		"hiddenservice.onion",
		"localhost",
		"postgres",
		"intranet",
	}

	for _, host := range restricted {
		t.Run("reject_"+host, func(t *testing.T) {
			if err := checker.CheckHost(ctx, host); !errors.Is(err, ErrRestrictedDomain) {
				t.Fatalf("CheckHost(%q) error = %v, want ErrRestrictedDomain", host, err)
			}
		})
	}

	allowed := []string{
		"example.com",
		"gov.example.com",
		"local.example.org",
		"shop.münchen.de",
	}
	for _, host := range allowed {
		t.Run("allow_"+host, func(t *testing.T) {
			if err := checker.CheckHost(ctx, host); err != nil {
				t.Fatalf("CheckHost(%q) unexpected error: %v", host, err)
			}
		})
	}
}

func TestBlocklistExactAndSubdomainMatching(t *testing.T) {
	ctx := context.Background()

	t.Run("StaticBlocklist matches exact and subdomains", func(t *testing.T) {
		bl := NewStaticBlocklist("Example.COM", "*.blocked.org", ".optout.net.")
		checker := NewPolicyChecker(bl)

		blocked := []string{
			"example.com",
			"shop.example.com",
			"deep.sub.example.com",
			"blocked.org",
			"api.blocked.org",
			"optout.net",
			"www.optout.net",
		}
		for _, host := range blocked {
			if err := checker.CheckHost(ctx, host); !errors.Is(err, ErrBlocklistedDomain) {
				t.Errorf("CheckHost(%q) = %v, want ErrBlocklistedDomain", host, err)
			}
		}

		allowed := []string{
			"notexample.com",
			"example.org",
			"myblocked.org",
		}
		for _, host := range allowed {
			if err := checker.CheckHost(ctx, host); err != nil {
				t.Errorf("CheckHost(%q) unexpected error: %v", host, err)
			}
		}
	})

	t.Run("exact-only BlocklistMatcher still blocks subdomains via PolicyChecker", func(t *testing.T) {
		bl := exactBlocklist{"example.com": true}
		checker := NewPolicyChecker(bl)

		for _, host := range []string{"example.com", "shop.example.com", "a.b.example.com"} {
			if err := checker.CheckHost(ctx, host); !errors.Is(err, ErrBlocklistedDomain) {
				t.Errorf("CheckHost(%q) = %v, want ErrBlocklistedDomain", host, err)
			}
		}
		if err := checker.CheckHost(ctx, "notexample.com"); err != nil {
			t.Errorf("CheckHost(notexample.com) unexpected error: %v", err)
		}
	})

	t.Run("blocklist error fails closed", func(t *testing.T) {
		sentinel := errors.New("db unavailable")
		checker := NewPolicyChecker(failingBlocklist{err: sentinel})
		if err := checker.CheckHost(ctx, "example.com"); !errors.Is(err, sentinel) {
			t.Fatalf("CheckHost error = %v, want wrapped %v", err, sentinel)
		}
	})
}

func TestValidateAddrStrictIANAPublicUnicast(t *testing.T) {
	disallowed := []struct {
		name string
		ip   string
	}{
		{"ipv4 loopback 127.0.0.1", "127.0.0.1"},
		{"ipv4 loopback 127.255.255.254", "127.255.255.254"},
		{"ipv6 loopback", "::1"},
		{"rfc1918 10/8", "10.0.0.1"},
		{"rfc1918 172.16/12", "172.16.0.1"},
		{"rfc1918 172.31.255.254", "172.31.255.254"},
		{"rfc1918 192.168/16", "192.168.1.1"},
		{"link-local metadata 169.254.169.254", "169.254.169.254"},
		{"link-local ipv6 fe80", "fe80::1"},
		{"link-local ipv6 with zone", "fe80::1%eth0"},
		{"cgnat 100.64.0.1", "100.64.0.1"},
		{"cgnat 100.127.255.254", "100.127.255.254"},
		{"ula fc00", "fc00::1"},
		{"ula fd12", "fd12:3456:789a::1"},
		{"unspecified ipv4", "0.0.0.0"},
		{"this network 0/8", "0.1.2.3"},
		{"unspecified ipv6", "::"},
		{"multicast ipv4", "224.0.0.1"},
		{"multicast ipv6", "ff02::1"},
		{"broadcast", "255.255.255.255"},
		{"reserved 240/4", "240.0.0.1"},
		{"benchmark 198.18/15", "198.18.0.1"},
		{"benchmark 198.19.255.254", "198.19.255.254"},
		{"documentation test-net-1", "192.0.2.1"},
		{"documentation test-net-2", "198.51.100.1"},
		{"documentation test-net-3", "203.0.113.1"},
		{"nat64 well-known 64:ff9b::/96", "64:ff9b::127.0.0.1"},
		{"nat64 local-use 64:ff9b:1::/48", "64:ff9b:1::10.0.0.1"},
		{"ipv4-mapped loopback ::ffff:127.0.0.1", "::ffff:127.0.0.1"},
		{"ipv4-mapped metadata ::ffff:169.254.169.254", "::ffff:169.254.169.254"},
		{"ipv4-mapped rfc1918 ::ffff:10.0.0.1", "::ffff:10.0.0.1"},
		{"ipv4-mapped cgnat ::ffff:100.64.0.1", "::ffff:100.64.0.1"},
		{"ipv4-compatible deprecated ::127.0.0.1", "::127.0.0.1"},
		{"ipv4-translated ::ffff:0:127.0.0.1", "::ffff:0:127.0.0.1"},
		{"discard 100::/64", "100::1"},

		// Strict IANA IPv6 2000::/3 & Special-Purpose Registry exclusions:
		{"ipv6 outside 2000::/3 unallocated 4000::1", "4000::1"},
		{"ipv6 outside 2000::/3 unallocated 8000::1", "8000::1"},
		{"ipv6 outside 2000::/3 srv6 5f00::/16", "5f00::1"},
		{"ipv6 ietf protocol assignments 2001::/23 non-public", "2001:1::99"},
		{"ipv6 teredo 2001::/32", "2001:0:4136:e378:8000:63bf:3fff:fdd2"},
		{"ipv6 bmwg benchmark 2001:2::/48", "2001:2::1"},
		{"ipv6 orchid 2001:10::/28", "2001:10::1"},
		{"ipv6 orchidv2 2001:20::/28", "2001:20::1"},
		{"ipv6 drone remote id 2001:30::/28", "2001:30::1"},
		{"ipv6 documentation 2001:db8::/32", "2001:db8::1"},
		{"ipv6 6to4 2002::/16", "2002:7f00:0001::1"},
		{"ipv6 documentation 3fff::/20", "3fff::1"},
	}

	for _, tc := range disallowed {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := netip.ParseAddr(tc.ip)
			if err != nil {
				t.Fatalf("ParseAddr(%q): %v", tc.ip, err)
			}
			if err := ValidateAddr(addr); !errors.Is(err, ErrDisallowedIP) {
				t.Fatalf("ValidateAddr(%s) = %v, want ErrDisallowedIP", tc.ip, err)
			}
		})
	}

	allowed := []string{
		"93.184.216.34",
		"1.1.1.1",
		"8.8.8.8",
		"2001:4860:4860::8888",
		"2001:1::1",
		"2001:3::1",
		"2001:4:112::1",
		"2606:4700:4700::1111",
		"2606:2800:220:1:248:1893:25c8:1946",
		"2a00:1450:4001:800::200e",
		"::ffff:93.184.216.34", // unmaps to public unicast 93.184.216.34
	}
	for _, ip := range allowed {
		t.Run("allow_"+ip, func(t *testing.T) {
			addr := netip.MustParseAddr(ip)
			if err := ValidateAddr(addr); err != nil {
				t.Fatalf("ValidateAddr(%s) unexpected error: %v", ip, err)
			}
		})
	}
}

func TestValidatorPostDNSGuard(t *testing.T) {
	ctx := context.Background()

	resolver := fakeResolver{
		records: map[string][]net.IPAddr{
			"public.example.com": {
				mustIPAddr(t, "93.184.216.34"),
				mustIPAddr(t, "2606:2800:220:1:248:1893:25c8:1946"),
			},
			"mixed.example.com": {
				mustIPAddr(t, "93.184.216.34"),
				mustIPAddr(t, "127.0.0.1"),
			},
			"mapped-meta.example.com": {
				mustIPAddr(t, "::ffff:169.254.169.254"),
			},
			"empty.example.com": {},
		},
	}

	v := NewValidator(ValidatorOptions{
		Resolver:  resolver,
		Blocklist: NewStaticBlocklist("blocked.example.com"),
	})

	t.Run("public host passes", func(t *testing.T) {
		target, addrs, err := v.ValidateURL(ctx, "public.example.com/path#frag")
		if err != nil {
			t.Fatalf("ValidateURL unexpected error: %v", err)
		}
		if target.URL != "https://public.example.com/path" || target.Host != "public.example.com" || target.Port != "443" {
			t.Fatalf("unexpected target: %+v", target)
		}
		if len(addrs) != 2 {
			t.Fatalf("expected 2 validated addrs, got %d", len(addrs))
		}
	})

	t.Run("mixed public and loopback rejected", func(t *testing.T) {
		if _, _, err := v.ValidateURL(ctx, "https://mixed.example.com/"); !errors.Is(err, ErrDisallowedIP) {
			t.Fatalf("ValidateURL(mixed) error = %v, want ErrDisallowedIP", err)
		}
	})

	t.Run("ipv4-mapped metadata rejected", func(t *testing.T) {
		if _, _, err := v.ValidateURL(ctx, "https://mapped-meta.example.com/"); !errors.Is(err, ErrDisallowedIP) {
			t.Fatalf("ValidateURL(mapped-meta) error = %v, want ErrDisallowedIP", err)
		}
	})

	t.Run("empty DNS result rejected", func(t *testing.T) {
		if _, _, err := v.ValidateURL(ctx, "https://empty.example.com/"); !errors.Is(err, ErrDNSResolutionFailed) {
			t.Fatalf("ValidateURL(empty) error = %v, want ErrDNSResolutionFailed", err)
		}
	})

	t.Run("DNS error rejected and preserves underlying resolver error", func(t *testing.T) {
		cause := &net.DNSError{Err: "i/o timeout", Name: "public.example.com", IsTimeout: true}
		vErr := NewValidator(ValidatorOptions{
			Resolver: fakeResolver{err: cause},
		})
		_, _, err := vErr.ValidateURL(ctx, "https://public.example.com/")
		if !errors.Is(err, ErrDNSResolutionFailed) {
			t.Fatalf("ValidateURL(dns err) error = %v, want ErrDNSResolutionFailed", err)
		}
		if !errors.Is(err, cause) {
			t.Fatalf("ValidateURL(dns err) did not preserve underlying resolver error: %v", err)
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("ValidateURL(dns err) did not preserve net.Error timeout: %v", err)
		}
	})
}

func TestValidatorRedirectRevalidationAndResolve(t *testing.T) {
	ctx := context.Background()

	resolver := fakeResolver{
		records: map[string][]net.IPAddr{
			"public.example.com": {mustIPAddr(t, "93.184.216.34")},
			"hop2.example.com":   {mustIPAddr(t, "1.1.1.1")},
			"evil.example.com":   {mustIPAddr(t, "127.0.0.1")},
			"meta.example.com":   {mustIPAddr(t, "169.254.169.254")},
		},
	}

	v := NewValidator(ValidatorOptions{
		Resolver:     resolver,
		Blocklist:    NewStaticBlocklist("optedout.example.com"),
		MaxRedirects: 5,
	})

	t.Run("ValidateRedirectHop rejects non-positive hop counts", func(t *testing.T) {
		for _, hop := range []int{0, -1, -10} {
			if _, _, err := v.ValidateRedirectHop(ctx, "https://hop2.example.com/next", hop); !errors.Is(err, ErrInvalidURL) {
				t.Fatalf("ValidateRedirectHop(hop=%d) error = %v, want ErrInvalidURL", hop, err)
			}
		}
	})

	t.Run("ValidateRedirectHop requires absolute http(s) URL", func(t *testing.T) {
		nonAbsolute := []string{
			"/relative/path",
			"../parent",
			"//hop2.example.com/scheme-relative",
			"hop2.example.com/bare-domain",
		}
		for _, raw := range nonAbsolute {
			if _, _, err := v.ValidateRedirectHop(ctx, raw, 1); !errors.Is(err, ErrInvalidURL) {
				t.Errorf("ValidateRedirectHop(%q) error = %v, want ErrInvalidURL", raw, err)
			}
		}
		if _, _, err := v.ValidateRedirectHop(ctx, "javascript:alert(1)", 1); !errors.Is(err, ErrUnsupportedScheme) {
			t.Errorf("ValidateRedirectHop(javascript:) error = %v, want ErrUnsupportedScheme", err)
		}
		if _, _, err := v.ValidateRedirectHop(ctx, "file:///etc/passwd", 1); !errors.Is(err, ErrUnsupportedScheme) {
			t.Errorf("ValidateRedirectHop(file://) error = %v, want ErrUnsupportedScheme", err)
		}
	})

	t.Run("ResolveAndValidateRedirect resolves relative references safely", func(t *testing.T) {
		target, addrs, err := v.ResolveAndValidateRedirect(ctx, "https://public.example.com/a/b", "../next?x=1#frag", 1)
		if err != nil {
			t.Fatalf("ResolveAndValidateRedirect relative failed: %v", err)
		}
		if target.URL != "https://public.example.com/next?x=1" || len(addrs) != 1 {
			t.Fatalf("unexpected resolved target=%+v addrs=%v", target, addrs)
		}

		// Scheme-relative redirect to evil host is resolved and blocked.
		if _, _, err := v.ResolveAndValidateRedirect(ctx, "https://public.example.com/", "//evil.example.com/admin", 1); !errors.Is(err, ErrDisallowedIP) {
			t.Fatalf("ResolveAndValidateRedirect scheme-relative evil error = %v, want ErrDisallowedIP", err)
		}

		// Rejects non-positive hop count.
		if _, _, err := v.ResolveAndValidateRedirect(ctx, "https://public.example.com/", "/next", 0); !errors.Is(err, ErrInvalidURL) {
			t.Fatalf("ResolveAndValidateRedirect hop=0 error = %v, want ErrInvalidURL", err)
		}
	})

	checkRedirect := v.CheckRedirect(ctx)

	newReq := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		return &http.Request{URL: u}
	}

	t.Run("allows valid public redirect within hop limit and strips userinfo", func(t *testing.T) {
		via := make([]*http.Request, 5)
		req := newReq("https://user:pass@hop2.example.com/next#frag")
		if err := checkRedirect(req, via); err != nil {
			t.Fatalf("expected hop 5 to succeed, got: %v", err)
		}
		if req.URL.User != nil || req.URL.Fragment != "" || req.URL.String() != "https://hop2.example.com/next" {
			t.Fatalf("redirect request URL not sanitized: %q", req.URL.String())
		}
		if addrs, ok := pinnedAddrsFromContext(req.Context(), "hop2.example.com"); !ok || len(addrs) != 1 || addrs[0].String() != "1.1.1.1" {
			t.Fatalf("expected pinned IP 1.1.1.1 on redirect request context, got (%v, %v)", addrs, ok)
		}
	})

	t.Run("blocks redirect exceeding max hops", func(t *testing.T) {
		via := make([]*http.Request, 6)
		if err := checkRedirect(newReq("https://hop2.example.com/too-far"), via); !errors.Is(err, ErrTooManyRedirects) {
			t.Fatalf("expected ErrTooManyRedirects on hop 6, got: %v", err)
		}
	})

	t.Run("blocks redirect to host resolving to loopback", func(t *testing.T) {
		via := []*http.Request{newReq("https://public.example.com/start")}
		if err := checkRedirect(newReq("https://evil.example.com/admin"), via); !errors.Is(err, ErrDisallowedIP) {
			t.Fatalf("expected ErrDisallowedIP, got: %v", err)
		}
	})

	t.Run("blocks redirect to cloud metadata IP literal", func(t *testing.T) {
		via := []*http.Request{newReq("https://public.example.com/start")}
		if err := checkRedirect(newReq("http://169.254.169.254/latest/meta-data/"), via); !errors.Is(err, ErrIPAddressNotAllowed) {
			t.Fatalf("expected ErrIPAddressNotAllowed, got: %v", err)
		}
	})

	t.Run("blocks redirect to host resolving to metadata IP", func(t *testing.T) {
		via := []*http.Request{newReq("https://public.example.com/start")}
		if err := checkRedirect(newReq("https://meta.example.com/latest/meta-data/"), via); !errors.Is(err, ErrDisallowedIP) {
			t.Fatalf("expected ErrDisallowedIP, got: %v", err)
		}
	})

	t.Run("blocks redirect to non-80/443 port", func(t *testing.T) {
		via := []*http.Request{newReq("https://public.example.com/start")}
		if err := checkRedirect(newReq("https://public.example.com:8443/internal"), via); !errors.Is(err, ErrDisallowedPort) {
			t.Fatalf("expected ErrDisallowedPort, got: %v", err)
		}
	})

	t.Run("blocks redirect to blocklisted domain", func(t *testing.T) {
		via := []*http.Request{newReq("https://public.example.com/start")}
		if err := checkRedirect(newReq("https://sub.optedout.example.com/page"), via); !errors.Is(err, ErrBlocklistedDomain) {
			t.Fatalf("expected ErrBlocklistedDomain, got: %v", err)
		}
	})

	t.Run("blocks redirect in real http.Client via loopback httptest server", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example.com/secret", http.StatusFound)
		}))
		defer srv.Close()

		client := &http.Client{
			CheckRedirect: v.CheckRedirect(ctx),
		}
		resp, err := client.Get(srv.URL)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatal("expected redirect to evil.example.com to be blocked")
		}
		if !errors.Is(err, ErrDisallowedIP) {
			t.Fatalf("expected ErrDisallowedIP from http.Client redirect, got: %v", err)
		}
	})
}

func TestSafeHTTPClientPinsDNSAcrossRedirectsAndPreservesTLSServerName(t *testing.T) {
	ctx := context.Background()

	// Spin up two local loopback servers (strictly 127.0.0.1 via httptest.NewServer).
	// Our mock DialContext intercepts the pinned public IP (93.184.216.34 / 1.1.1.1)
	// and routes the socket to the corresponding local test server while recording
	// the exact dialed IP:port.
	hop1Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://rebind.example.com/final", http.StatusFound)
	}))
	defer hop1Srv.Close()

	hop2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pinned-ok"))
	}))
	defer hop2Srv.Close()

	// Simulate DNS rebinding:
	// - start.example.com returns 93.184.216.34 on lookup 1, then 127.0.0.1 on lookup 2
	// - rebind.example.com returns 1.1.1.1 on lookup 1, then 127.0.0.1 on lookup 2
	resolver := &sequenceResolver{
		answers: map[string][][]net.IPAddr{
			"start.example.com": {
				{mustIPAddr(t, "93.184.216.34")},
				{mustIPAddr(t, "127.0.0.1")},
			},
			"rebind.example.com": {
				{mustIPAddr(t, "1.1.1.1")},
				{mustIPAddr(t, "127.0.0.1")},
			},
		},
	}

	var (
		mu          sync.Mutex
		dialedAddrs []string
	)
	localDialer := &net.Dialer{}
	v := NewValidator(ValidatorOptions{
		Resolver: resolver,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialedAddrs = append(dialedAddrs, addr)
			mu.Unlock()
			switch addr {
			case "93.184.216.34:80":
				return localDialer.DialContext(ctx, network, hop1Srv.Listener.Addr().String())
			case "1.1.1.1:80":
				return localDialer.DialContext(ctx, network, hop2Srv.Listener.Addr().String())
			default:
				return nil, errors.New("unexpected dial addr: " + addr)
			}
		},
	})

	client := v.SafeHTTPClient(ctx, nil)
	resp, err := client.Get("http://user:pass@start.example.com/begin#frag")
	if err != nil {
		t.Fatalf("SafeHTTPClient.Get failed: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(body) != "pinned-ok" {
		t.Fatalf("body = %q, want pinned-ok", string(body))
	}

	// Verify DNS was resolved strictly once per hop (no TOCTOU re-resolution).
	if got := resolver.callCount("start.example.com"); got != 1 {
		t.Fatalf("start.example.com DNS lookup count = %d, want 1", got)
	}
	if got := resolver.callCount("rebind.example.com"); got != 1 {
		t.Fatalf("rebind.example.com DNS lookup count = %d, want 1", got)
	}

	// Verify DialContext dialed the pinned public IP addresses directly.
	mu.Lock()
	gotDialed := append([]string(nil), dialedAddrs...)
	mu.Unlock()
	if len(gotDialed) != 2 || gotDialed[0] != "93.184.216.34:80" || gotDialed[1] != "1.1.1.1:80" {
		t.Fatalf("dialed addresses = %v, want [93.184.216.34:80 1.1.1.1:80]", gotDialed)
	}

	// Verify TLS ServerName is preserved as the original hostname when dialing a pinned IP.
	t.Run("preserves TLS ServerName for original hostname", func(t *testing.T) {
		var (
			tlsMu      sync.Mutex
			serverName string
			dialedTLS  string
		)

		// Loopback TLS server inspecting ClientHello.ServerName.
		tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		tlsSrv.TLS = &tls.Config{
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				tlsMu.Lock()
				serverName = hello.ServerName
				tlsMu.Unlock()
				return nil, nil
			},
		}
		tlsSrv.StartTLS()
		defer tlsSrv.Close()

		tlsValidator := NewValidator(ValidatorOptions{
			Resolver: fakeResolver{
				records: map[string][]net.IPAddr{
					"tls.example.com":     {mustIPAddr(t, "93.184.216.34")},
					"mismatch.other.test": {mustIPAddr(t, "93.184.216.34")},
				},
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tlsMu.Lock()
				dialedTLS = addr
				tlsMu.Unlock()
				return localDialer.DialContext(ctx, network, tlsSrv.Listener.Addr().String())
			},
		})

		// httptest.NewTLSServer's cert is issued for example.com / *.example.com
		// (and NOT 93.184.216.34), so a 200 OK proves TLS verified the original
		// hostname tls.example.com even though DialContext dialed 93.184.216.34:443.
		baseTr := tlsSrv.Client().Transport.(*http.Transport).Clone()
		tlsClient := tlsValidator.SafeHTTPClient(ctx, &http.Client{Transport: baseTr})
		resp, err := tlsClient.Get("https://tls.example.com/")
		if err != nil {
			t.Fatalf("expected TLS verification for tls.example.com to succeed, got: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		tlsMu.Lock()
		gotSNI := serverName
		gotAddr := dialedTLS
		tlsMu.Unlock()

		if gotAddr != "93.184.216.34:443" {
			t.Fatalf("dialed TLS addr = %q, want 93.184.216.34:443", gotAddr)
		}
		if gotSNI != "tls.example.com" {
			t.Fatalf("TLS ClientHello ServerName = %q, want tls.example.com", gotSNI)
		}

		// A hostname not covered by the server certificate must still fail TLS verification,
		// even if the caller supplied a transport with DialTLSContext, ServerName override, or InsecureSkipVerify.
		evilTr := tlsSrv.Client().Transport.(*http.Transport).Clone()
		evilTr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			t.Errorf("caller DialTLSContext must be cleared and never invoked")
			return nil, errors.New("bypassed pinned dialer")
		}
		evilTr.TLSClientConfig = evilTr.TLSClientConfig.Clone()
		evilTr.TLSClientConfig.ServerName = "tls.example.com"
		evilTr.TLSClientConfig.InsecureSkipVerify = true
		hardenedClient := tlsValidator.SafeHTTPClient(ctx, &http.Client{Transport: evilTr})

		badResp, badErr := hardenedClient.Get("https://mismatch.other.test/")
		if badResp != nil {
			_ = badResp.Body.Close()
		}
		if badErr == nil {
			t.Fatal("expected TLS certificate verification error for mismatch.other.test even with overridden base transport")
		}
	})

	t.Run("strips URL credentials Authorization header and scrubs malformed redirect Location errors", func(t *testing.T) {
		var gotAuthHeader string
		credSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuthHeader = r.Header.Get("Authorization")
			if r.URL.Path == "/bad-redirect" {
				w.Header().Set("Location", "http://admin:supersecret@127.0.0.1:notaport/%zz")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer credSrv.Close()

		credValidator := NewValidator(ValidatorOptions{
			Resolver: fakeResolver{
				records: map[string][]net.IPAddr{
					"cred.example.com": {mustIPAddr(t, "93.184.216.34")},
				},
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return localDialer.DialContext(ctx, network, credSrv.Listener.Addr().String())
			},
		})
		c := credValidator.SafeHTTPClient(ctx, nil)

		resp, err := c.Get("http://alice:topsecret@cred.example.com/ok")
		if err != nil {
			t.Fatalf("SafeHTTPClient.Get failed: %v", err)
		}
		_ = resp.Body.Close()
		if gotAuthHeader != "" {
			t.Fatalf("Authorization header = %q, want empty (URL userinfo must not be transmitted)", gotAuthHeader)
		}

		badResp, err := c.Get("http://cred.example.com/bad-redirect")
		if badResp != nil {
			_ = badResp.Body.Close()
		}
		if err == nil {
			t.Fatal("expected error for malformed credential-bearing redirect Location")
		}
		if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), "admin") {
			t.Fatalf("redirect error leaked raw Location credentials: %q", err.Error())
		}
	})
}
