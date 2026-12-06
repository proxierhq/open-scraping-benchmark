package ssrf

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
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

func TestNormalizeTargetValid(t *testing.T) {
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
		})
	}
}

func TestNormalizeTargetRejectsInvalidInputs(t *testing.T) {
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
		{"userinfo with password", "https://user:pass@example.com/", ErrUserinfoNotAllowed},
		{"userinfo without password", "https://user@example.com/", ErrUserinfoNotAllowed},
		{"bare userinfo with password", "user:pass@example.com", ErrUserinfoNotAllowed},
		{"bare userinfo without password", "user@example.com", ErrUserinfoNotAllowed},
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
		{"integer ip literal", "https://2130706433/", ErrIPAddressNotAllowed},
		{"hex ip literal", "https://0x7f000001/", ErrIPAddressNotAllowed},
		{"octal ip literal", "https://0177.0.0.1/", ErrIPAddressNotAllowed},
		{"shorthand ipv4 literal", "https://127.1/", ErrIPAddressNotAllowed},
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
		// Simulates a DB-backed matcher doing exact `WHERE domain = $1`.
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

func TestValidateAddrRejectsEveryPrivateAndReservedRange(t *testing.T) {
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
		{"documentation ipv6 2001:db8", "2001:db8::1"},
		{"nat64 well-known 64:ff9b::/96", "64:ff9b::127.0.0.1"},
		{"nat64 local-use 64:ff9b:1::/48", "64:ff9b:1::10.0.0.1"},
		{"ipv4-mapped loopback ::ffff:127.0.0.1", "::ffff:127.0.0.1"},
		{"ipv4-mapped metadata ::ffff:169.254.169.254", "::ffff:169.254.169.254"},
		{"ipv4-mapped rfc1918 ::ffff:10.0.0.1", "::ffff:10.0.0.1"},
		{"ipv4-mapped cgnat ::ffff:100.64.0.1", "::ffff:100.64.0.1"},
		{"ipv4-compatible deprecated ::127.0.0.1", "::127.0.0.1"},
		{"ipv4-translated ::ffff:0:127.0.0.1", "::ffff:0:127.0.0.1"},
		{"teredo 2001::/32", "2001:0:4136:e378:8000:63bf:3fff:fdd2"},
		{"6to4 2002::/16", "2002:7f00:0001::1"},
		{"discard 100::/64", "100::1"},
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

	t.Run("DNS error rejected", func(t *testing.T) {
		vErr := NewValidator(ValidatorOptions{
			Resolver: fakeResolver{err: errors.New("SERVFAIL")},
		})
		if _, _, err := vErr.ValidateURL(ctx, "https://public.example.com/"); !errors.Is(err, ErrDNSResolutionFailed) {
			t.Fatalf("ValidateURL(dns err) error = %v, want ErrDNSResolutionFailed", err)
		}
	})
}

func TestValidatorRedirectRevalidation(t *testing.T) {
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

	checkRedirect := v.CheckRedirect(ctx)

	newReq := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		return &http.Request{URL: u}
	}

	t.Run("allows valid public redirect within hop limit", func(t *testing.T) {
		via := make([]*http.Request, 5)
		if err := checkRedirect(newReq("https://hop2.example.com/next"), via); err != nil {
			t.Fatalf("expected hop 5 to succeed, got: %v", err)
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
		// Local test server strictly bound to 127.0.0.1 via httptest.NewServer.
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
