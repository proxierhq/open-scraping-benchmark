package seed

import (
	"context"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/proxierhq/open-scraping-benchmark/internal/db"
	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
)

func TestLoadRepositorySeeds(t *testing.T) {
	contendersPath := filepath.Join("..", "..", "seeds", "contenders.json")
	targetsPath := filepath.Join("..", "..", "seeds", "targets.json")

	contenders, err := LoadContendersFile(contendersPath)
	if err != nil {
		t.Fatalf("LoadContendersFile(%s) error: %v", contendersPath, err)
	}
	if len(contenders) != 20 {
		t.Fatalf("contenders count = %d, want 20", len(contenders))
	}

	noScreenshot := map[string]bool{
		"curl-cffi":  true,
		"scrapy":     true,
		"wreq":       true,
		"lightpanda": true,
		"obscura":    true,
		"firecrawl":  true,
	}

	foundCloak := false
	foundShard := false
	foundInvisible := false
	liveEnabledCount := 0
	for _, c := range contenders {
		wantScreenshot := !noScreenshot[c.Slug]
		if c.SupportsScreenshots != wantScreenshot {
			t.Errorf("contender %q supports_screenshots = %v, want %v", c.Slug, c.SupportsScreenshots, wantScreenshot)
		}
		if c.LiveTestEnabled {
			liveEnabledCount++
		}
		switch c.Slug {
		case "cloakbrowser":
			foundCloak = true
			if c.VersionPin == nil || *c.VersionPin != "0.6.5" {
				t.Errorf("cloakbrowser version_pin = %v, want \"0.6.5\"", c.VersionPin)
			}
			if c.License != "Proprietary (MIT wrapper)" {
				t.Errorf("cloakbrowser license = %q, want %q", c.License, "Proprietary (MIT wrapper)")
			}
			if c.Notes == nil || !strings.Contains(strings.ToLower(*c.Notes), "proprietary") {
				t.Errorf("cloakbrowser notes must explain proprietary binary / MIT wrapper, got %v", c.Notes)
			}
			if c.LiveTestEnabled {
				t.Errorf("cloakbrowser live_test_enabled = true, want false")
			}
		case "shardbrowser":
			foundShard = true
			if c.License != "Proprietary (MIT launcher)" {
				t.Errorf("shardbrowser license = %q, want %q", c.License, "Proprietary (MIT launcher)")
			}
			if c.Notes == nil || !strings.Contains(strings.ToLower(*c.Notes), "proprietary") {
				t.Errorf("shardbrowser notes must explain closed-source/proprietary binary, got %v", c.Notes)
			}
			if c.LiveTestEnabled {
				t.Errorf("shardbrowser live_test_enabled = true, want false")
			}
		case "invisible-playwright":
			foundInvisible = true
			if c.VersionPin == nil || *c.VersionPin != "0.62.0" {
				t.Errorf("invisible-playwright version_pin = %v, want \"0.62.0\"", c.VersionPin)
			}
			if c.License != "MIT AND Apache-2.0 (pinned 0.62.0)" {
				t.Errorf("invisible-playwright license = %q, want %q", c.License, "MIT AND Apache-2.0 (pinned 0.62.0)")
			}
			if c.Notes == nil || !strings.Contains(*c.Notes, "0.62.0") || !strings.Contains(*c.Notes, "invisible-core 72.86.0") || !strings.Contains(*c.Notes, "PolyForm Noncommercial") || !strings.Contains(*c.Notes, "MPL-2.0") {
				t.Errorf("invisible-playwright notes must document 0.62.0 pin, invisible-core 72.86.0, PolyForm Noncommercial, and Firefox MPL-2.0, got %v", c.Notes)
			}
			if !c.LiveTestEnabled {
				t.Errorf("invisible-playwright live_test_enabled = false, want true")
			}
		default:
			if !c.LiveTestEnabled {
				t.Errorf("contender %q live_test_enabled = false, want true", c.Slug)
			}
		}
	}
	if liveEnabledCount != 18 {
		t.Errorf("live_test_enabled count = %d, want 18", liveEnabledCount)
	}
	if !foundCloak {
		t.Error("expected cloakbrowser contender in seeds/contenders.json")
	}
	if !foundShard {
		t.Error("expected shardbrowser contender in seeds/contenders.json")
	}
	if !foundInvisible {
		t.Error("expected invisible-playwright contender in seeds/contenders.json")
	}

	targets, err := LoadTargetsFile(targetsPath)
	if err != nil {
		t.Fatalf("LoadTargetsFile(%s) error: %v", targetsPath, err)
	}
	if len(targets) != 150 {
		t.Fatalf("targets count = %d, want 150", len(targets))
	}

	retiredDomains := map[string]bool{
		"kidsfootlocker.com":        true,
		"champssports.com":          true,
		"nordstromrack.com":         true,
		"safeway.com":               true,
		"commercialtrucktrader.com": true,
		"equipmenttrader.com":       true,
		"aerotrader.com":            true,
		"atvtrader.com":             true,
		"hotpads.com":               true,
		"apartmentguide.com":        true,
		"alamo.com":                 true,
		"budget.com":                true,
		"bedbathandbeyond.com":      true,
		"jcpenney.com":              true,
		"sec.gov":                   true,
	}
	allowedAntiBots := map[string]bool{
		"Akamai":      true,
		"AWS WAF":     true,
		"Cloudflare":  true,
		"Custom":      true,
		"DataDome":    true,
		"Imperva":     true,
		"Kasada":      true,
		"PerimeterX":  true,
		"Unprotected": true,
	}
	antiBotCounts := make(map[string]int, len(allowedAntiBots))

	localeRootRe := regexp.MustCompile(`^/([a-z]{2}(?:[-_][a-z]{2})?(?:/[a-z]{2})?)(?:/(?:home(?:\.html?)?|homepage\.do|index(?:\.[a-z0-9]+)?|default(?:\.[a-z0-9]+)?|english))?$`)
	bannedRootPaths := map[string]bool{
		"":                           true,
		"/home":                      true,
		"/home.html":                 true,
		"/homepage.do":               true,
		"/index.html":                true,
		"/index.htm":                 true,
		"/about":                     true,
		"/wiki/wiktionary:main_page": true,
	}
	for _, sample := range []string{
		"",
		"/",
		"/fr/",
		"/fr-fr/",
		"/en-au/",
		"/us/en",
		"/en-us/home",
		"/en-us/home.html",
		"/en-us/index.html",
		"/en-us/index.htm",
		"/us/en/index.html",
		"/us/english",
		"/homePage.do",
		"/about",
	} {
		norm := strings.ToLower(strings.TrimRight(sample, "/"))
		if !bannedRootPaths[norm] && !localeRootRe.MatchString(norm) {
			t.Fatalf("locale/homepage guard failed to reject %q", sample)
		}
	}
	for _, badURL := range []string{
		"https://user:pass@example.com/products",
		"https://example.com/products?token=secret",
		"https://example.com/products?api_key=abc123",
	} {
		if _, err := db.ValidateTargetURL(badURL); err == nil {
			t.Fatalf("db.ValidateTargetURL(%q) succeeded, want error", badURL)
		}
	}
	policyChecker := ssrf.NewPolicyChecker(nil)
	if err := policyChecker.CheckHost(context.Background(), "sec.gov"); err == nil {
		t.Fatal("ssrf.PolicyChecker.CheckHost(sec.gov) succeeded, want restricted-TLD error")
	}
	for _, tgt := range targets {
		if retiredDomains[tgt.Domain] {
			t.Errorf("retired duplicate target %q must not appear in seeds/targets.json", tgt.Domain)
		}
		if !allowedAntiBots[tgt.AntiBot] {
			t.Errorf("target %q uses unexpected anti_bot %q", tgt.Domain, tgt.AntiBot)
		}
		antiBotCounts[tgt.AntiBot]++
		if err := policyChecker.CheckHost(context.Background(), tgt.Domain); err != nil {
			t.Errorf("target %q failed SSRF host policy check: %v", tgt.Domain, err)
		}
		if _, err := db.ValidateTargetURL(tgt.URL); err != nil {
			t.Errorf("target %q failed db.ValidateTargetURL(%q): %v", tgt.Domain, tgt.URL, err)
		}
		if _, err := ssrf.NormalizeTarget(tgt.URL); err != nil {
			t.Errorf("target %q failed ssrf.NormalizeTarget(%q): %v", tgt.Domain, tgt.URL, err)
		}
		u, err := url.Parse(tgt.URL)
		if err != nil {
			t.Fatalf("target %q invalid url %q: %v", tgt.Domain, tgt.URL, err)
		}
		if u.Scheme != "https" {
			t.Errorf("target %q url %q must use https scheme", tgt.Domain, tgt.URL)
		}
		host := strings.ToLower(u.Hostname())
		if err := policyChecker.CheckHost(context.Background(), host); err != nil {
			t.Errorf("target %q url host %q failed SSRF policy check: %v", tgt.Domain, host, err)
		}
		if host != tgt.Domain && !strings.HasSuffix(host, "."+tgt.Domain) {
			t.Errorf("target %q url host %q does not match domain", tgt.Domain, host)
		}
		normPath := strings.ToLower(strings.TrimRight(u.Path, "/"))
		if bannedRootPaths[normPath] || localeRootRe.MatchString(normPath) {
			t.Errorf("target %q uses bare homepage/locale-root URL %q; expected real-world inner page URL", tgt.Domain, tgt.URL)
		}
	}
	for vendor := range allowedAntiBots {
		if antiBotCounts[vendor] < 5 {
			t.Errorf("anti_bot %q count = %d, want >= 5 targets (minimum cohort size)", vendor, antiBotCounts[vendor])
		}
	}
}

func TestParseValidationErrors(t *testing.T) {
	t.Run("missing supports_screenshots rejected", func(t *testing.T) {
		raw := `[{
			"slug": "test-tool",
			"display_name": "Test Tool",
			"kind": "browser",
			"language": "python",
			"default_mode": "default",
			"headed": false,
			"memory_scope": "container_cgroup",
			"license": "MIT",
			"repo_url": "https://github.com/example/test-tool",
			"version_pin": null,
			"notes": null,
			"enabled": true,
			"live_test_enabled": true
		}]`
		_, err := ParseContenders(strings.NewReader(raw))
		if err == nil || !strings.Contains(err.Error(), "supports_screenshots") {
			t.Fatalf("expected supports_screenshots validation error, got: %v", err)
		}
	})

	t.Run("duplicate target domain rejected", func(t *testing.T) {
		raw := `[
			{"domain":"example.com","url":"https://example.com/","category":"reference","anti_bot":"Unprotected","enabled":true},
			{"domain":"EXAMPLE.COM","url":"https://example.com/2","category":"reference","anti_bot":"Unprotected","enabled":true}
		]`
		_, err := ParseTargets(strings.NewReader(raw))
		if err == nil || !strings.Contains(err.Error(), "duplicate domain") {
			t.Fatalf("expected duplicate domain validation error, got: %v", err)
		}
	})
}
