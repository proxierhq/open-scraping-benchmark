package seed

import (
	"path/filepath"
	"strings"
	"testing"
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
		"lightpanda": true,
		"obscura":    true,
	}

	foundCloak := false
	for _, c := range contenders {
		wantScreenshot := !noScreenshot[c.Slug]
		if c.SupportsScreenshots != wantScreenshot {
			t.Errorf("contender %q supports_screenshots = %v, want %v", c.Slug, c.SupportsScreenshots, wantScreenshot)
		}
		if c.Slug == "cloakbrowser" {
			foundCloak = true
			if c.VersionPin == nil || *c.VersionPin != "0.6.5" {
				t.Errorf("cloakbrowser version_pin = %v, want \"0.6.5\"", c.VersionPin)
			}
		}
	}
	if !foundCloak {
		t.Error("expected cloakbrowser contender in seeds/contenders.json")
	}

	targets, err := LoadTargetsFile(targetsPath)
	if err != nil {
		t.Fatalf("LoadTargetsFile(%s) error: %v", targetsPath, err)
	}
	if len(targets) != 121 {
		t.Fatalf("targets count = %d, want 121", len(targets))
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
			"enabled": true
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
