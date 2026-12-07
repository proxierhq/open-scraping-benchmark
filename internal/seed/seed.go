package seed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Contender represents a single scraping tool entry in seeds/contenders.json.
type Contender struct {
	Slug                string  `json:"slug"`
	DisplayName         string  `json:"display_name"`
	Kind                string  `json:"kind"`
	Language            string  `json:"language"`
	DefaultMode         string  `json:"default_mode"`
	Headed              bool    `json:"headed"`
	SupportsScreenshots bool    `json:"supports_screenshots"`
	MemoryScope         string  `json:"memory_scope"`
	License             string  `json:"license"`
	RepoURL             string  `json:"repo_url"`
	VersionPin          *string `json:"version_pin"`
	Notes               *string `json:"notes"`
	Enabled             bool    `json:"enabled"`
	LiveTestEnabled     bool    `json:"live_test_enabled"`
}

// Target represents a benchmark target site entry in seeds/targets.json.
type Target struct {
	Domain   string `json:"domain"`
	URL      string `json:"url"`
	Category string `json:"category"`
	AntiBot  string `json:"anti_bot"`
	Enabled  bool   `json:"enabled"`
}

type rawContender struct {
	Slug                string  `json:"slug"`
	DisplayName         string  `json:"display_name"`
	Kind                string  `json:"kind"`
	Language            string  `json:"language"`
	DefaultMode         string  `json:"default_mode"`
	Headed              *bool   `json:"headed"`
	SupportsScreenshots *bool   `json:"supports_screenshots"`
	MemoryScope         string  `json:"memory_scope"`
	License             string  `json:"license"`
	RepoURL             string  `json:"repo_url"`
	VersionPin          *string `json:"version_pin"`
	Notes               *string `json:"notes"`
	Enabled             *bool   `json:"enabled"`
	LiveTestEnabled     *bool   `json:"live_test_enabled"`
}

type rawTarget struct {
	Domain   string `json:"domain"`
	URL      string `json:"url"`
	Category string `json:"category"`
	AntiBot  string `json:"anti_bot"`
	Enabled  *bool  `json:"enabled"`
}

// LoadContendersFile opens, parses, and validates a contenders JSON seed file.
func LoadContendersFile(filePath string) ([]Contender, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open contenders seed %s: %w", filePath, err)
	}
	defer f.Close()
	return ParseContenders(f)
}

// ParseContenders decodes and validates contenders JSON from r.
func ParseContenders(r io.Reader) ([]Contender, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	var raw []rawContender
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode contenders json: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("contenders seed list must not be empty")
	}

	seen := make(map[string]struct{}, len(raw))
	out := make([]Contender, 0, len(raw))
	for i, item := range raw {
		slug := strings.TrimSpace(item.Slug)
		if slug == "" {
			return nil, fmt.Errorf("contender[%d]: slug is required", i)
		}
		if _, dup := seen[slug]; dup {
			return nil, fmt.Errorf("contender[%d]: duplicate slug %q", i, slug)
		}
		seen[slug] = struct{}{}

		if strings.TrimSpace(item.DisplayName) == "" {
			return nil, fmt.Errorf("contender %q: display_name is required", slug)
		}
		if item.Kind != "http" && item.Kind != "browser" {
			return nil, fmt.Errorf("contender %q: invalid kind %q (must be \"http\" or \"browser\")", slug, item.Kind)
		}
		if strings.TrimSpace(item.Language) == "" {
			return nil, fmt.Errorf("contender %q: language is required", slug)
		}
		if strings.TrimSpace(item.DefaultMode) == "" {
			return nil, fmt.Errorf("contender %q: default_mode is required", slug)
		}
		if item.Headed == nil {
			return nil, fmt.Errorf("contender %q: headed boolean is required", slug)
		}
		if item.SupportsScreenshots == nil {
			return nil, fmt.Errorf("contender %q: supports_screenshots boolean is required", slug)
		}
		if item.MemoryScope != "container_cgroup" && item.MemoryScope != "stack_cgroup" {
			return nil, fmt.Errorf("contender %q: invalid memory_scope %q", slug, item.MemoryScope)
		}
		if strings.TrimSpace(item.License) == "" {
			return nil, fmt.Errorf("contender %q: license is required", slug)
		}
		if err := validateHTTPURL(item.RepoURL); err != nil {
			return nil, fmt.Errorf("contender %q: invalid repo_url: %w", slug, err)
		}
		if item.Enabled == nil {
			return nil, fmt.Errorf("contender %q: enabled boolean is required", slug)
		}
		if item.LiveTestEnabled == nil {
			return nil, fmt.Errorf("contender %q: live_test_enabled boolean is required", slug)
		}

		out = append(out, Contender{
			Slug:                slug,
			DisplayName:         strings.TrimSpace(item.DisplayName),
			Kind:                item.Kind,
			Language:            strings.TrimSpace(item.Language),
			DefaultMode:         strings.TrimSpace(item.DefaultMode),
			Headed:              *item.Headed,
			SupportsScreenshots: *item.SupportsScreenshots,
			MemoryScope:         item.MemoryScope,
			License:             strings.TrimSpace(item.License),
			RepoURL:             strings.TrimSpace(item.RepoURL),
			VersionPin:          trimOptionalString(item.VersionPin),
			Notes:               trimOptionalString(item.Notes),
			Enabled:             *item.Enabled,
			LiveTestEnabled:     *item.LiveTestEnabled,
		})
	}

	return out, nil
}

// LoadTargetsFile opens, parses, and validates a targets JSON seed file.
func LoadTargetsFile(filePath string) ([]Target, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open targets seed %s: %w", filePath, err)
	}
	defer f.Close()
	return ParseTargets(f)
}

// ParseTargets decodes and validates targets JSON from r.
func ParseTargets(r io.Reader) ([]Target, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	var raw []rawTarget
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode targets json: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("targets seed list must not be empty")
	}

	seen := make(map[string]struct{}, len(raw))
	out := make([]Target, 0, len(raw))
	for i, item := range raw {
		domain := strings.ToLower(strings.TrimSpace(item.Domain))
		if domain == "" {
			return nil, fmt.Errorf("target[%d]: domain is required", i)
		}
		if _, dup := seen[domain]; dup {
			return nil, fmt.Errorf("target[%d]: duplicate domain %q", i, domain)
		}
		seen[domain] = struct{}{}

		if err := validateHTTPURL(item.URL); err != nil {
			return nil, fmt.Errorf("target %q: invalid url: %w", domain, err)
		}
		if strings.TrimSpace(item.Category) == "" {
			return nil, fmt.Errorf("target %q: category is required", domain)
		}
		if strings.TrimSpace(item.AntiBot) == "" {
			return nil, fmt.Errorf("target %q: anti_bot is required", domain)
		}
		if item.Enabled == nil {
			return nil, fmt.Errorf("target %q: enabled boolean is required", domain)
		}

		out = append(out, Target{
			Domain:   domain,
			URL:      strings.TrimSpace(item.URL),
			Category: strings.TrimSpace(item.Category),
			AntiBot:  strings.TrimSpace(item.AntiBot),
			Enabled:  *item.Enabled,
		})
	}

	return out, nil
}

// UpsertAll idempotently upserts contenders and targets into PostgreSQL inside a transaction.
func UpsertAll(ctx context.Context, pool *pgxpool.Pool, contenders []Contender, targets []Target) error {
	if pool == nil {
		return errors.New("postgres pool is nil")
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin seed transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	for _, c := range contenders {
		_, err := tx.Exec(ctx, `
			INSERT INTO bench.contenders (
				slug,
				display_name,
				kind,
				language,
				default_mode,
				headed,
				supports_screenshots,
				memory_scope,
				license,
				repo_url,
				version_pin,
				notes,
				enabled,
				live_test_enabled,
				updated_at
			) VALUES (
				$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW()
			)
			ON CONFLICT (slug) DO UPDATE SET
				display_name         = EXCLUDED.display_name,
				kind                 = EXCLUDED.kind,
				language             = EXCLUDED.language,
				default_mode         = EXCLUDED.default_mode,
				headed               = EXCLUDED.headed,
				supports_screenshots = EXCLUDED.supports_screenshots,
				memory_scope         = EXCLUDED.memory_scope,
				license              = EXCLUDED.license,
				repo_url             = EXCLUDED.repo_url,
				version_pin          = EXCLUDED.version_pin,
				notes                = EXCLUDED.notes,
				enabled              = EXCLUDED.enabled,
				live_test_enabled    = EXCLUDED.live_test_enabled,
				updated_at           = NOW()
		`,
			c.Slug,
			c.DisplayName,
			c.Kind,
			c.Language,
			c.DefaultMode,
			c.Headed,
			c.SupportsScreenshots,
			c.MemoryScope,
			c.License,
			c.RepoURL,
			c.VersionPin,
			c.Notes,
			c.Enabled,
			c.LiveTestEnabled,
		)
		if err != nil {
			return fmt.Errorf("upsert contender %q: %w", c.Slug, err)
		}
	}

	for _, t := range targets {
		_, err := tx.Exec(ctx, `
			INSERT INTO bench.targets (
				domain,
				url,
				category,
				anti_bot,
				enabled,
				updated_at
			) VALUES (
				$1, $2, $3, $4, $5, NOW()
			)
			ON CONFLICT (domain) DO UPDATE SET
				url        = EXCLUDED.url,
				category   = EXCLUDED.category,
				anti_bot   = EXCLUDED.anti_bot,
				enabled    = EXCLUDED.enabled,
				updated_at = NOW()
		`,
			t.Domain,
			t.URL,
			t.Category,
			t.AntiBot,
			t.Enabled,
		)
		if err != nil {
			return fmt.Errorf("upsert target %q: %w", t.Domain, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit seed transaction: %w", err)
	}
	return nil
}

func validateHTTPURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("url is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("host is empty")
	}
	return nil
}

func trimOptionalString(v *string) *string {
	if v == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*v)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}
