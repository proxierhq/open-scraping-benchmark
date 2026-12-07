package db

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/proxierhq/open-scraping-benchmark/internal/ssrf"
)

type rowQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

var sensitiveTargetQueryKeys = map[string]struct{}{
	"password":      {},
	"passwd":        {},
	"pwd":           {},
	"pass":          {},
	"secret":        {},
	"clientsecret":  {},
	"token":         {},
	"accesstoken":   {},
	"authtoken":     {},
	"refreshtoken":  {},
	"idtoken":       {},
	"apikey":        {},
	"accesskey":     {},
	"secretkey":     {},
	"privatekey":    {},
	"authkey":       {},
	"key":           {},
	"auth":          {},
	"authorization": {},
	"credential":    {},
	"credentials":   {},
	"session":       {},
	"sessionid":     {},
	"sid":           {},
	"sig":           {},
	"signature":     {},
	"jwt":           {},
	"bearer":        {},
	"cookie":        {},
	"user":          {},
	"username":      {},
}

func isSensitiveTargetQueryKey(rawKey string) bool {
	k := strings.ToLower(strings.TrimSpace(rawKey))
	k = strings.ReplaceAll(k, "_", "")
	k = strings.ReplaceAll(k, "-", "")
	if _, found := sensitiveTargetQueryKeys[k]; found {
		return true
	}
	for _, prefix := range []string{"xamz", "xgoog"} {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	for _, suffix := range []string{
		"credential",
		"credentials",
		"signature",
		"token",
		"secret",
		"password",
		"passwd",
		"apikey",
		"accesskey",
		"secretkey",
		"privatekey",
	} {
		if strings.HasSuffix(k, suffix) {
			return true
		}
	}
	return false
}

// ValidateTargetURL validates a target URL for admin writes, rejecting non-http(s)
// URLs, embedded userinfo credentials, malformed query strings, and credential
// query parameters while preserving canonical public query parameters.
func ValidateTargetURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: url is required", ErrInvalidInput)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%w: url must be a valid http(s) URL", ErrInvalidInput)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: url must not contain embedded credentials", ErrInvalidInput)
	}
	if u.RawQuery != "" {
		query, qErr := url.ParseQuery(u.RawQuery)
		if qErr != nil {
			return "", fmt.Errorf("%w: url contains an invalid query string", ErrInvalidInput)
		}
		for key := range query {
			if isSensitiveTargetQueryKey(key) {
				return "", fmt.Errorf("%w: url must not contain credential query parameter %q", ErrInvalidInput, key)
			}
		}
	}
	return trimmed, nil
}

// SanitizePublicTargetURL projects a stored target URL into a credential-free
// public URL by stripping embedded userinfo, fragments, and sensitive/malformed
// query parameters while preserving canonical non-sensitive query parameters.
func SanitizePublicTargetURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	u.User = nil
	u.Fragment = ""
	if u.RawQuery != "" {
		parts := strings.Split(u.RawQuery, "&")
		kept := make([]string, 0, len(parts))
		for _, part := range parts {
			if part == "" || strings.Contains(part, ";") {
				continue
			}
			rawKey := part
			rawVal := ""
			hasVal := false
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				rawKey = part[:eq]
				rawVal = part[eq+1:]
				hasVal = true
			}
			decodedKey, decErr := url.QueryUnescape(rawKey)
			if decErr != nil {
				continue
			}
			if hasVal {
				if _, valErr := url.QueryUnescape(rawVal); valErr != nil {
					continue
				}
			}
			if isSensitiveTargetQueryKey(decodedKey) {
				continue
			}
			kept = append(kept, part)
		}
		u.RawQuery = strings.Join(kept, "&")
	}
	return u.String()
}

var _ ssrf.BlocklistMatcher = (*Store)(nil)

// ListContenders returns contenders from `bench.contenders` ordered by slug.
func (s *Store) ListContenders(ctx context.Context, enabledOnly bool) ([]Contender, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}

	query := `
		SELECT slug, display_name, kind, language, default_mode, headed,
		       supports_screenshots, memory_scope, license, repo_url,
		       version_pin, installed_version, notes, enabled, live_test_enabled, created_at, updated_at
		FROM bench.contenders
	`
	if enabledOnly {
		query += ` WHERE enabled = TRUE`
	}
	query += ` ORDER BY slug ASC`

	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list contenders: %w", err)
	}
	defer rows.Close()

	out := make([]Contender, 0)
	for rows.Next() {
		var c Contender
		if err := rows.Scan(
			&c.Slug,
			&c.DisplayName,
			&c.Kind,
			&c.Language,
			&c.DefaultMode,
			&c.Headed,
			&c.SupportsScreenshots,
			&c.MemoryScope,
			&c.License,
			&c.RepoURL,
			&c.VersionPin,
			&c.InstalledVersion,
			&c.Notes,
			&c.Enabled,
			&c.LiveTestEnabled,
			&c.CreatedAt,
			&c.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan contender: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate contenders: %w", err)
	}
	return out, nil
}

// GetContender loads a single contender by slug.
func (s *Store) GetContender(ctx context.Context, slug string) (*Contender, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	var c Contender
	err := s.pool.QueryRow(ctx, `
		SELECT slug, display_name, kind, language, default_mode, headed,
		       supports_screenshots, memory_scope, license, repo_url,
		       version_pin, installed_version, notes, enabled, live_test_enabled, created_at, updated_at
		FROM bench.contenders
		WHERE slug = $1
	`, strings.TrimSpace(slug)).Scan(
		&c.Slug,
		&c.DisplayName,
		&c.Kind,
		&c.Language,
		&c.DefaultMode,
		&c.Headed,
		&c.SupportsScreenshots,
		&c.MemoryScope,
		&c.License,
		&c.RepoURL,
		&c.VersionPin,
		&c.InstalledVersion,
		&c.Notes,
		&c.Enabled,
		&c.LiveTestEnabled,
		&c.CreatedAt,
		&c.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get contender %q: %w", slug, err)
	}
	return &c, nil
}

// UpdateContender updates mutable metadata/flags on a contender by slug.
func (s *Store) UpdateContender(ctx context.Context, slug string, patch ContenderPatch) (*Contender, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if patch.MemoryScope != nil && *patch.MemoryScope != "container_cgroup" && *patch.MemoryScope != "stack_cgroup" {
		return nil, fmt.Errorf("%w: invalid memory_scope", ErrInvalidInput)
	}

	var c Contender
	err := s.pool.QueryRow(ctx, `
		UPDATE bench.contenders
		SET display_name         = COALESCE($2, display_name),
		    default_mode         = COALESCE($3, default_mode),
		    headed               = COALESCE($4, headed),
		    supports_screenshots = COALESCE($5, supports_screenshots),
		    memory_scope         = COALESCE($6, memory_scope),
		    version_pin          = CASE WHEN $7::text IS NOT NULL THEN NULLIF($7::text, '') ELSE version_pin END,
		    notes                = CASE WHEN $8::text IS NOT NULL THEN NULLIF($8::text, '') ELSE notes END,
		    enabled              = COALESCE($9, enabled),
		    live_test_enabled    = COALESCE($10, live_test_enabled),
		    updated_at           = NOW()
		WHERE slug = $1
		RETURNING slug, display_name, kind, language, default_mode, headed,
		          supports_screenshots, memory_scope, license, repo_url,
		          version_pin, installed_version, notes, enabled, live_test_enabled, created_at, updated_at
	`,
		strings.TrimSpace(slug),
		trimPtr(patch.DisplayName),
		trimPtr(patch.DefaultMode),
		patch.Headed,
		patch.SupportsScreenshots,
		patch.MemoryScope,
		trimPtr(patch.VersionPin),
		trimPtr(patch.Notes),
		patch.Enabled,
		patch.LiveTestEnabled,
	).Scan(
		&c.Slug,
		&c.DisplayName,
		&c.Kind,
		&c.Language,
		&c.DefaultMode,
		&c.Headed,
		&c.SupportsScreenshots,
		&c.MemoryScope,
		&c.License,
		&c.RepoURL,
		&c.VersionPin,
		&c.InstalledVersion,
		&c.Notes,
		&c.Enabled,
		&c.LiveTestEnabled,
		&c.CreatedAt,
		&c.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("update contender %q: %w", slug, err)
	}
	return &c, nil
}

// UpdateContenderInstalledVersion records the latest runtime-reported tool version
// for a contender without disturbing admin metadata `updated_at` timestamps.
func (s *Store) UpdateContenderInstalledVersion(ctx context.Context, slug, version string) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	cleanSlug := strings.TrimSpace(slug)
	cleanVer := strings.TrimSpace(version)
	if cleanSlug == "" || cleanVer == "" {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `
		UPDATE bench.contenders
		SET installed_version = $2
		WHERE slug = $1
		  AND installed_version IS DISTINCT FROM $2
	`, cleanSlug, cleanVer); err != nil {
		return fmt.Errorf("update contender %q installed_version: %w", cleanSlug, err)
	}
	return nil
}

// ListTargets returns target sites from `bench.targets` ordered by domain.
func (s *Store) ListTargets(ctx context.Context, enabledOnly bool) ([]Target, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}

	query := `
		SELECT id, domain, url, category, anti_bot, enabled, created_at, updated_at
		FROM bench.targets
	`
	if enabledOnly {
		query += ` WHERE enabled = TRUE`
	}
	query += ` ORDER BY domain ASC`

	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list targets: %w", err)
	}
	defer rows.Close()

	out := make([]Target, 0)
	for rows.Next() {
		var t Target
		if err := rows.Scan(
			&t.ID, &t.Domain, &t.URL, &t.Category, &t.AntiBot, &t.Enabled, &t.CreatedAt, &t.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan target: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate targets: %w", err)
	}
	return out, nil
}

// ListPublicDomains returns active enabled target domains ordered by domain ASC
// along with distinct sorted non-empty category and anti_bot_vendor facets.
func (s *Store) ListPublicDomains(ctx context.Context) (*PublicDomainsCatalog, error) {
	if s == nil || s.pool == nil {
		return &PublicDomainsCatalog{
			Domains:        []PublicDomain{},
			Categories:     []string{},
			AntiBotVendors: []string{},
		}, nil
	}

	domains, err := s.listActivePublicDomains(ctx, "", "")
	if err != nil {
		return nil, err
	}

	catSet := make(map[string]struct{})
	vendorSet := make(map[string]struct{})
	for _, d := range domains {
		if cat := strings.TrimSpace(d.Category); cat != "" {
			catSet[cat] = struct{}{}
		}
		if vendor := strings.TrimSpace(d.AntiBot); vendor != "" {
			vendorSet[vendor] = struct{}{}
		}
	}

	categories := make([]string, 0, len(catSet))
	for cat := range catSet {
		categories = append(categories, cat)
	}
	slices.Sort(categories)

	vendors := make([]string, 0, len(vendorSet))
	for vendor := range vendorSet {
		vendors = append(vendors, vendor)
	}
	slices.Sort(vendors)

	return &PublicDomainsCatalog{
		Domains:        domains,
		Categories:     categories,
		AntiBotVendors: vendors,
	}, nil
}

func (s *Store) listActivePublicDomains(ctx context.Context, category, antiBot string) ([]PublicDomain, error) {
	return listActivePublicDomainsQuerier(ctx, s.pool, category, antiBot)
}

func listActivePublicDomainsQuerier(ctx context.Context, q rowQuerier, category, antiBot string) ([]PublicDomain, error) {
	rows, err := q.Query(ctx, `
		SELECT domain, url, category, anti_bot
		FROM bench.targets
		WHERE enabled = TRUE
		  AND ($1 = '' OR LOWER(category) = LOWER($1))
		  AND ($2 = '' OR LOWER(anti_bot) = LOWER($2))
		ORDER BY domain ASC
	`, strings.TrimSpace(category), strings.TrimSpace(antiBot))
	if err != nil {
		return nil, fmt.Errorf("list public domains: %w", err)
	}
	defer rows.Close()

	out := make([]PublicDomain, 0)
	for rows.Next() {
		var d PublicDomain
		if err := rows.Scan(&d.Domain, &d.URL, &d.Category, &d.AntiBot); err != nil {
			return nil, fmt.Errorf("scan public domain: %w", err)
		}
		d.URL = SanitizePublicTargetURL(d.URL)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate public domains: %w", err)
	}
	return out, nil
}

// CreateTarget inserts a new target site into `bench.targets`.
func (s *Store) CreateTarget(ctx context.Context, t Target) (*Target, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	domain := normalizeDomainKey(t.Domain)
	if domain == "" || strings.TrimSpace(t.URL) == "" || strings.TrimSpace(t.Category) == "" || strings.TrimSpace(t.AntiBot) == "" {
		return nil, fmt.Errorf("%w: domain, url, category, and anti_bot are required", ErrInvalidInput)
	}
	cleanURL, err := ValidateTargetURL(t.URL)
	if err != nil {
		return nil, err
	}

	var out Target
	err = s.pool.QueryRow(ctx, `
		INSERT INTO bench.targets (domain, url, category, anti_bot, enabled)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, domain, url, category, anti_bot, enabled, created_at, updated_at
	`, domain, cleanURL, strings.TrimSpace(t.Category), strings.TrimSpace(t.AntiBot), t.Enabled).Scan(
		&out.ID, &out.Domain, &out.URL, &out.Category, &out.AntiBot, &out.Enabled, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, fmt.Errorf("%w: target domain %q already exists", ErrConflict, domain)
		}
		return nil, fmt.Errorf("create target: %w", err)
	}
	return &out, nil
}

// BulkUpsertTargets idempotently upserts multiple targets in a single transaction.
func (s *Store) BulkUpsertTargets(ctx context.Context, targets []Target) ([]Target, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if len(targets) == 0 {
		return []Target{}, nil
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin bulk targets tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	out := make([]Target, 0, len(targets))
	for _, t := range targets {
		domain := normalizeDomainKey(t.Domain)
		if domain == "" || strings.TrimSpace(t.URL) == "" || strings.TrimSpace(t.Category) == "" || strings.TrimSpace(t.AntiBot) == "" {
			return nil, fmt.Errorf("%w: each target requires domain, url, category, and anti_bot", ErrInvalidInput)
		}
		cleanURL, err := ValidateTargetURL(t.URL)
		if err != nil {
			return nil, err
		}
		var row Target
		err = tx.QueryRow(ctx, `
			INSERT INTO bench.targets (domain, url, category, anti_bot, enabled, updated_at)
			VALUES ($1, $2, $3, $4, $5, NOW())
			ON CONFLICT (domain) DO UPDATE SET
				url        = EXCLUDED.url,
				category   = EXCLUDED.category,
				anti_bot   = EXCLUDED.anti_bot,
				enabled    = EXCLUDED.enabled,
				updated_at = NOW()
			RETURNING id, domain, url, category, anti_bot, enabled, created_at, updated_at
		`, domain, cleanURL, strings.TrimSpace(t.Category), strings.TrimSpace(t.AntiBot), t.Enabled).Scan(
			&row.ID, &row.Domain, &row.URL, &row.Category, &row.AntiBot, &row.Enabled, &row.CreatedAt, &row.UpdatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("upsert target %q: %w", domain, err)
		}
		out = append(out, row)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit bulk targets tx: %w", err)
	}
	return out, nil
}

// UpdateTarget updates fields on an existing target by ID.
func (s *Store) UpdateTarget(ctx context.Context, id int64, patch TargetPatch) (*Target, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}

	var domainPtr *string
	if patch.Domain != nil {
		d := normalizeDomainKey(*patch.Domain)
		if d == "" {
			return nil, fmt.Errorf("%w: domain cannot be empty", ErrInvalidInput)
		}
		domainPtr = &d
	}

	var urlPtr *string
	if patch.URL != nil {
		cleanURL, err := ValidateTargetURL(*patch.URL)
		if err != nil {
			return nil, err
		}
		urlPtr = &cleanURL
	}

	var out Target
	err := s.pool.QueryRow(ctx, `
		UPDATE bench.targets
		SET domain     = COALESCE($2, domain),
		    url        = COALESCE($3, url),
		    category   = COALESCE($4, category),
		    anti_bot   = COALESCE($5, anti_bot),
		    enabled    = COALESCE($6, enabled),
		    updated_at = NOW()
		WHERE id = $1
		RETURNING id, domain, url, category, anti_bot, enabled, created_at, updated_at
	`,
		id,
		domainPtr,
		urlPtr,
		trimPtr(patch.Category),
		trimPtr(patch.AntiBot),
		patch.Enabled,
	).Scan(
		&out.ID, &out.Domain, &out.URL, &out.Category, &out.AntiBot, &out.Enabled, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		if isUniqueViolation(err) {
			return nil, fmt.Errorf("%w: target domain already exists", ErrConflict)
		}
		return nil, fmt.Errorf("update target %d: %w", id, err)
	}
	return &out, nil
}

// DeleteTarget removes a target by ID.
func (s *Store) DeleteTarget(ctx context.Context, id int64) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM bench.targets WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete target %d: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ListBlocklist returns all blocklisted domains ordered alphabetically.
func (s *Store) ListBlocklist(ctx context.Context) ([]BlocklistDomain, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	rows, err := s.pool.Query(ctx, `
		SELECT domain, reason, created_at
		FROM bench.blocklist_domains
		ORDER BY domain ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list blocklist: %w", err)
	}
	defer rows.Close()

	out := make([]BlocklistDomain, 0)
	for rows.Next() {
		var b BlocklistDomain
		if err := rows.Scan(&b.Domain, &b.Reason, &b.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan blocklist domain: %w", err)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate blocklist: %w", err)
	}
	return out, nil
}

// AddBlocklistDomain upserts a normalized domain into `bench.blocklist_domains`.
func (s *Store) AddBlocklistDomain(ctx context.Context, domain, reason string) (*BlocklistDomain, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	norm := normalizeDomainKey(domain)
	reason = strings.TrimSpace(reason)
	if norm == "" || reason == "" {
		return nil, fmt.Errorf("%w: domain and reason are required", ErrInvalidInput)
	}

	var out BlocklistDomain
	err := s.pool.QueryRow(ctx, `
		INSERT INTO bench.blocklist_domains (domain, reason)
		VALUES ($1, $2)
		ON CONFLICT (domain) DO UPDATE SET reason = EXCLUDED.reason
		RETURNING domain, reason, created_at
	`, norm, reason).Scan(&out.Domain, &out.Reason, &out.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("add blocklist domain %q: %w", norm, err)
	}
	return &out, nil
}

// DeleteBlocklistDomain removes a domain from `bench.blocklist_domains`.
func (s *Store) DeleteBlocklistDomain(ctx context.Context, domain string) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	norm := normalizeDomainKey(domain)
	if norm == "" {
		return ErrNotFound
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM bench.blocklist_domains WHERE domain = $1`, norm)
	if err != nil {
		return fmt.Errorf("delete blocklist domain %q: %w", norm, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// IsBlocklisted implements ssrf.BlocklistMatcher, checking exact host and all
// parent domain suffixes against `bench.blocklist_domains`.
func (s *Store) IsBlocklisted(ctx context.Context, host string) (bool, error) {
	if s == nil || s.pool == nil {
		return false, nil
	}
	norm := normalizeDomainKey(host)
	candidates := ssrf.DomainCandidates(norm)
	if len(candidates) == 0 {
		return false, nil
	}
	var matched bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM bench.blocklist_domains
			WHERE domain = ANY($1)
		)
	`, candidates).Scan(&matched)
	if err != nil {
		return false, fmt.Errorf("check blocklist for %q: %w", norm, err)
	}
	return matched, nil
}

func normalizeDomainKey(raw string) string {
	d := strings.TrimSpace(raw)
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return ""
	}
	if normalized, err := ssrf.NormalizeHostname(d); err == nil {
		return normalized
	}
	return strings.ToLower(d)
}

func trimPtr(p *string) *string {
	if p == nil {
		return nil
	}
	t := strings.TrimSpace(*p)
	return &t
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
