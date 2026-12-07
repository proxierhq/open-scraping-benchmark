package db

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
)

// DailyLeaderboardRow combines contender metadata with its latest daily rollup.
type DailyLeaderboardRow struct {
	metrics.ContenderRollup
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

// DailyLeaderboard represents the latest completed daily benchmark run and its rollups.
type DailyLeaderboard struct {
	RunID          string
	RunnerLocation string
	JudgeMode      string
	CompletedAt    *time.Time
	Rows           []DailyLeaderboardRow
}

// DailyMatrix represents the latest completed daily run metadata, ranked contenders,
// active filtered target domains, and compact domain x contender attempt cells.
type DailyMatrix struct {
	RunID          *string
	RunnerLocation string
	JudgeMode      string
	CompletedAt    *time.Time
	Contenders     []DailyLeaderboardRow
	Domains        []PublicDomain
	Cells          []MatrixCell
}

// Store wraps pgxpool for benchmark queries strictly inside the `bench` schema.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore creates a Store backed by pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// LatestDailyLeaderboard loads the latest completed daily run and its contender rollups,
// optionally filtered by target category and/or anti_bot tag.
// If no completed daily run exists yet, it returns (nil, nil).
func (s *Store) LatestDailyLeaderboard(ctx context.Context, category, antiBot string) (*DailyLeaderboard, error) {
	if s == nil || s.pool == nil {
		return nil, nil
	}

	category = strings.TrimSpace(category)
	antiBot = strings.TrimSpace(antiBot)

	var board DailyLeaderboard
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, runner_location, judge_mode, completed_at
		FROM bench.runs
		WHERE run_type = 'daily' AND status = 'completed'
		ORDER BY completed_at DESC NULLS LAST, created_at DESC
		LIMIT 1
	`).Scan(&board.RunID, &board.RunnerLocation, &board.JudgeMode, &board.CompletedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("query latest daily run: %w", err)
	}

	rows, err := s.loadDailyLeaderboardRows(ctx, board.RunID, category, antiBot)
	if err != nil {
		return nil, err
	}
	board.Rows = rows
	return &board, nil
}

// LatestDailyMatrix loads the latest completed daily run matrix payload inside a
// single read-only REPEATABLE READ transaction so domains, deduplicated cells, and
// contender rankings all come from the same snapshot:
//   - active enabled target domains matching optional category/anti_bot filters
//   - at most one latest attempt per (domain, contender_slug) pair (created_at DESC, id DESC)
//   - contender rankings computed directly from those exact returned matrix cells
//
// When no completed daily run exists yet, RunID and CompletedAt are nil, Contenders
// and Cells are empty non-nil slices, and Domains contains active filtered targets.
// Strictly omits `visible_text_sample`, raw HTML, credentials, and `error_message`.
func (s *Store) LatestDailyMatrix(ctx context.Context, category, antiBot string) (*DailyMatrix, error) {
	if s == nil || s.pool == nil {
		return &DailyMatrix{
			Contenders: []DailyLeaderboardRow{},
			Domains:    []PublicDomain{},
			Cells:      []MatrixCell{},
		}, nil
	}

	category = strings.TrimSpace(category)
	antiBot = strings.TrimSpace(antiBot)

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("begin latest daily matrix tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	domains, err := listActivePublicDomainsQuerier(ctx, tx, category, antiBot)
	if err != nil {
		return nil, err
	}

	var (
		runID          string
		runnerLocation string
		judgeMode      string
		completedAt    *time.Time
	)
	err = tx.QueryRow(ctx, `
		SELECT id::text, runner_location, judge_mode, completed_at
		FROM bench.runs
		WHERE run_type = 'daily' AND status = 'completed'
		ORDER BY completed_at DESC NULLS LAST, created_at DESC
		LIMIT 1
	`).Scan(&runID, &runnerLocation, &judgeMode, &completedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &DailyMatrix{
				Contenders: []DailyLeaderboardRow{},
				Domains:    domains,
				Cells:      []MatrixCell{},
			}, nil
		}
		return nil, fmt.Errorf("query latest daily run for matrix: %w", err)
	}

	cellRows, err := tx.Query(ctx, `
		SELECT
			latest.id,
			latest.domain,
			latest.contender_slug,
			latest.verdict,
			latest.verdict_source,
			latest.verdict_reason,
			latest.http_status,
			latest.timing_ms,
			latest.peak_memory_mb,
			latest.memory_scope,
			latest.screenshot_id,
			c.display_name,
			c.kind,
			c.language,
			c.default_mode,
			c.headed,
			c.supports_screenshots,
			c.memory_scope,
			c.license,
			c.repo_url,
			c.version_pin,
			COALESCE(r.installed_version, c.installed_version) AS installed_version,
			c.notes,
			c.enabled,
			c.live_test_enabled
		FROM (
			SELECT DISTINCT ON (t.domain, a.contender_slug)
				a.id,
				t.domain,
				a.contender_slug,
				a.verdict,
				a.verdict_source,
				COALESCE(a.verdict_reason, '') AS verdict_reason,
				a.http_status,
				a.timing_ms,
				a.peak_memory_mb,
				a.memory_scope,
				a.screenshot_id
			FROM bench.attempts a
			JOIN bench.targets t ON t.id = a.target_id
			WHERE a.run_id = $1::uuid
			  AND t.enabled = TRUE
			  AND ($2 = '' OR LOWER(t.category) = LOWER($2))
			  AND ($3 = '' OR LOWER(t.anti_bot) = LOWER($3))
			ORDER BY t.domain ASC, a.contender_slug ASC, a.created_at DESC, a.id DESC
		) latest
		JOIN bench.contenders c ON c.slug = latest.contender_slug
		LEFT JOIN bench.run_contender_rollups r ON r.run_id = $1::uuid AND r.contender_slug = latest.contender_slug
		ORDER BY latest.domain ASC, latest.contender_slug ASC
	`, runID, category, antiBot)
	if err != nil {
		return nil, fmt.Errorf("query latest daily matrix cells: %w", err)
	}
	defer cellRows.Close()

	cells := make([]MatrixCell, 0)
	samples := make([]metrics.AttemptSample, 0)
	metaBySlug := make(map[string]DailyLeaderboardRow)
	for cellRows.Next() {
		var (
			cell MatrixCell
			meta DailyLeaderboardRow
		)
		if err := cellRows.Scan(
			&cell.AttemptID,
			&cell.Domain,
			&cell.ContenderSlug,
			&cell.Verdict,
			&cell.VerdictSource,
			&cell.VerdictReason,
			&cell.HTTPStatus,
			&cell.TimingMS,
			&cell.PeakMemoryMB,
			&cell.MemoryScope,
			&cell.ScreenshotID,
			&meta.DisplayName,
			&meta.Kind,
			&meta.Language,
			&meta.DefaultMode,
			&meta.Headed,
			&meta.SupportsScreenshots,
			&meta.MemoryScope,
			&meta.License,
			&meta.RepoURL,
			&meta.VersionPin,
			&meta.InstalledVersion,
			&meta.Notes,
			&meta.Enabled,
			&meta.LiveTestEnabled,
		); err != nil {
			return nil, fmt.Errorf("scan latest daily matrix cell: %w", err)
		}
		cell.ScreenshotURL = ScreenshotPath(cell.ScreenshotID)
		cells = append(cells, cell)
		samples = append(samples, metrics.AttemptSample{
			ContenderSlug: cell.ContenderSlug,
			Verdict:       cell.Verdict,
			TimingMS:      cell.TimingMS,
			PeakMemoryMB:  cell.PeakMemoryMB,
		})
		if _, exists := metaBySlug[cell.ContenderSlug]; !exists {
			metaBySlug[cell.ContenderSlug] = meta
		}
	}
	if err := cellRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate latest daily matrix cells: %w", err)
	}

	rollups := metrics.ComputeRollups(samples)
	contenders := make([]DailyLeaderboardRow, 0, len(rollups))
	for _, r := range rollups {
		row := metaBySlug[r.ContenderSlug]
		ver := row.InstalledVersion
		row.ContenderRollup = r
		row.InstalledVersion = ver
		contenders = append(contenders, row)
	}

	return &DailyMatrix{
		RunID:          &runID,
		RunnerLocation: runnerLocation,
		JudgeMode:      judgeMode,
		CompletedAt:    completedAt,
		Contenders:     contenders,
		Domains:        domains,
		Cells:          cells,
	}, nil
}

func (s *Store) loadDailyLeaderboardRows(ctx context.Context, runID, category, antiBot string) ([]DailyLeaderboardRow, error) {
	if category == "" && antiBot == "" {
		rows, err := s.pool.Query(ctx, `
			SELECT
				r.contender_slug,
				c.display_name,
				c.kind,
				c.language,
				c.default_mode,
				c.headed,
				c.supports_screenshots,
				c.memory_scope,
				c.license,
				c.repo_url,
				c.version_pin,
				COALESCE(r.installed_version, c.installed_version) AS installed_version,
				c.notes,
				c.enabled,
				c.live_test_enabled,
				r.total_attempts,
				r.pass_count,
				r.blocked_count,
				r.error_count,
				r.success_rate,
				r.latency_p50_ms,
				r.latency_p95_ms,
				r.memory_p50_mb,
				r.memory_p95_mb
			FROM bench.run_contender_rollups r
			JOIN bench.contenders c ON c.slug = r.contender_slug
			WHERE r.run_id = $1::uuid
			ORDER BY
				r.success_rate DESC,
				r.latency_p50_ms ASC,
				r.memory_p50_mb ASC NULLS LAST,
				r.contender_slug ASC
		`, runID)
		if err != nil {
			return nil, fmt.Errorf("query daily leaderboard rollups: %w", err)
		}
		defer rows.Close()

		out := make([]DailyLeaderboardRow, 0)
		for rows.Next() {
			var row DailyLeaderboardRow
			if err := rows.Scan(
				&row.ContenderSlug,
				&row.DisplayName,
				&row.Kind,
				&row.Language,
				&row.DefaultMode,
				&row.Headed,
				&row.SupportsScreenshots,
				&row.MemoryScope,
				&row.License,
				&row.RepoURL,
				&row.VersionPin,
				&row.InstalledVersion,
				&row.Notes,
				&row.Enabled,
				&row.LiveTestEnabled,
				&row.TotalAttempts,
				&row.PassCount,
				&row.BlockedCount,
				&row.ErrorCount,
				&row.SuccessRate,
				&row.LatencyP50MS,
				&row.LatencyP95MS,
				&row.MemoryP50MB,
				&row.MemoryP95MB,
			); err != nil {
				return nil, fmt.Errorf("scan daily leaderboard row: %w", err)
			}
			out = append(out, row)
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("iterate daily leaderboard rows: %w", err)
		}
		return out, nil
	}

	// Filtered path: compute rollups dynamically from matching attempts (strictly omitting visible_text_sample).
	rows, err := s.pool.Query(ctx, `
		SELECT
			a.contender_slug,
			a.verdict,
			a.timing_ms,
			a.peak_memory_mb,
			c.display_name,
			c.kind,
			c.language,
			c.default_mode,
			c.headed,
			c.supports_screenshots,
			c.memory_scope,
			c.license,
			c.repo_url,
			c.version_pin,
			COALESCE(r.installed_version, c.installed_version) AS installed_version,
			c.notes,
			c.enabled,
			c.live_test_enabled
		FROM bench.attempts a
		JOIN bench.targets t ON t.id = a.target_id
		JOIN bench.contenders c ON c.slug = a.contender_slug
		LEFT JOIN bench.run_contender_rollups r ON r.run_id = a.run_id AND r.contender_slug = a.contender_slug
		WHERE a.run_id = $1::uuid
		  AND ($2 = '' OR LOWER(t.category) = LOWER($2))
		  AND ($3 = '' OR LOWER(t.anti_bot) = LOWER($3))
	`, runID, category, antiBot)
	if err != nil {
		return nil, fmt.Errorf("query filtered daily leaderboard attempts: %w", err)
	}
	defer rows.Close()

	samples := make([]metrics.AttemptSample, 0)
	metaBySlug := make(map[string]DailyLeaderboardRow)
	for rows.Next() {
		var (
			sample metrics.AttemptSample
			meta   DailyLeaderboardRow
		)
		if err := rows.Scan(
			&sample.ContenderSlug,
			&sample.Verdict,
			&sample.TimingMS,
			&sample.PeakMemoryMB,
			&meta.DisplayName,
			&meta.Kind,
			&meta.Language,
			&meta.DefaultMode,
			&meta.Headed,
			&meta.SupportsScreenshots,
			&meta.MemoryScope,
			&meta.License,
			&meta.RepoURL,
			&meta.VersionPin,
			&meta.InstalledVersion,
			&meta.Notes,
			&meta.Enabled,
			&meta.LiveTestEnabled,
		); err != nil {
			return nil, fmt.Errorf("scan filtered leaderboard attempt: %w", err)
		}
		samples = append(samples, sample)
		if _, exists := metaBySlug[sample.ContenderSlug]; !exists {
			metaBySlug[sample.ContenderSlug] = meta
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate filtered leaderboard attempts: %w", err)
	}

	rollups := metrics.ComputeRollups(samples)
	out := make([]DailyLeaderboardRow, 0, len(rollups))
	for _, r := range rollups {
		row := metaBySlug[r.ContenderSlug]
		ver := row.InstalledVersion
		row.ContenderRollup = r
		row.InstalledVersion = ver
		out = append(out, row)
	}
	return out, nil
}

// DailyHistory returns completed daily benchmark rollups over the last `days` days,
// optionally filtered by target category and/or anti_bot tag.
func (s *Store) DailyHistory(ctx context.Context, days int, category, antiBot string) ([]DailyHistoryRun, error) {
	if s == nil || s.pool == nil {
		return []DailyHistoryRun{}, nil
	}
	if days <= 0 {
		days = 30
	}
	if days > 365 {
		days = 365
	}
	category = strings.TrimSpace(category)
	antiBot = strings.TrimSpace(antiBot)

	cutoff := time.Now().UTC().AddDate(0, 0, -days)
	runRows, err := s.pool.Query(ctx, `
		SELECT id::text, COALESCE(completed_at, created_at)
		FROM bench.runs
		WHERE run_type = 'daily'
		  AND status = 'completed'
		  AND COALESCE(completed_at, created_at) >= $1
		ORDER BY COALESCE(completed_at, created_at) ASC
	`, cutoff)
	if err != nil {
		return nil, fmt.Errorf("query daily history runs: %w", err)
	}
	defer runRows.Close()

	runs := make([]DailyHistoryRun, 0)
	runIDs := make([]string, 0)
	indexByRunID := make(map[string]int)
	for runRows.Next() {
		var (
			runID       string
			completedAt time.Time
		)
		if err := runRows.Scan(&runID, &completedAt); err != nil {
			return nil, fmt.Errorf("scan daily history run: %w", err)
		}
		indexByRunID[runID] = len(runs)
		runIDs = append(runIDs, runID)
		runs = append(runs, DailyHistoryRun{
			RunID:       runID,
			Date:        completedAt.UTC().Format("2006-01-02"),
			CompletedAt: completedAt.UTC(),
			Contenders:  []metrics.ContenderRollup{},
		})
	}
	if err := runRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate daily history runs: %w", err)
	}
	if len(runs) == 0 {
		return runs, nil
	}

	if category == "" && antiBot == "" {
		rollupRows, err := s.pool.Query(ctx, `
			SELECT
				run_id::text,
				contender_slug,
				installed_version,
				total_attempts,
				pass_count,
				blocked_count,
				error_count,
				success_rate,
				latency_p50_ms,
				latency_p95_ms,
				memory_p50_mb,
				memory_p95_mb
			FROM bench.run_contender_rollups
			WHERE run_id = ANY($1::uuid[])
		`, runIDs)
		if err != nil {
			return nil, fmt.Errorf("query daily history rollups: %w", err)
		}
		defer rollupRows.Close()

		for rollupRows.Next() {
			var (
				runID string
				r     metrics.ContenderRollup
			)
			if err := rollupRows.Scan(
				&runID,
				&r.ContenderSlug,
				&r.InstalledVersion,
				&r.TotalAttempts,
				&r.PassCount,
				&r.BlockedCount,
				&r.ErrorCount,
				&r.SuccessRate,
				&r.LatencyP50MS,
				&r.LatencyP95MS,
				&r.MemoryP50MB,
				&r.MemoryP95MB,
			); err != nil {
				return nil, fmt.Errorf("scan daily history rollup: %w", err)
			}
			if idx, ok := indexByRunID[runID]; ok {
				runs[idx].Contenders = append(runs[idx].Contenders, r)
			}
		}
		if err := rollupRows.Err(); err != nil {
			return nil, fmt.Errorf("iterate daily history rollups: %w", err)
		}
		for i := range runs {
			metrics.SortLeaderboard(runs[i].Contenders)
		}
		return runs, nil
	}

	attemptRows, err := s.pool.Query(ctx, `
		SELECT
			a.run_id::text,
			a.contender_slug,
			COALESCE(r.installed_version, c.installed_version) AS installed_version,
			a.verdict,
			a.timing_ms,
			a.peak_memory_mb
		FROM bench.attempts a
		JOIN bench.targets t ON t.id = a.target_id
		JOIN bench.contenders c ON c.slug = a.contender_slug
		LEFT JOIN bench.run_contender_rollups r ON r.run_id = a.run_id AND r.contender_slug = a.contender_slug
		WHERE a.run_id = ANY($1::uuid[])
		  AND ($2 = '' OR LOWER(t.category) = LOWER($2))
		  AND ($3 = '' OR LOWER(t.anti_bot) = LOWER($3))
	`, runIDs, category, antiBot)
	if err != nil {
		return nil, fmt.Errorf("query filtered daily history attempts: %w", err)
	}
	defer attemptRows.Close()

	samplesByRun := make(map[string][]metrics.AttemptSample, len(runIDs))
	versionsByRun := make(map[string]map[string]*string, len(runIDs))
	for attemptRows.Next() {
		var (
			runID  string
			ver    *string
			sample metrics.AttemptSample
		)
		if err := attemptRows.Scan(
			&runID,
			&sample.ContenderSlug,
			&ver,
			&sample.Verdict,
			&sample.TimingMS,
			&sample.PeakMemoryMB,
		); err != nil {
			return nil, fmt.Errorf("scan filtered daily history attempt: %w", err)
		}
		samplesByRun[runID] = append(samplesByRun[runID], sample)
		if ver != nil && strings.TrimSpace(*ver) != "" {
			if versionsByRun[runID] == nil {
				versionsByRun[runID] = make(map[string]*string)
			}
			v := strings.TrimSpace(*ver)
			versionsByRun[runID][sample.ContenderSlug] = &v
		}
	}
	if err := attemptRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate filtered daily history attempts: %w", err)
	}

	for i := range runs {
		samples := samplesByRun[runs[i].RunID]
		if len(samples) > 0 {
			rollups := metrics.ComputeRollups(samples)
			runVers := versionsByRun[runs[i].RunID]
			for j := range rollups {
				if v, ok := runVers[rollups[j].ContenderSlug]; ok {
					rollups[j].InstalledVersion = v
				}
			}
			runs[i].Contenders = rollups
		}
	}
	return runs, nil
}

// DomainMatrix returns the latest completed daily run attempts for a single target domain.
// Strictly omits `visible_text_sample` and raw HTML.
func (s *Store) DomainMatrix(ctx context.Context, domain string) (*DomainMatrixResult, error) {
	if s == nil || s.pool == nil {
		return nil, ErrNotFound
	}
	normDomain := normalizeDomainKey(domain)
	if normDomain == "" {
		return nil, ErrNotFound
	}

	var (
		runID       string
		completedAt *time.Time
	)
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, completed_at
		FROM bench.runs
		WHERE run_type = 'daily' AND status = 'completed'
		ORDER BY completed_at DESC NULLS LAST, created_at DESC
		LIMIT 1
	`).Scan(&runID, &completedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("query latest daily run for domain matrix: %w", err)
	}

	var target *Target
	var t Target
	err = s.pool.QueryRow(ctx, `
		SELECT id, domain, url, category, anti_bot, enabled, created_at, updated_at
		FROM bench.targets
		WHERE LOWER(domain) = $1
		LIMIT 1
	`, normDomain).Scan(
		&t.ID, &t.Domain, &t.URL, &t.Category, &t.AntiBot, &t.Enabled, &t.CreatedAt, &t.UpdatedAt,
	)
	if err == nil {
		target = &t
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("query target for domain %q: %w", normDomain, err)
	}

	rows, err := s.pool.Query(ctx, `
		SELECT
			a.id,
			a.run_id::text,
			a.contender_slug,
			c.display_name,
			c.kind,
			a.target_url,
			a.verdict,
			a.verdict_source,
			COALESCE(a.verdict_reason, ''),
			a.judge_model,
			a.confidence,
			a.http_status,
			a.final_url,
			a.title,
			a.content_type,
			a.body_bytes,
			a.timing_ms,
			a.peak_memory_mb,
			a.memory_scope,
			a.error_kind,
			a.screenshot_id,
			a.created_at
		FROM bench.attempts a
		JOIN bench.contenders c ON c.slug = a.contender_slug
		JOIN bench.targets t ON t.id = a.target_id
		WHERE a.run_id = $1::uuid
		  AND LOWER(t.domain) = $2
		ORDER BY a.contender_slug ASC, a.id ASC
	`, runID, normDomain)
	if err != nil {
		return nil, fmt.Errorf("query domain matrix for %q: %w", normDomain, err)
	}
	defer rows.Close()

	attempts := make([]PublicAttempt, 0)
	for rows.Next() {
		var item PublicAttempt
		if err := rows.Scan(
			&item.ID,
			&item.RunID,
			&item.ContenderSlug,
			&item.ContenderName,
			&item.ContenderKind,
			&item.TargetURL,
			&item.Verdict,
			&item.VerdictSource,
			&item.VerdictReason,
			&item.JudgeModel,
			&item.Confidence,
			&item.HTTPStatus,
			&item.FinalURL,
			&item.Title,
			&item.ContentType,
			&item.BodyBytes,
			&item.TimingMS,
			&item.PeakMemoryMB,
			&item.MemoryScope,
			&item.ErrorKind,
			&item.ScreenshotID,
			&item.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan domain matrix attempt: %w", err)
		}
		item.ScreenshotURL = ScreenshotPath(item.ScreenshotID)
		attempts = append(attempts, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate domain matrix attempts: %w", err)
	}

	if target == nil && len(attempts) == 0 {
		return nil, ErrNotFound
	}

	slices.SortFunc(attempts, func(a, b PublicAttempt) int {
		if a.ContenderSlug < b.ContenderSlug {
			return -1
		}
		if a.ContenderSlug > b.ContenderSlug {
			return 1
		}
		return 0
	})

	return &DomainMatrixResult{
		Domain:      normDomain,
		RunID:       runID,
		CompletedAt: completedAt,
		Target:      target,
		Attempts:    attempts,
	}, nil
}
