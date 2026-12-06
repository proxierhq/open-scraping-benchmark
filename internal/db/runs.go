package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/verdict"
)

// CreateRun inserts a new row into `bench.runs`.
func (s *Store) CreateRun(ctx context.Context, run Run) (*Run, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if run.RunType != "daily" && run.RunType != "live" {
		return nil, fmt.Errorf("%w: invalid run_type %q", ErrInvalidInput, run.RunType)
	}
	if run.Status == "" {
		run.Status = "queued"
	}
	if run.ID == "" {
		id, err := NewUUID()
		if err != nil {
			return nil, err
		}
		run.ID = id
	} else if !IsValidUUID(run.ID) {
		return nil, fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}

	var out Run
	err := s.pool.QueryRow(ctx, `
		INSERT INTO bench.runs (
			id, run_type, status, runner_location, judge_mode, target_url, normalized_host
		) VALUES (
			$1::uuid, $2, $3, $4, $5, $6, $7
		)
		RETURNING id::text, run_type, status, runner_location, judge_mode,
		          target_url, normalized_host, started_at, completed_at, created_at
	`,
		run.ID,
		run.RunType,
		run.Status,
		run.RunnerLocation,
		run.JudgeMode,
		run.TargetURL,
		run.NormalizedHost,
	).Scan(
		&out.ID,
		&out.RunType,
		&out.Status,
		&out.RunnerLocation,
		&out.JudgeMode,
		&out.TargetURL,
		&out.NormalizedHost,
		&out.StartedAt,
		&out.CompletedAt,
		&out.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("create run: %w", err)
	}
	return &out, nil
}

// CreateRunAndEnqueueJob atomically creates a `bench.runs` record and enqueues
// its matching `bench.jobs` record in a single PostgreSQL transaction.
func (s *Store) CreateRunAndEnqueueJob(ctx context.Context, run Run, payload any) (*Run, *Job, error) {
	if s == nil || s.pool == nil {
		return nil, nil, errors.New("db store pool is nil")
	}
	if run.RunType != "daily" && run.RunType != "live" {
		return nil, nil, fmt.Errorf("%w: invalid run_type %q", ErrInvalidInput, run.RunType)
	}
	if run.Status == "" {
		run.Status = "queued"
	}
	if run.ID == "" {
		id, err := NewUUID()
		if err != nil {
			return nil, nil, err
		}
		run.ID = id
	} else if !IsValidUUID(run.ID) {
		return nil, nil, fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}

	rawPayload, err := marshalJobPayload(payload)
	if err != nil {
		return nil, nil, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("begin create run+job tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var outRun Run
	err = tx.QueryRow(ctx, `
		INSERT INTO bench.runs (
			id, run_type, status, runner_location, judge_mode, target_url, normalized_host
		) VALUES (
			$1::uuid, $2, $3, $4, $5, $6, $7
		)
		RETURNING id::text, run_type, status, runner_location, judge_mode,
		          target_url, normalized_host, started_at, completed_at, created_at
	`,
		run.ID,
		run.RunType,
		run.Status,
		run.RunnerLocation,
		run.JudgeMode,
		run.TargetURL,
		run.NormalizedHost,
	).Scan(
		&outRun.ID,
		&outRun.RunType,
		&outRun.Status,
		&outRun.RunnerLocation,
		&outRun.JudgeMode,
		&outRun.TargetURL,
		&outRun.NormalizedHost,
		&outRun.StartedAt,
		&outRun.CompletedAt,
		&outRun.CreatedAt,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("insert run: %w", err)
	}

	var outJob Job
	err = tx.QueryRow(ctx, `
		INSERT INTO bench.jobs (job_type, run_id, status, payload, max_attempts)
		VALUES ($1, $2::uuid, 'queued', $3::jsonb, $4)
		RETURNING id, job_type, run_id::text, status, payload, attempts, max_attempts,
		          run_after, locked_at, locked_by, last_error, created_at, updated_at
	`, run.RunType, outRun.ID, string(rawPayload), DefaultJobMaxAttempts).Scan(
		&outJob.ID,
		&outJob.JobType,
		&outJob.RunID,
		&outJob.Status,
		&outJob.Payload,
		&outJob.Attempts,
		&outJob.MaxAttempts,
		&outJob.RunAfter,
		&outJob.LockedAt,
		&outJob.LockedBy,
		&outJob.LastError,
		&outJob.CreatedAt,
		&outJob.UpdatedAt,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("insert job: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, nil, fmt.Errorf("commit create run+job tx: %w", err)
	}
	return &outRun, &outJob, nil
}

// GetRun retrieves a single run by UUID.
func (s *Store) GetRun(ctx context.Context, runID string) (*Run, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if !IsValidUUID(runID) {
		return nil, ErrNotFound
	}

	var out Run
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, run_type, status, runner_location, judge_mode,
		       target_url, normalized_host, started_at, completed_at, created_at
		FROM bench.runs
		WHERE id = $1::uuid
	`, runID).Scan(
		&out.ID,
		&out.RunType,
		&out.Status,
		&out.RunnerLocation,
		&out.JudgeMode,
		&out.TargetURL,
		&out.NormalizedHost,
		&out.StartedAt,
		&out.CompletedAt,
		&out.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get run %s: %w", runID, err)
	}
	return &out, nil
}

// ListRuns returns recent runs, optionally filtered by run_type ('daily' or 'live').
func (s *Store) ListRuns(ctx context.Context, runType string, limit int) ([]Run, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	var (
		rows pgx.Rows
		err  error
	)
	if runType != "" {
		rows, err = s.pool.Query(ctx, `
			SELECT id::text, run_type, status, runner_location, judge_mode,
			       target_url, normalized_host, started_at, completed_at, created_at
			FROM bench.runs
			WHERE run_type = $1
			ORDER BY created_at DESC
			LIMIT $2
		`, runType, limit)
	} else {
		rows, err = s.pool.Query(ctx, `
			SELECT id::text, run_type, status, runner_location, judge_mode,
			       target_url, normalized_host, started_at, completed_at, created_at
			FROM bench.runs
			ORDER BY created_at DESC
			LIMIT $1
		`, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list runs: %w", err)
	}
	defer rows.Close()

	out := make([]Run, 0)
	for rows.Next() {
		var r Run
		if err := rows.Scan(
			&r.ID,
			&r.RunType,
			&r.Status,
			&r.RunnerLocation,
			&r.JudgeMode,
			&r.TargetURL,
			&r.NormalizedHost,
			&r.StartedAt,
			&r.CompletedAt,
			&r.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan run: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate runs: %w", err)
	}
	return out, nil
}

// MarkRunRunning transitions a run to 'running' and sets started_at.
func (s *Store) MarkRunRunning(ctx context.Context, runID string, startedAt time.Time) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE bench.runs
		SET status     = 'running',
		    started_at = COALESCE(started_at, $2)
		WHERE id = $1::uuid
	`, runID, startedAt.UTC())
	if err != nil {
		return fmt.Errorf("mark run running: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkRunCompleted transitions a run to 'completed' and records completed_at.
func (s *Store) MarkRunCompleted(ctx context.Context, runID string, completedAt time.Time) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE bench.runs
		SET status       = 'completed',
		    completed_at = $2
		WHERE id = $1::uuid
	`, runID, completedAt.UTC())
	if err != nil {
		return fmt.Errorf("mark run completed: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkRunFailed transitions a run to 'failed' and records completed_at.
func (s *Store) MarkRunFailed(ctx context.Context, runID string, completedAt time.Time) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE bench.runs
		SET status       = 'failed',
		    completed_at = $2
		WHERE id = $1::uuid
	`, runID, completedAt.UTC())
	if err != nil {
		return fmt.Errorf("mark run failed: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// HasDailyRunForDate reports whether a queued, running, or completed daily run
// already exists for the UTC calendar date of utcDate.
func (s *Store) HasDailyRunForDate(ctx context.Context, utcDate time.Time) (bool, error) {
	if s == nil || s.pool == nil {
		return false, errors.New("db store pool is nil")
	}
	dayStart := time.Date(utcDate.UTC().Year(), utcDate.UTC().Month(), utcDate.UTC().Day(), 0, 0, 0, 0, time.UTC)
	dayEnd := dayStart.AddDate(0, 0, 1)

	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM bench.runs
			WHERE run_type = 'daily'
			  AND status IN ('queued', 'running', 'completed')
			  AND created_at >= $1
			  AND created_at < $2
		)
	`, dayStart, dayEnd).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check daily run for date: %w", err)
	}
	return exists, nil
}

// FindRecentLiveRun looks up the most recent queued, running, or completed live test
// for normalizedHost created at or after since using idx_bench_runs_live_cache.
// Returns (nil, nil) when no cached live run exists.
func (s *Store) FindRecentLiveRun(ctx context.Context, normalizedHost string, since time.Time) (*Run, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	host := strings.ToLower(strings.TrimSpace(normalizedHost))
	if host == "" {
		return nil, nil
	}

	var out Run
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, run_type, status, runner_location, judge_mode,
		       target_url, normalized_host, started_at, completed_at, created_at
		FROM bench.runs
		WHERE run_type = 'live'
		  AND normalized_host = $1
		  AND status IN ('queued', 'running', 'completed')
		  AND created_at >= $2
		ORDER BY created_at DESC
		LIMIT 1
	`, host, since.UTC()).Scan(
		&out.ID,
		&out.RunType,
		&out.Status,
		&out.RunnerLocation,
		&out.JudgeMode,
		&out.TargetURL,
		&out.NormalizedHost,
		&out.StartedAt,
		&out.CompletedAt,
		&out.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("find recent live run: %w", err)
	}
	return &out, nil
}

// CountActiveLiveRuns counts currently queued or running live tests.
func (s *Store) CountActiveLiveRuns(ctx context.Context) (int, error) {
	if s == nil || s.pool == nil {
		return 0, errors.New("db store pool is nil")
	}
	var count int
	err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM bench.runs
		WHERE run_type = 'live'
		  AND status IN ('queued', 'running')
	`).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count active live runs: %w", err)
	}
	return count, nil
}

// InsertAttempt persists a single scrape attempt into `bench.attempts`.
// `visible_text_sample` is sanitized and capped at 500 runes (within the DB 600-char CHECK).
func (s *Store) InsertAttempt(ctx context.Context, a Attempt) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, errors.New("db store pool is nil")
	}
	if a.MemoryScope == "" {
		a.MemoryScope = "container_cgroup"
	}

	var verdictReason *string
	if r := strings.TrimSpace(a.VerdictReason); r != "" {
		verdictReason = &r
	}

	var visibleText *string
	if cleaned := verdict.SanitizeVisibleText(a.VisibleTextSample, verdict.DefaultVisibleTextMaxRunes); cleaned != "" {
		visibleText = &cleaned
	}

	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO bench.attempts (
			run_id, contender_slug, target_id, target_url,
			verdict, verdict_source, verdict_reason, visible_text_sample,
			judge_model, confidence,
			http_status, final_url, title, content_type, body_bytes,
			timing_ms, peak_memory_mb, memory_scope,
			error_kind, error_message,
			screenshot_id, screenshot_expires_at, screenshot_pinned
		) VALUES (
			$1::uuid, $2, $3, $4,
			$5, $6, $7, $8,
			$9, $10,
			$11, $12, $13, $14, $15,
			$16, $17, $18,
			$19, $20,
			$21, $22, $23
		)
		RETURNING id
	`,
		a.RunID,
		a.ContenderSlug,
		a.TargetID,
		a.TargetURL,
		a.Verdict,
		a.VerdictSource,
		verdictReason,
		visibleText,
		a.JudgeModel,
		a.Confidence,
		a.HTTPStatus,
		a.FinalURL,
		a.Title,
		a.ContentType,
		a.BodyBytes,
		a.TimingMS,
		a.PeakMemoryMB,
		a.MemoryScope,
		a.ErrorKind,
		a.ErrorMessage,
		a.ScreenshotID,
		a.ScreenshotExpiresAt,
		a.ScreenshotPinned,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("insert attempt: %w", err)
	}
	return id, nil
}

// ListPublicAttemptsByRun returns public-safe attempts for a run (strictly omitting `visible_text_sample`).
func (s *Store) ListPublicAttemptsByRun(ctx context.Context, runID string) ([]PublicAttempt, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if !IsValidUUID(runID) {
		return nil, ErrNotFound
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
		WHERE a.run_id = $1::uuid
		ORDER BY a.id ASC
	`, runID)
	if err != nil {
		return nil, fmt.Errorf("list public attempts for run %s: %w", runID, err)
	}
	defer rows.Close()

	out := make([]PublicAttempt, 0)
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
			return nil, fmt.Errorf("scan public attempt: %w", err)
		}
		item.ScreenshotURL = ScreenshotPath(item.ScreenshotID)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate public attempts: %w", err)
	}
	return out, nil
}

// ListSnapshotAttemptsByRun returns compact attempt rows for daily JSON snapshot export
// (strictly omitting `visible_text_sample`, HTML, and error messages).
func (s *Store) ListSnapshotAttemptsByRun(ctx context.Context, runID string) ([]SnapshotAttempt, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if !IsValidUUID(runID) {
		return nil, ErrNotFound
	}

	rows, err := s.pool.Query(ctx, `
		SELECT
			a.contender_slug,
			COALESCE(t.domain, a.target_url),
			a.verdict,
			COALESCE(a.verdict_reason, ''),
			a.verdict_source,
			a.judge_model,
			a.confidence,
			a.http_status,
			a.timing_ms,
			a.peak_memory_mb,
			a.memory_scope
		FROM bench.attempts a
		LEFT JOIN bench.targets t ON t.id = a.target_id
		WHERE a.run_id = $1::uuid
		ORDER BY a.contender_slug ASC, COALESCE(t.domain, a.target_url) ASC, a.id ASC
	`, runID)
	if err != nil {
		return nil, fmt.Errorf("list snapshot attempts for run %s: %w", runID, err)
	}
	defer rows.Close()

	out := make([]SnapshotAttempt, 0)
	for rows.Next() {
		var item SnapshotAttempt
		if err := rows.Scan(
			&item.ContenderSlug,
			&item.Domain,
			&item.Verdict,
			&item.VerdictReason,
			&item.VerdictSource,
			&item.JudgeModel,
			&item.Confidence,
			&item.HTTPStatus,
			&item.TimingMS,
			&item.PeakMemoryMB,
			&item.MemoryScope,
		); err != nil {
			return nil, fmt.Errorf("scan snapshot attempt: %w", err)
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate snapshot attempts: %w", err)
	}
	return out, nil
}

// SaveRunRollups atomically replaces per-contender rollups for runID in `bench.run_contender_rollups`.
func (s *Store) SaveRunRollups(ctx context.Context, runID string, rollups []metrics.ContenderRollup) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	if !IsValidUUID(runID) {
		return fmt.Errorf("%w: invalid run_id", ErrInvalidInput)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin save rollups tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DELETE FROM bench.run_contender_rollups WHERE run_id = $1::uuid`, runID); err != nil {
		return fmt.Errorf("clear existing rollups: %w", err)
	}

	for _, r := range rollups {
		if _, err := tx.Exec(ctx, `
			INSERT INTO bench.run_contender_rollups (
				run_id, contender_slug,
				total_attempts, pass_count, blocked_count, error_count,
				success_rate, latency_p50_ms, latency_p95_ms,
				memory_p50_mb, memory_p95_mb
			) VALUES (
				$1::uuid, $2,
				$3, $4, $5, $6,
				$7, $8, $9,
				$10, $11
			)
		`,
			runID,
			r.ContenderSlug,
			r.TotalAttempts,
			r.PassCount,
			r.BlockedCount,
			r.ErrorCount,
			r.SuccessRate,
			r.LatencyP50MS,
			r.LatencyP95MS,
			r.MemoryP50MB,
			r.MemoryP95MB,
		); err != nil {
			return fmt.Errorf("insert rollup for %s: %w", r.ContenderSlug, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit save rollups tx: %w", err)
	}
	return nil
}
