package db

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/proxierhq/open-scraping-benchmark/internal/metrics"
	"github.com/proxierhq/open-scraping-benchmark/internal/verdict"
)

// liveTestAdmissionLockID is a dedicated PostgreSQL transaction-scoped advisory
// lock key serializing Live Test 24h cache lookup, active concurrency cap check,
// and run+job creation inside AdmitLiveTest.
const liveTestAdmissionLockID int64 = 0x70726f7869657202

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
		          run_after, locked_at, locked_by, claim_token::text, lease_expires_at,
		          last_error, created_at, updated_at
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
		&outJob.ClaimToken,
		&outJob.LeaseExpiresAt,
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

// AdmitLiveTest atomically executes Live Test admission inside a single
// PostgreSQL transaction serialized via pg_advisory_xact_lock:
//  1. 24h normalized-host cache lookup -> returns existing run (Cached: true).
//  2. Global active live concurrency cap check -> returns ErrLiveTestCapacityExceeded.
//  3. Insert bench.runs + bench.jobs in the same transaction.
func (s *Store) AdmitLiveTest(ctx context.Context, params AdmitLiveTestParams) (*AdmitLiveTestResult, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	host := strings.ToLower(strings.TrimSpace(params.NormalizedHost))
	if host == "" {
		return nil, fmt.Errorf("%w: normalized_host is required", ErrInvalidInput)
	}
	if params.MaxConcurrent <= 0 {
		return nil, fmt.Errorf("%w: max_concurrent must be positive", ErrInvalidInput)
	}

	run := params.Run
	run.RunType = "live"
	run.Status = "queued"
	run.NormalizedHost = &host
	if run.ID == "" {
		id, err := NewUUID()
		if err != nil {
			return nil, err
		}
		run.ID = id
	} else if !IsValidUUID(run.ID) {
		return nil, fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}

	rawPayload, err := marshalJobPayload(params.Payload)
	if err != nil {
		return nil, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin admit live test tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, liveTestAdmissionLockID); err != nil {
		return nil, fmt.Errorf("acquire live test admission lock: %w", err)
	}

	// 0. Resolve the exact active live-test contender roster atomically inside TX.
	rosterRows, err := tx.Query(ctx, `
		SELECT slug
		FROM bench.contenders
		WHERE enabled = TRUE
		  AND live_test_enabled = TRUE
		ORDER BY slug ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("admit live test list roster: %w", err)
	}
	rosterSlugs := make([]string, 0)
	for rosterRows.Next() {
		var slug string
		if scanErr := rosterRows.Scan(&slug); scanErr != nil {
			rosterRows.Close()
			return nil, fmt.Errorf("admit live test scan roster slug: %w", scanErr)
		}
		rosterSlugs = append(rosterSlugs, slug)
	}
	if err := rosterRows.Err(); err != nil {
		rosterRows.Close()
		return nil, fmt.Errorf("admit live test iterate roster: %w", err)
	}
	rosterRows.Close()
	if len(rosterSlugs) == 0 {
		return nil, ErrLiveTestUnavailable
	}

	// 1. 24h normalized-host cache lookup inside TX, matching the exact active roster_slugs
	// and requiring the cached run to be created at or after the latest contender flag update
	// so pre-migration or pre-toggle runs (including off-and-back-on toggles) are never reused.
	var cachedRun Run
	err = tx.QueryRow(ctx, `
		SELECT r.id::text, r.run_type, r.status, r.runner_location, r.judge_mode,
		       r.target_url, r.normalized_host, r.roster_slugs,
		       (SELECT COUNT(*)::int FROM bench.attempts a WHERE a.run_id = r.id) AS attempt_count,
		       r.started_at, r.completed_at, r.created_at
		FROM bench.runs r
		WHERE r.run_type = 'live'
		  AND r.normalized_host = $1
		  AND r.status IN ('queued', 'running', 'completed')
		  AND r.created_at >= $2
		  AND r.roster_slugs = $3::text[]
		  AND r.created_at >= COALESCE(
		      (SELECT MAX(updated_at) FROM bench.contenders),
		      '1970-01-01T00:00:00Z'::timestamptz
		  )
		ORDER BY r.created_at DESC
		LIMIT 1
	`, host, params.CacheSince.UTC(), rosterSlugs).Scan(
		&cachedRun.ID,
		&cachedRun.RunType,
		&cachedRun.Status,
		&cachedRun.RunnerLocation,
		&cachedRun.JudgeMode,
		&cachedRun.TargetURL,
		&cachedRun.NormalizedHost,
		&cachedRun.RosterSlugs,
		&cachedRun.AttemptCount,
		&cachedRun.StartedAt,
		&cachedRun.CompletedAt,
		&cachedRun.CreatedAt,
	)
	if err == nil {
		if commitErr := tx.Commit(ctx); commitErr != nil {
			return nil, fmt.Errorf("commit cached live test tx: %w", commitErr)
		}
		return &AdmitLiveTestResult{
			Run:    &cachedRun,
			Cached: true,
		}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("admit live test cache lookup: %w", err)
	}

	// 2. Global concurrent active live run cap inside TX.
	var activeCount int
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM bench.runs
		WHERE run_type = 'live'
		  AND status IN ('queued', 'running')
	`).Scan(&activeCount); err != nil {
		return nil, fmt.Errorf("admit live test count active: %w", err)
	}
	if activeCount >= params.MaxConcurrent {
		return nil, ErrLiveTestCapacityExceeded
	}

	// 3. Insert bench.runs + bench.jobs atomically with the persisted roster_slugs.
	var outRun Run
	if err := tx.QueryRow(ctx, `
		INSERT INTO bench.runs (
			id, run_type, status, runner_location, judge_mode, target_url, normalized_host, roster_slugs
		) VALUES (
			$1::uuid, $2, $3, $4, $5, $6, $7, $8::text[]
		)
		RETURNING id::text, run_type, status, runner_location, judge_mode,
		          target_url, normalized_host, roster_slugs, started_at, completed_at, created_at
	`,
		run.ID,
		run.RunType,
		run.Status,
		run.RunnerLocation,
		run.JudgeMode,
		run.TargetURL,
		run.NormalizedHost,
		rosterSlugs,
	).Scan(
		&outRun.ID,
		&outRun.RunType,
		&outRun.Status,
		&outRun.RunnerLocation,
		&outRun.JudgeMode,
		&outRun.TargetURL,
		&outRun.NormalizedHost,
		&outRun.RosterSlugs,
		&outRun.StartedAt,
		&outRun.CompletedAt,
		&outRun.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("admit live test insert run: %w", err)
	}

	var outJob Job
	if err := tx.QueryRow(ctx, `
		INSERT INTO bench.jobs (job_type, run_id, status, payload, max_attempts)
		VALUES ('live', $1::uuid, 'queued', $2::jsonb, $3)
		RETURNING id, job_type, run_id::text, status, payload, attempts, max_attempts,
		          run_after, locked_at, locked_by, claim_token::text, lease_expires_at,
		          last_error, created_at, updated_at
	`, outRun.ID, string(rawPayload), DefaultJobMaxAttempts).Scan(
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
		&outJob.ClaimToken,
		&outJob.LeaseExpiresAt,
		&outJob.LastError,
		&outJob.CreatedAt,
		&outJob.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("admit live test insert job: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit admit live test tx: %w", err)
	}
	return &AdmitLiveTestResult{
		Run:    &outRun,
		Job:    &outJob,
		Cached: false,
	}, nil
}

// GetRun retrieves a single run by UUID, including its persisted attempt count.
func (s *Store) GetRun(ctx context.Context, runID string) (*Run, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if !IsValidUUID(runID) {
		return nil, ErrNotFound
	}

	var out Run
	err := s.pool.QueryRow(ctx, `
		SELECT r.id::text, r.run_type, r.status, r.runner_location, r.judge_mode,
		       r.target_url, r.normalized_host, r.roster_slugs,
		       (SELECT COUNT(*)::int FROM bench.attempts a WHERE a.run_id = r.id) AS attempt_count,
		       r.started_at, r.completed_at, r.created_at
		FROM bench.runs r
		WHERE r.id = $1::uuid
	`, runID).Scan(
		&out.ID,
		&out.RunType,
		&out.Status,
		&out.RunnerLocation,
		&out.JudgeMode,
		&out.TargetURL,
		&out.NormalizedHost,
		&out.RosterSlugs,
		&out.AttemptCount,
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

// ListRuns returns recent runs, optionally filtered by run_type ('daily' or 'live'),
// including each run's persisted attempt count.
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
			SELECT r.id::text, r.run_type, r.status, r.runner_location, r.judge_mode,
			       r.target_url, r.normalized_host,
			       (SELECT COUNT(*)::int FROM bench.attempts a WHERE a.run_id = r.id) AS attempt_count,
			       r.started_at, r.completed_at, r.created_at
			FROM bench.runs r
			WHERE r.run_type = $1
			ORDER BY r.created_at DESC
			LIMIT $2
		`, runType, limit)
	} else {
		rows, err = s.pool.Query(ctx, `
			SELECT r.id::text, r.run_type, r.status, r.runner_location, r.judge_mode,
			       r.target_url, r.normalized_host,
			       (SELECT COUNT(*)::int FROM bench.attempts a WHERE a.run_id = r.id) AS attempt_count,
			       r.started_at, r.completed_at, r.created_at
			FROM bench.runs r
			ORDER BY r.created_at DESC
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
			&r.AttemptCount,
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
		SELECT r.id::text, r.run_type, r.status, r.runner_location, r.judge_mode,
		       r.target_url, r.normalized_host,
		       (SELECT COUNT(*)::int FROM bench.attempts a WHERE a.run_id = r.id) AS attempt_count,
		       r.started_at, r.completed_at, r.created_at
		FROM bench.runs r
		WHERE r.run_type = 'live'
		  AND r.normalized_host = $1
		  AND r.status IN ('queued', 'running', 'completed')
		  AND r.created_at >= $2
		ORDER BY r.created_at DESC
		LIMIT 1
	`, host, since.UTC()).Scan(
		&out.ID,
		&out.RunType,
		&out.Status,
		&out.RunnerLocation,
		&out.JudgeMode,
		&out.TargetURL,
		&out.NormalizedHost,
		&out.AttemptCount,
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

// InsertAttempt persists a single scrape attempt idempotently into `bench.attempts`.
// If a staged row exists in `bench.pending_screenshot_deletions` for a.ScreenshotID,
// it is atomically removed in the same transaction when the attempt is inserted.
func (s *Store) InsertAttempt(ctx context.Context, a Attempt) (int64, error) {
	id, _, err := s.InsertAttemptIdempotent(ctx, a)
	return id, err
}

// InsertAttemptIdempotent persists a single scrape attempt into `bench.attempts`
// using ON CONFLICT DO NOTHING on (run_id, contender_slug, COALESCE(target_id, 0), md5(target_url)).
// When inserted == true, any matching staged row in bench.pending_screenshot_deletions
// is deleted atomically in the same transaction. When inserted == false (duplicate retry),
// any newly staged unused screenshot remains in bench.pending_screenshot_deletions for
// janitor cleanup and the existing attempt ID is returned.
func (s *Store) InsertAttemptIdempotent(ctx context.Context, a Attempt) (int64, bool, error) {
	if s == nil || s.pool == nil {
		return 0, false, errors.New("db store pool is nil")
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

	evidenceQuality := verdict.EvidenceQuality(strings.TrimSpace(a.EvidenceQuality))
	if !evidenceQuality.Valid() {
		evidenceQuality = verdict.EvidenceUnknown
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, false, fmt.Errorf("begin insert attempt tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var id int64
	inserted := true
	err = tx.QueryRow(ctx, `
		INSERT INTO bench.attempts (
			run_id, contender_slug, target_id, target_url,
			verdict, verdict_source, verdict_reason, visible_text_sample,
			judge_model, confidence,
			http_status, final_url, title, content_type, body_bytes,
			timing_ms, peak_memory_mb, memory_scope,
			error_kind, error_message,
			screenshot_id, screenshot_expires_at, screenshot_pinned,
			evidence_quality
		) VALUES (
			$1::uuid, $2, $3, $4,
			$5, $6, $7, $8,
			$9, $10,
			$11, $12, $13, $14, $15,
			$16, $17, $18,
			$19, $20,
			$21, $22, $23,
			$24
		)
		ON CONFLICT (run_id, contender_slug, COALESCE(target_id, 0), md5(target_url)) DO NOTHING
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
		string(evidenceQuality),
	).Scan(&id)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return 0, false, fmt.Errorf("insert attempt: %w", err)
		}
		inserted = false
		var targetIDKey int64
		if a.TargetID != nil {
			targetIDKey = *a.TargetID
		}
		if err := tx.QueryRow(ctx, `
			SELECT id
			FROM bench.attempts
			WHERE run_id = $1::uuid
			  AND contender_slug = $2
			  AND COALESCE(target_id, 0) = $3
			  AND md5(target_url) = md5($4)
			  AND target_url = $4
			LIMIT 1
		`, a.RunID, a.ContenderSlug, targetIDKey, a.TargetURL).Scan(&id); err != nil {
			return 0, false, fmt.Errorf("lookup existing duplicate attempt: %w", err)
		}
	}

	if inserted && a.ScreenshotID != nil && strings.TrimSpace(*a.ScreenshotID) != "" {
		if _, err := tx.Exec(ctx, `
			DELETE FROM bench.pending_screenshot_deletions
			WHERE screenshot_id = $1
		`, strings.TrimSpace(*a.ScreenshotID)); err != nil {
			return 0, false, fmt.Errorf("unstage screenshot deletion: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, false, fmt.Errorf("commit insert attempt tx: %w", err)
	}
	return id, inserted, nil
}

// ListAttemptsByRun returns all persisted attempts for runID (used for idempotent
// resume after retry and persisted rollup computation).
func (s *Store) ListAttemptsByRun(ctx context.Context, runID string) ([]Attempt, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if !IsValidUUID(runID) {
		return nil, ErrNotFound
	}

	rows, err := s.pool.Query(ctx, `
		SELECT
			id, run_id::text, contender_slug, target_id, target_url,
			verdict, verdict_source, COALESCE(verdict_reason, ''), evidence_quality,
			judge_model, confidence,
			http_status, final_url, title, content_type, body_bytes,
			timing_ms, peak_memory_mb, memory_scope,
			error_kind, screenshot_id, screenshot_expires_at, screenshot_pinned, created_at
		FROM bench.attempts
		WHERE run_id = $1::uuid
		ORDER BY id ASC
	`, runID)
	if err != nil {
		return nil, fmt.Errorf("list attempts for run %s: %w", runID, err)
	}
	defer rows.Close()

	out := make([]Attempt, 0)
	for rows.Next() {
		var a Attempt
		if err := rows.Scan(
			&a.ID,
			&a.RunID,
			&a.ContenderSlug,
			&a.TargetID,
			&a.TargetURL,
			&a.Verdict,
			&a.VerdictSource,
			&a.VerdictReason,
			&a.EvidenceQuality,
			&a.JudgeModel,
			&a.Confidence,
			&a.HTTPStatus,
			&a.FinalURL,
			&a.Title,
			&a.ContentType,
			&a.BodyBytes,
			&a.TimingMS,
			&a.PeakMemoryMB,
			&a.MemoryScope,
			&a.ErrorKind,
			&a.ScreenshotID,
			&a.ScreenshotExpiresAt,
			&a.ScreenshotPinned,
			&a.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan run attempt: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate run attempts: %w", err)
	}
	return out, nil
}

// ListPublicAttemptsByRun returns public-safe attempts for a run (strictly omitting `visible_text_sample`).
// For Live Test runs, target_url and final_url are reduced to origin-only form so
// shared responses never disclose another visitor's submitted path or query tokens.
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
			c.supports_screenshots,
			a.target_url,
			a.verdict,
			a.verdict_source,
			COALESCE(a.verdict_reason, ''),
			a.evidence_quality,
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
			a.created_at,
			r.run_type,
			COALESCE(r.normalized_host, '')
		FROM bench.attempts a
		JOIN bench.contenders c ON c.slug = a.contender_slug
		JOIN bench.runs r ON r.id = a.run_id
		WHERE a.run_id = $1::uuid
		ORDER BY a.id ASC
	`, runID)
	if err != nil {
		return nil, fmt.Errorf("list public attempts for run %s: %w", runID, err)
	}
	defer rows.Close()

	out := make([]PublicAttempt, 0)
	for rows.Next() {
		var (
			item           PublicAttempt
			runType        string
			normalizedHost string
		)
		if err := rows.Scan(
			&item.ID,
			&item.RunID,
			&item.ContenderSlug,
			&item.ContenderName,
			&item.ContenderKind,
			&item.SupportsScreenshots,
			&item.TargetURL,
			&item.Verdict,
			&item.VerdictSource,
			&item.VerdictReason,
			&item.EvidenceQuality,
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
			&runType,
			&normalizedHost,
		); err != nil {
			return nil, fmt.Errorf("scan public attempt: %w", err)
		}
		item.ScreenshotURL = ScreenshotPath(item.ScreenshotID)
		if runType == "live" {
			item = SanitizePublicLiveAttempt(item, normalizedHost)
		}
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
			a.evidence_quality,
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
			&item.EvidenceQuality,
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

	if err := saveRunRollupsTx(ctx, tx, runID, rollups); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit save rollups tx: %w", err)
	}
	return nil
}

// FinalizeRunWithClaim atomically verifies that the caller still owns the
// active, unexpired job claim (jobID, claimToken) for runID, persists final
// per-contender rollups, and marks the run completed in a single PostgreSQL
// transaction. Returns ErrJobLeaseLost without modifying rollups or run state
// if the lease has expired or been reclaimed by another worker.
func (s *Store) FinalizeRunWithClaim(
	ctx context.Context,
	runID string,
	rollups []metrics.ContenderRollup,
	completedAt time.Time,
	jobID int64,
	claimToken string,
) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	if !IsValidUUID(runID) {
		return fmt.Errorf("%w: invalid run_id", ErrInvalidInput)
	}
	if jobID <= 0 || !IsValidUUID(claimToken) {
		return ErrJobLeaseLost
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin finalize run tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var lockedID int64
	if err := tx.QueryRow(ctx, `
		SELECT id
		FROM bench.jobs
		WHERE id = $1
		  AND run_id = $2::uuid
		  AND status = 'running'
		  AND claim_token = $3::uuid
		  AND lease_expires_at IS NOT NULL
		FOR UPDATE
	`, jobID, runID, claimToken).Scan(&lockedID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrJobLeaseLost
		}
		return fmt.Errorf("verify active claim for run %s job %d: %w", runID, jobID, err)
	}

	// Evaluate expiry against wall-clock time strictly AFTER acquiring the row
	// lock (NOW() is fixed at transaction start and would miss expiry elapsed
	// while waiting on FOR UPDATE).
	var unexpired bool
	if err := tx.QueryRow(ctx, `
		SELECT lease_expires_at > clock_timestamp()
		FROM bench.jobs
		WHERE id = $1
	`, lockedID).Scan(&unexpired); err != nil {
		return fmt.Errorf("check active lease expiry for run %s job %d: %w", runID, jobID, err)
	}
	if !unexpired {
		return ErrJobLeaseLost
	}

	if err := saveRunRollupsTx(ctx, tx, runID, rollups); err != nil {
		return err
	}

	tag, err := tx.Exec(ctx, `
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

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit finalize run tx: %w", err)
	}
	return nil
}

func saveRunRollupsTx(ctx context.Context, tx pgx.Tx, runID string, rollups []metrics.ContenderRollup) error {
	// Serialize rollup writes for runID with concurrent ResolveFlag verdict overrides.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('proxier-rollup:' || $1))`, runID); err != nil {
		return fmt.Errorf("acquire rollup lock for run %s: %w", runID, err)
	}

	if len(rollups) == 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM bench.run_contender_rollups WHERE run_id = $1::uuid`, runID); err != nil {
			return fmt.Errorf("clear existing rollups: %w", err)
		}
	} else {
		slugs := make([]string, 0, len(rollups))
		for _, r := range rollups {
			slugs = append(slugs, r.ContenderSlug)
		}
		if _, err := tx.Exec(ctx, `
			DELETE FROM bench.run_contender_rollups
			WHERE run_id = $1::uuid
			  AND NOT (contender_slug = ANY($2::text[]))
		`, runID, slugs); err != nil {
			return fmt.Errorf("prune stale rollups: %w", err)
		}
	}

	for _, r := range rollups {
		if _, err := tx.Exec(ctx, `
			INSERT INTO bench.run_contender_rollups (
				run_id, contender_slug, installed_version,
				total_attempts, pass_count, blocked_count, error_count,
				success_rate, latency_p50_ms, latency_p95_ms,
				memory_p50_mb, memory_p95_mb
			) VALUES (
				$1::uuid, $2, $3,
				$4, $5, $6, $7,
				$8, $9, $10,
				$11, $12
			)
			ON CONFLICT (run_id, contender_slug) DO UPDATE SET
				installed_version = COALESCE(bench.run_contender_rollups.installed_version, EXCLUDED.installed_version),
				total_attempts    = EXCLUDED.total_attempts,
				pass_count        = EXCLUDED.pass_count,
				blocked_count     = EXCLUDED.blocked_count,
				error_count       = EXCLUDED.error_count,
				success_rate      = EXCLUDED.success_rate,
				latency_p50_ms    = EXCLUDED.latency_p50_ms,
				latency_p95_ms    = EXCLUDED.latency_p95_ms,
				memory_p50_mb     = EXCLUDED.memory_p50_mb,
				memory_p95_mb     = EXCLUDED.memory_p95_mb
		`,
			runID,
			r.ContenderSlug,
			r.InstalledVersion,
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
			return fmt.Errorf("upsert rollup for %s: %w", r.ContenderSlug, err)
		}
	}
	return nil
}

// ListRunInstalledVersions returns contender_slug -> installed_version recorded
// on bench.run_contender_rollups for runID.
func (s *Store) ListRunInstalledVersions(ctx context.Context, runID string) (map[string]string, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if !IsValidUUID(runID) {
		return nil, fmt.Errorf("%w: invalid run_id", ErrInvalidInput)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT contender_slug, installed_version
		FROM bench.run_contender_rollups
		WHERE run_id = $1::uuid
		  AND installed_version IS NOT NULL
	`, runID)
	if err != nil {
		return nil, fmt.Errorf("list run installed versions for %s: %w", runID, err)
	}
	defer rows.Close()

	out := make(map[string]string)
	for rows.Next() {
		var slug, ver string
		if err := rows.Scan(&slug, &ver); err != nil {
			return nil, fmt.Errorf("scan run installed version: %w", err)
		}
		if trimmed := strings.TrimSpace(ver); trimmed != "" {
			out[slug] = trimmed
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate run installed versions: %w", err)
	}
	return out, nil
}

// RecordRunContenderVersion durably records the observed runtime version for a
// contender on an active (queued/running) run so mid-run process restarts never
// lose versions for contenders that already completed their attempts. Once a
// run is completed or a version is already recorded for (runID, slug), this
// method is a safe no-op.
func (s *Store) RecordRunContenderVersion(ctx context.Context, runID, slug, version string) error {
	return s.recordRunContenderVersion(ctx, runID, slug, version, 0, "")
}

// RecordRunContenderVersionWithClaim is the lease-fenced variant of
// RecordRunContenderVersion. It verifies the caller still owns the active,
// unexpired job claim (jobID, claimToken) before acquiring the per-run rollup
// advisory lock and recording installed_version, returning ErrJobLeaseLost if
// the lease expired or was reclaimed by another worker.
func (s *Store) RecordRunContenderVersionWithClaim(
	ctx context.Context,
	runID, slug, version string,
	jobID int64,
	claimToken string,
) error {
	if jobID <= 0 || !IsValidUUID(claimToken) {
		return ErrJobLeaseLost
	}
	return s.recordRunContenderVersion(ctx, runID, slug, version, jobID, claimToken)
}

func (s *Store) recordRunContenderVersion(
	ctx context.Context,
	runID, slug, version string,
	jobID int64,
	claimToken string,
) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	if !IsValidUUID(runID) {
		return fmt.Errorf("%w: invalid run_id", ErrInvalidInput)
	}
	slug = strings.TrimSpace(slug)
	version = strings.TrimSpace(version)
	if slug == "" || version == "" {
		return fmt.Errorf("%w: contender slug and version are required", ErrInvalidInput)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin record run contender version tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if jobID > 0 {
		var lockedID int64
		if err := tx.QueryRow(ctx, `
			SELECT id
			FROM bench.jobs
			WHERE id = $1
			  AND run_id = $2::uuid
			  AND status = 'running'
			  AND claim_token = $3::uuid
			  AND lease_expires_at IS NOT NULL
			FOR UPDATE
		`, jobID, runID, claimToken).Scan(&lockedID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrJobLeaseLost
			}
			return fmt.Errorf("verify active claim for run %s job %d: %w", runID, jobID, err)
		}

		var unexpired bool
		if err := tx.QueryRow(ctx, `
			SELECT lease_expires_at > clock_timestamp()
			FROM bench.jobs
			WHERE id = $1
		`, lockedID).Scan(&unexpired); err != nil {
			return fmt.Errorf("check active lease expiry for run %s job %d: %w", runID, jobID, err)
		}
		if !unexpired {
			return ErrJobLeaseLost
		}
	}

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('proxier-rollup:' || $1))`, runID); err != nil {
		return fmt.Errorf("acquire rollup lock for run %s: %w", runID, err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO bench.run_contender_rollups (
			run_id, contender_slug, installed_version,
			total_attempts, pass_count, blocked_count, error_count,
			success_rate
		)
		SELECT r.id, $2, $3, 0, 0, 0, 0, 0
		FROM bench.runs r
		WHERE r.id = $1::uuid
		  AND r.status IN ('queued', 'running')
		ON CONFLICT (run_id, contender_slug) DO UPDATE SET
			installed_version = COALESCE(bench.run_contender_rollups.installed_version, EXCLUDED.installed_version)
	`, runID, slug, version); err != nil {
		return fmt.Errorf("record run contender version (%s, %s): %w", runID, slug, err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit record run contender version tx: %w", err)
	}
	return nil
}

// ListEvidenceMismatchesForAdmin returns `pass` attempts whose `evidence_quality`
// indicates degraded or inconsistent evidence, optionally filtered by runID.
// Includes internal `visible_text_sample` strictly for authenticated admin review.
func (s *Store) ListEvidenceMismatchesForAdmin(ctx context.Context, runID string, limit int) ([]AdminEvidenceMismatchItem, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	runID = strings.TrimSpace(runID)
	if runID != "" && !IsValidUUID(runID) {
		return nil, fmt.Errorf("%w: invalid run_id", ErrInvalidInput)
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}

	const selectPrefix = `
		SELECT
			a.id,
			a.run_id::text,
			a.contender_slug,
			COALESCE(t.domain, r.normalized_host, '') AS domain,
			a.target_url,
			a.verdict,
			a.verdict_source,
			a.verdict_reason,
			a.confidence,
			a.evidence_quality,
			a.title,
			a.visible_text_sample,
			a.screenshot_id,
			a.created_at
		FROM bench.attempts a
		LEFT JOIN bench.targets t ON t.id = a.target_id
		LEFT JOIN bench.runs r ON r.id = a.run_id
		WHERE a.verdict = 'pass'
		  AND a.evidence_quality IN (
		      'degraded_blank',
		      'degraded_empty_body',
		      'degraded_sparse',
		      'text_missing',
		      'decode_error'
		  )
	`

	var (
		rows pgx.Rows
		err  error
	)
	if runID != "" {
		rows, err = s.pool.Query(ctx, selectPrefix+`
			  AND a.run_id = $1::uuid
			ORDER BY a.created_at DESC, a.id DESC
			LIMIT $2
		`, runID, limit)
	} else {
		rows, err = s.pool.Query(ctx, selectPrefix+`
			ORDER BY a.created_at DESC, a.id DESC
			LIMIT $1
		`, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list evidence mismatches: %w", err)
	}
	defer rows.Close()

	out := make([]AdminEvidenceMismatchItem, 0)
	for rows.Next() {
		var item AdminEvidenceMismatchItem
		if err := rows.Scan(
			&item.AttemptID,
			&item.RunID,
			&item.ContenderSlug,
			&item.Domain,
			&item.TargetURL,
			&item.Verdict,
			&item.VerdictSource,
			&item.VerdictReason,
			&item.Confidence,
			&item.EvidenceQuality,
			&item.Title,
			&item.VisibleTextSample,
			&item.ScreenshotID,
			&item.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan evidence mismatch item: %w", err)
		}
		if item.Domain == "" {
			if parsed, parseErr := url.Parse(strings.TrimSpace(item.TargetURL)); parseErr == nil {
				item.Domain = strings.ToLower(parsed.Hostname())
			}
		}
		item.ScreenshotURL = ScreenshotPath(item.ScreenshotID)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate evidence mismatches: %w", err)
	}
	return out, nil
}
