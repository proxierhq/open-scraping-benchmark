package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	DefaultJobMaxAttempts   = 3
	DefaultJobLeaseDuration = 2 * time.Minute
	jobBackoffBaseSeconds   = 15
	jobBackoffMaxSeconds    = 900 // 15 minutes max bounded backoff
	maxJobErrorLen          = 2000
)

// EnqueueJob inserts a new queued job into `bench.jobs`.
// For `snapshot` jobs, enqueue is idempotent per run_id via the partial unique
// index `idx_bench_jobs_unique_snapshot`, returning the existing snapshot job if
// one has already been enqueued for that run.
func (s *Store) EnqueueJob(ctx context.Context, jobType, runID string, payload any, maxAttempts int) (*Job, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if jobType != "daily" && jobType != "live" && jobType != "snapshot" {
		return nil, fmt.Errorf("%w: unsupported job_type %q", ErrInvalidInput, jobType)
	}
	if !IsValidUUID(runID) {
		return nil, fmt.Errorf("%w: invalid run_id", ErrInvalidInput)
	}
	if maxAttempts <= 0 {
		maxAttempts = DefaultJobMaxAttempts
	}

	rawPayload, err := marshalJobPayload(payload)
	if err != nil {
		return nil, err
	}

	query := `
		INSERT INTO bench.jobs (job_type, run_id, status, payload, max_attempts)
		VALUES ($1, $2::uuid, 'queued', $3::jsonb, $4)
		RETURNING id, job_type, run_id::text, status, payload, attempts, max_attempts,
		          run_after, locked_at, locked_by, claim_token::text, lease_expires_at,
		          last_error, created_at, updated_at
	`
	if jobType == "snapshot" {
		query = `
			INSERT INTO bench.jobs (job_type, run_id, status, payload, max_attempts)
			VALUES ($1, $2::uuid, 'queued', $3::jsonb, $4)
			ON CONFLICT (run_id) WHERE job_type = 'snapshot' DO NOTHING
			RETURNING id, job_type, run_id::text, status, payload, attempts, max_attempts,
			          run_after, locked_at, locked_by, claim_token::text, lease_expires_at,
			          last_error, created_at, updated_at
		`
	}

	var job Job
	err = s.pool.QueryRow(ctx, query, jobType, runID, string(rawPayload), maxAttempts).Scan(
		&job.ID,
		&job.JobType,
		&job.RunID,
		&job.Status,
		&job.Payload,
		&job.Attempts,
		&job.MaxAttempts,
		&job.RunAfter,
		&job.LockedAt,
		&job.LockedBy,
		&job.ClaimToken,
		&job.LeaseExpiresAt,
		&job.LastError,
		&job.CreatedAt,
		&job.UpdatedAt,
	)
	if err != nil {
		if jobType == "snapshot" && errors.Is(err, pgx.ErrNoRows) {
			if selErr := s.pool.QueryRow(ctx, `
				SELECT id, job_type, run_id::text, status, payload, attempts, max_attempts,
				       run_after, locked_at, locked_by, claim_token::text, lease_expires_at,
				       last_error, created_at, updated_at
				FROM bench.jobs
				WHERE job_type = 'snapshot' AND run_id = $1::uuid
				LIMIT 1
			`, runID).Scan(
				&job.ID,
				&job.JobType,
				&job.RunID,
				&job.Status,
				&job.Payload,
				&job.Attempts,
				&job.MaxAttempts,
				&job.RunAfter,
				&job.LockedAt,
				&job.LockedBy,
				&job.ClaimToken,
				&job.LeaseExpiresAt,
				&job.LastError,
				&job.CreatedAt,
				&job.UpdatedAt,
			); selErr != nil {
				return nil, fmt.Errorf("lookup existing snapshot job for run %s: %w", runID, selErr)
			}
			return &job, nil
		}
		return nil, fmt.Errorf("enqueue job: %w", err)
	}
	return &job, nil
}

// ClaimNextJob atomically terminalizes any expired-lease running jobs that have
// exhausted max_attempts (also marking their associated daily/live bench.runs
// failed), then claims the next claimable queued or expired-lease running job
// with attempts < max_attempts using PostgreSQL `FOR UPDATE SKIP LOCKED`,
// issuing a fresh UUID fencing claim_token and lease_expires_at = NOW() + leaseDuration.
// Returns (nil, nil) if no job is currently claimable.
func (s *Store) ClaimNextJob(ctx context.Context, workerID string, leaseDuration time.Duration) (*Job, error) {
	return s.claimNextJob(ctx, workerID, leaseDuration, nil)
}

// ClaimNextJobForTypes behaves like ClaimNextJob, restricted to the specified
// job_type values (e.g. `[]string{"live"}` or `[]string{"daily", "snapshot"}`).
// When jobTypes is empty, any job type may be claimed.
func (s *Store) ClaimNextJobForTypes(ctx context.Context, workerID string, leaseDuration time.Duration, jobTypes []string) (*Job, error) {
	var normalized []string
	if len(jobTypes) > 0 {
		seen := make(map[string]struct{}, len(jobTypes))
		normalized = make([]string, 0, len(jobTypes))
		for _, raw := range jobTypes {
			jt := strings.TrimSpace(raw)
			if jt != "daily" && jt != "live" && jt != "snapshot" {
				return nil, fmt.Errorf("%w: unsupported job_type %q", ErrInvalidInput, raw)
			}
			if _, ok := seen[jt]; !ok {
				seen[jt] = struct{}{}
				normalized = append(normalized, jt)
			}
		}
	}
	return s.claimNextJob(ctx, workerID, leaseDuration, normalized)
}

func (s *Store) claimNextJob(ctx context.Context, workerID string, leaseDuration time.Duration, jobTypes []string) (*Job, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		workerID = "worker"
	}
	if leaseDuration <= 0 {
		leaseDuration = DefaultJobLeaseDuration
	}

	claimToken, err := NewUUID()
	if err != nil {
		return nil, err
	}
	leaseMS := float64(leaseDuration) / float64(time.Millisecond)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin claim next job tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Step 1: Terminalize any expired running jobs that already exhausted max_attempts
	// so retry budgets are strictly enforced even across crashed workers.
	reapQuery := `
		WITH expired_exhausted AS (
			SELECT id
			FROM bench.jobs
			WHERE status = 'running'
			  AND lease_expires_at IS NOT NULL
			  AND lease_expires_at <= NOW()
			  AND attempts >= max_attempts
			  AND ($1::text[] IS NULL OR job_type = ANY($1::text[]))
			FOR UPDATE SKIP LOCKED
		)
		UPDATE bench.jobs j
		SET status           = 'failed',
		    locked_at        = NULL,
		    locked_by        = NULL,
		    claim_token      = NULL,
		    lease_expires_at = NULL,
		    last_error       = COALESCE(NULLIF(j.last_error, ''), 'job lease expired after max attempts'),
		    updated_at       = NOW()
		FROM expired_exhausted
		WHERE j.id = expired_exhausted.id
		RETURNING j.job_type, j.run_id::text
	`
	var typeFilter []string
	if len(jobTypes) > 0 {
		typeFilter = jobTypes
	}
	rows, err := tx.Query(ctx, reapQuery, typeFilter)
	if err != nil {
		return nil, fmt.Errorf("reap exhausted expired jobs: %w", err)
	}
	var failedRunIDs []string
	for rows.Next() {
		var jt, rid string
		if scanErr := rows.Scan(&jt, &rid); scanErr != nil {
			rows.Close()
			return nil, fmt.Errorf("scan reaped job: %w", scanErr)
		}
		if jt == "daily" || jt == "live" {
			failedRunIDs = append(failedRunIDs, rid)
		}
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate reaped jobs: %w", rowsErr)
	}
	rows.Close()

	for _, rid := range failedRunIDs {
		if _, err := tx.Exec(ctx, `
			UPDATE bench.runs
			SET status       = 'failed',
			    completed_at = COALESCE(completed_at, NOW())
			WHERE id = $1::uuid
			  AND status <> 'completed'
		`, rid); err != nil {
			return nil, fmt.Errorf("mark run %s failed on exhausted expired lease: %w", rid, err)
		}
	}

	// Step 2: Claim the next claimable job within its retry budget.
	var job Job
	claimed := true
	err = tx.QueryRow(ctx, `
		WITH next_job AS (
			SELECT id
			FROM bench.jobs
			WHERE (
				(status = 'queued' AND run_after <= NOW())
				OR (status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= NOW())
			)
			  AND attempts < max_attempts
			  AND ($4::text[] IS NULL OR job_type = ANY($4::text[]))
			ORDER BY run_after ASC, id ASC
			FOR UPDATE SKIP LOCKED
			LIMIT 1
		)
		UPDATE bench.jobs j
		SET status           = 'running',
		    attempts         = j.attempts + 1,
		    locked_at        = NOW(),
		    locked_by        = $1,
		    claim_token      = $2::uuid,
		    lease_expires_at = NOW() + ($3 * INTERVAL '1 millisecond'),
		    updated_at       = NOW()
		FROM next_job
		WHERE j.id = next_job.id
		RETURNING j.id, j.job_type, j.run_id::text, j.status, j.payload, j.attempts, j.max_attempts,
		          j.run_after, j.locked_at, j.locked_by, j.claim_token::text, j.lease_expires_at,
		          j.last_error, j.created_at, j.updated_at
	`, workerID, claimToken, leaseMS, typeFilter).Scan(
		&job.ID,
		&job.JobType,
		&job.RunID,
		&job.Status,
		&job.Payload,
		&job.Attempts,
		&job.MaxAttempts,
		&job.RunAfter,
		&job.LockedAt,
		&job.LockedBy,
		&job.ClaimToken,
		&job.LeaseExpiresAt,
		&job.LastError,
		&job.CreatedAt,
		&job.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			claimed = false
		} else {
			return nil, fmt.Errorf("claim next job: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit claim next job tx: %w", err)
	}
	if !claimed {
		return nil, nil
	}
	return &job, nil
}

// RenewJobLease extends lease_expires_at for a running job fenced by claimToken
// and an unexpired lease. Returns (true, nil) if the lease was renewed, or
// (false, nil) if the worker no longer owns an active unexpired lease.
func (s *Store) RenewJobLease(ctx context.Context, jobID int64, claimToken string, leaseDuration time.Duration) (bool, error) {
	if s == nil || s.pool == nil {
		return false, errors.New("db store pool is nil")
	}
	if !IsValidUUID(claimToken) {
		return false, nil
	}
	if leaseDuration <= 0 {
		leaseDuration = DefaultJobLeaseDuration
	}
	leaseMS := float64(leaseDuration) / float64(time.Millisecond)

	tag, err := s.pool.Exec(ctx, `
		UPDATE bench.jobs
		SET lease_expires_at = NOW() + ($3 * INTERVAL '1 millisecond'),
		    updated_at       = NOW()
		WHERE id = $1
		  AND status = 'running'
		  AND claim_token = $2::uuid
		  AND lease_expires_at IS NOT NULL
		  AND lease_expires_at > NOW()
	`, jobID, claimToken, leaseMS)
	if err != nil {
		return false, fmt.Errorf("renew job lease %d: %w", jobID, err)
	}
	return tag.RowsAffected() == 1, nil
}

// CompleteJob marks a running job as completed only if it is still running with
// the matching fencing claimToken and an unexpired lease, clearing its worker
// lock and lease fields.
func (s *Store) CompleteJob(ctx context.Context, jobID int64, claimToken string) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	if !IsValidUUID(claimToken) {
		return ErrJobLeaseLost
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE bench.jobs
		SET status           = 'completed',
		    locked_at        = NULL,
		    locked_by        = NULL,
		    claim_token      = NULL,
		    lease_expires_at = NULL,
		    updated_at       = NOW()
		WHERE id = $1
		  AND status = 'running'
		  AND claim_token = $2::uuid
		  AND lease_expires_at IS NOT NULL
		  AND lease_expires_at > NOW()
	`, jobID, claimToken)
	if err != nil {
		return fmt.Errorf("complete job %d: %w", jobID, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrJobLeaseLost
	}
	return nil
}

// FailJob records a job failure fenced by claimToken and an unexpired lease.
// If attempts < max_attempts, the job is requeued with bounded exponential
// backoff; otherwise it transitions permanently to 'failed' AND atomically
// marks the associated bench.runs row 'failed' (for daily/live jobs) in the
// same PostgreSQL transaction.
func (s *Store) FailJob(ctx context.Context, jobID int64, claimToken, errMsg string) (*Job, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if !IsValidUUID(claimToken) {
		return nil, ErrJobLeaseLost
	}
	errMsg = truncateString(strings.TrimSpace(errMsg), maxJobErrorLen)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin fail job tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		jobType     string
		runID       string
		attempts    int
		maxAttempts int
	)
	err = tx.QueryRow(ctx, `
		SELECT job_type, run_id::text, attempts, max_attempts
		FROM bench.jobs
		WHERE id = $1
		  AND status = 'running'
		  AND claim_token = $2::uuid
		  AND lease_expires_at IS NOT NULL
		  AND lease_expires_at > NOW()
		FOR UPDATE
	`, jobID, claimToken).Scan(&jobType, &runID, &attempts, &maxAttempts)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrJobLeaseLost
		}
		return nil, fmt.Errorf("lock job %d: %w", jobID, err)
	}

	nextStatus := "failed"
	var runAfter time.Time
	now := time.Now().UTC()
	if attempts < maxAttempts {
		nextStatus = "queued"
		runAfter = now.Add(BoundedJobBackoff(attempts))
	} else {
		runAfter = now
	}

	var updated Job
	err = tx.QueryRow(ctx, `
		UPDATE bench.jobs
		SET status           = $3,
		    run_after        = $4,
		    locked_at        = NULL,
		    locked_by        = NULL,
		    claim_token      = NULL,
		    lease_expires_at = NULL,
		    last_error       = $5,
		    updated_at       = NOW()
		WHERE id = $1
		  AND status = 'running'
		  AND claim_token = $2::uuid
		  AND lease_expires_at IS NOT NULL
		  AND lease_expires_at > NOW()
		RETURNING id, job_type, run_id::text, status, payload, attempts, max_attempts,
		          run_after, locked_at, locked_by, claim_token::text, lease_expires_at,
		          last_error, created_at, updated_at
	`, jobID, claimToken, nextStatus, runAfter, errMsg).Scan(
		&updated.ID,
		&updated.JobType,
		&updated.RunID,
		&updated.Status,
		&updated.Payload,
		&updated.Attempts,
		&updated.MaxAttempts,
		&updated.RunAfter,
		&updated.LockedAt,
		&updated.LockedBy,
		&updated.ClaimToken,
		&updated.LeaseExpiresAt,
		&updated.LastError,
		&updated.CreatedAt,
		&updated.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("update failed job %d: %w", jobID, err)
	}

	if nextStatus == "failed" && (jobType == "daily" || jobType == "live") {
		if _, err := tx.Exec(ctx, `
			UPDATE bench.runs
			SET status       = 'failed',
			    completed_at = COALESCE(completed_at, NOW())
			WHERE id = $1::uuid
			  AND status <> 'completed'
		`, runID); err != nil {
			return nil, fmt.Errorf("mark run %s failed on terminal job failure: %w", runID, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit fail job tx: %w", err)
	}
	return &updated, nil
}

// BoundedJobBackoff computes a bounded exponential retry delay for failed jobs.
func BoundedJobBackoff(attempt int) time.Duration {
	if attempt <= 1 {
		return time.Duration(jobBackoffBaseSeconds) * time.Second
	}
	exp := attempt - 1
	if exp > 10 {
		exp = 10
	}
	secs := float64(jobBackoffBaseSeconds) * math.Pow(2, float64(exp))
	if secs > jobBackoffMaxSeconds {
		secs = jobBackoffMaxSeconds
	}
	return time.Duration(secs) * time.Second
}

func marshalJobPayload(payload any) ([]byte, error) {
	if payload == nil {
		return []byte("{}"), nil
	}
	if raw, ok := payload.(json.RawMessage); ok {
		if len(raw) == 0 {
			return []byte("{}"), nil
		}
		return raw, nil
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal job payload: %w", err)
	}
	return b, nil
}

func truncateString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}
