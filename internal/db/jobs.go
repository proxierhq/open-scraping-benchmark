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
	DefaultJobMaxAttempts = 3
	jobBackoffBaseSeconds = 15
	jobBackoffMaxSeconds  = 900 // 15 minutes max bounded backoff
	maxJobErrorLen        = 2000
)

// EnqueueJob inserts a new queued job into `bench.jobs`.
func (s *Store) EnqueueJob(ctx context.Context, jobType, runID string, payload any, maxAttempts int) (*Job, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	if jobType != "daily" && jobType != "live" {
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

	var job Job
	err = s.pool.QueryRow(ctx, `
		INSERT INTO bench.jobs (job_type, run_id, status, payload, max_attempts)
		VALUES ($1, $2::uuid, 'queued', $3::jsonb, $4)
		RETURNING id, job_type, run_id::text, status, payload, attempts, max_attempts,
		          run_after, locked_at, locked_by, last_error, created_at, updated_at
	`, jobType, runID, string(rawPayload), maxAttempts).Scan(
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
		&job.LastError,
		&job.CreatedAt,
		&job.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("enqueue job: %w", err)
	}
	return &job, nil
}

// ClaimNextJob atomically claims the next claimable queued job using PostgreSQL
// `FOR UPDATE SKIP LOCKED`. Returns (nil, nil) if no job is currently claimable.
func (s *Store) ClaimNextJob(ctx context.Context, workerID string) (*Job, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		workerID = "worker"
	}

	var job Job
	err := s.pool.QueryRow(ctx, `
		WITH next_job AS (
			SELECT id
			FROM bench.jobs
			WHERE status = 'queued' AND run_after <= NOW()
			ORDER BY run_after ASC, id ASC
			FOR UPDATE SKIP LOCKED
			LIMIT 1
		)
		UPDATE bench.jobs j
		SET status     = 'running',
		    attempts   = j.attempts + 1,
		    locked_at  = NOW(),
		    locked_by  = $1,
		    updated_at = NOW()
		FROM next_job
		WHERE j.id = next_job.id
		RETURNING j.id, j.job_type, j.run_id::text, j.status, j.payload, j.attempts, j.max_attempts,
		          j.run_after, j.locked_at, j.locked_by, j.last_error, j.created_at, j.updated_at
	`, workerID).Scan(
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
		&job.LastError,
		&job.CreatedAt,
		&job.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("claim next job: %w", err)
	}
	return &job, nil
}

// CompleteJob marks a running job as completed and clears its worker lock.
func (s *Store) CompleteJob(ctx context.Context, jobID int64) error {
	if s == nil || s.pool == nil {
		return errors.New("db store pool is nil")
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE bench.jobs
		SET status     = 'completed',
		    locked_at  = NULL,
		    locked_by  = NULL,
		    updated_at = NOW()
		WHERE id = $1
	`, jobID)
	if err != nil {
		return fmt.Errorf("complete job %d: %w", jobID, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// FailJob records a job failure. If attempts < max_attempts, the job is requeued
// with bounded exponential backoff; otherwise it transitions permanently to 'failed'.
// Returns the updated job state.
func (s *Store) FailJob(ctx context.Context, jobID int64, errMsg string) (*Job, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("db store pool is nil")
	}
	errMsg = truncateString(strings.TrimSpace(errMsg), maxJobErrorLen)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin fail job tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var attempts, maxAttempts int
	err = tx.QueryRow(ctx, `
		SELECT attempts, max_attempts
		FROM bench.jobs
		WHERE id = $1
		FOR UPDATE
	`, jobID).Scan(&attempts, &maxAttempts)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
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
		SET status     = $2,
		    run_after  = $3,
		    locked_at  = NULL,
		    locked_by  = NULL,
		    last_error = $4,
		    updated_at = NOW()
		WHERE id = $1
		RETURNING id, job_type, run_id::text, status, payload, attempts, max_attempts,
		          run_after, locked_at, locked_by, last_error, created_at, updated_at
	`, jobID, nextStatus, runAfter, errMsg).Scan(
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
		&updated.LastError,
		&updated.CreatedAt,
		&updated.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("update failed job %d: %w", jobID, err)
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
