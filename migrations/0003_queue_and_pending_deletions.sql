-- Migration 0003: PostgreSQL SKIP LOCKED job queue (with renewable leases,
-- fencing claim_token, and snapshot jobs), idempotent attempt uniqueness,
-- open-flag lookup index, and durable two-phase screenshot deletion queue,
-- strictly inside the `bench` schema.

CREATE TABLE IF NOT EXISTS bench.jobs (
    id               BIGSERIAL PRIMARY KEY,
    job_type         TEXT NOT NULL CHECK (job_type IN ('daily', 'live', 'snapshot')),
    run_id           UUID NOT NULL REFERENCES bench.runs (id) ON DELETE CASCADE,
    status           TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    payload          JSONB NOT NULL DEFAULT '{}'::jsonb,
    attempts         INT NOT NULL DEFAULT 0,
    max_attempts     INT NOT NULL DEFAULT 3,
    run_after        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_at        TIMESTAMPTZ NULL,
    locked_by        TEXT NULL,
    claim_token      UUID NULL,
    lease_expires_at TIMESTAMPTZ NULL,
    last_error       TEXT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bench_jobs_claimable
    ON bench.jobs (status, run_after, id);

CREATE INDEX IF NOT EXISTS idx_bench_jobs_running_lease
    ON bench.jobs (status, lease_expires_at)
    WHERE status = 'running';

CREATE UNIQUE INDEX IF NOT EXISTS idx_bench_jobs_unique_snapshot
    ON bench.jobs (run_id)
    WHERE job_type = 'snapshot';

CREATE UNIQUE INDEX IF NOT EXISTS idx_bench_attempts_unique_work
    ON bench.attempts (run_id, contender_slug, COALESCE(target_id, 0), md5(target_url));

CREATE INDEX IF NOT EXISTS idx_bench_flagged_verdicts_open_attempt
    ON bench.flagged_verdicts (attempt_id)
    WHERE status = 'open';

CREATE TABLE IF NOT EXISTS bench.pending_screenshot_deletions (
    screenshot_id TEXT PRIMARY KEY,
    delete_after  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
