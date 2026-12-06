-- Migration 0003: PostgreSQL SKIP LOCKED job queue and durable two-phase
-- screenshot deletion queue, strictly inside the `bench` schema.

CREATE TABLE IF NOT EXISTS bench.jobs (
    id           BIGSERIAL PRIMARY KEY,
    job_type     TEXT NOT NULL CHECK (job_type IN ('daily', 'live')),
    run_id       UUID NOT NULL REFERENCES bench.runs (id) ON DELETE CASCADE,
    status       TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    payload      JSONB NOT NULL DEFAULT '{}'::jsonb,
    attempts     INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 3,
    run_after    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_at    TIMESTAMPTZ NULL,
    locked_by    TEXT NULL,
    last_error   TEXT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bench_jobs_claimable
    ON bench.jobs (status, run_after, id);

CREATE TABLE IF NOT EXISTS bench.pending_screenshot_deletions (
    screenshot_id TEXT PRIMARY KEY,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
