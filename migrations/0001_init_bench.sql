CREATE SCHEMA IF NOT EXISTS bench;

CREATE TABLE IF NOT EXISTS bench.contenders (
    slug                 TEXT PRIMARY KEY,
    display_name         TEXT NOT NULL,
    kind                 TEXT NOT NULL CHECK (kind IN ('http', 'browser')),
    language             TEXT NOT NULL,
    default_mode         TEXT NOT NULL,
    headed               BOOLEAN NOT NULL DEFAULT FALSE,
    supports_screenshots BOOLEAN NOT NULL DEFAULT FALSE,
    memory_scope         TEXT NOT NULL DEFAULT 'container_cgroup',
    license              TEXT NOT NULL,
    repo_url             TEXT NOT NULL,
    version_pin          TEXT NULL,
    notes                TEXT NULL,
    enabled              BOOLEAN NOT NULL DEFAULT TRUE,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS bench.targets (
    id         BIGSERIAL PRIMARY KEY,
    domain     TEXT NOT NULL UNIQUE,
    url        TEXT NOT NULL,
    category   TEXT NOT NULL,
    anti_bot   TEXT NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS bench.blocklist_domains (
    domain     TEXT PRIMARY KEY,
    reason     TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS bench.runs (
    id              UUID PRIMARY KEY,
    run_type        TEXT NOT NULL CHECK (run_type IN ('daily', 'live')),
    status          TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    runner_location TEXT NOT NULL,
    judge_mode      TEXT NOT NULL,
    target_url      TEXT NULL,
    normalized_host TEXT NULL,
    started_at      TIMESTAMPTZ NULL,
    completed_at    TIMESTAMPTZ NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bench_runs_live_cache
    ON bench.runs (run_type, normalized_host, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_bench_runs_daily_completed
    ON bench.runs (run_type, status, completed_at DESC);

CREATE TABLE IF NOT EXISTS bench.attempts (
    id                    BIGSERIAL PRIMARY KEY,
    run_id                UUID NOT NULL REFERENCES bench.runs (id) ON DELETE CASCADE,
    contender_slug        TEXT NOT NULL REFERENCES bench.contenders (slug),
    target_id             BIGINT NULL REFERENCES bench.targets (id) ON DELETE SET NULL,
    target_url            TEXT NOT NULL,
    verdict               TEXT NOT NULL CHECK (verdict IN ('pass', 'blocked', 'error')),
    verdict_source        TEXT NOT NULL CHECK (verdict_source IN ('tier1', 'tier2_jev', 'tier1_fallback', 'admin_override')),
    judge_model           TEXT NULL,
    confidence            DOUBLE PRECISION NULL,
    http_status           INT NULL,
    final_url             TEXT NULL,
    title                 TEXT NULL,
    content_type          TEXT NULL,
    body_bytes            BIGINT NULL,
    timing_ms             INT NOT NULL,
    peak_memory_mb        DOUBLE PRECISION NULL,
    memory_scope          TEXT NOT NULL DEFAULT 'container_cgroup',
    error_kind            TEXT NULL,
    error_message         TEXT NULL,
    screenshot_id         TEXT NULL,
    screenshot_expires_at TIMESTAMPTZ NULL,
    screenshot_pinned     BOOLEAN NOT NULL DEFAULT FALSE,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bench_attempts_run_contender
    ON bench.attempts (run_id, contender_slug);

CREATE INDEX IF NOT EXISTS idx_bench_attempts_screenshot_retention
    ON bench.attempts (screenshot_pinned, screenshot_expires_at);

CREATE TABLE IF NOT EXISTS bench.run_contender_rollups (
    run_id         UUID NOT NULL REFERENCES bench.runs (id) ON DELETE CASCADE,
    contender_slug TEXT NOT NULL REFERENCES bench.contenders (slug),
    total_attempts INT NOT NULL,
    pass_count     INT NOT NULL,
    blocked_count  INT NOT NULL,
    error_count    INT NOT NULL,
    success_rate   DOUBLE PRECISION NOT NULL,
    latency_p50_ms DOUBLE PRECISION NOT NULL,
    latency_p95_ms DOUBLE PRECISION NOT NULL,
    memory_p50_mb  DOUBLE PRECISION NULL,
    memory_p95_mb  DOUBLE PRECISION NULL,
    PRIMARY KEY (run_id, contender_slug)
);

CREATE TABLE IF NOT EXISTS bench.flagged_verdicts (
    id               BIGSERIAL PRIMARY KEY,
    attempt_id       BIGINT NOT NULL REFERENCES bench.attempts (id) ON DELETE CASCADE,
    reason           TEXT NOT NULL CHECK (reason IN ('false_positive', 'false_negative', 'broken_page')),
    note             TEXT NULL,
    status           TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved', 'dismissed')),
    override_verdict TEXT NULL CHECK (override_verdict IS NULL OR override_verdict IN ('pass', 'blocked', 'error')),
    resolved_by      TEXT NULL,
    resolved_at      TIMESTAMPTZ NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bench_flagged_verdicts_status
    ON bench.flagged_verdicts (status, created_at DESC);
