-- Migration 0011: Add attempt evidence_quality classification and mismatch index
-- strictly inside the `bench` schema.

ALTER TABLE bench.attempts
    ADD COLUMN IF NOT EXISTS evidence_quality TEXT NOT NULL DEFAULT 'unknown';

ALTER TABLE bench.attempts
    DROP CONSTRAINT IF EXISTS chk_bench_attempts_evidence_quality;

ALTER TABLE bench.attempts
    ADD CONSTRAINT chk_bench_attempts_evidence_quality
    CHECK (evidence_quality IN (
        'unknown',
        'verified',
        'degraded_blank',
        'degraded_empty_body',
        'degraded_sparse',
        'text_missing',
        'no_screenshot',
        'decode_error'
    ));

CREATE INDEX IF NOT EXISTS idx_bench_attempts_evidence_mismatches
    ON bench.attempts (run_id, created_at DESC, id DESC)
    WHERE verdict = 'pass'
      AND evidence_quality IN (
          'degraded_blank',
          'degraded_empty_body',
          'degraded_sparse',
          'text_missing',
          'decode_error'
      );
