-- Migration 0002: Add attempt verdict evidence fields strictly inside the `bench` schema.
--
-- Privacy & public-API policy:
-- `visible_text_sample` is strictly for internal evaluation and Admin Flagged Verdicts review.
-- It must NEVER be returned on public Live Test or public leaderboard API responses.

ALTER TABLE bench.attempts
    ADD COLUMN IF NOT EXISTS verdict_reason TEXT;

ALTER TABLE bench.attempts
    ADD COLUMN IF NOT EXISTS visible_text_sample TEXT;

ALTER TABLE bench.attempts
    DROP CONSTRAINT IF EXISTS chk_bench_attempts_visible_text_sample_len;

ALTER TABLE bench.attempts
    ADD CONSTRAINT chk_bench_attempts_visible_text_sample_len
    CHECK (visible_text_sample IS NULL OR char_length(visible_text_sample) <= 600);
