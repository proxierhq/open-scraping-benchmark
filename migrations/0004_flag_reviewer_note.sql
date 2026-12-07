-- Migration 0004: Add optional admin reviewer_note to bench.flagged_verdicts
-- strictly inside the `bench` schema.

ALTER TABLE bench.flagged_verdicts
    ADD COLUMN IF NOT EXISTS reviewer_note TEXT NULL;

ALTER TABLE bench.flagged_verdicts
    DROP CONSTRAINT IF EXISTS chk_bench_flagged_verdicts_reviewer_note_len;

ALTER TABLE bench.flagged_verdicts
    ADD CONSTRAINT chk_bench_flagged_verdicts_reviewer_note_len
    CHECK (reviewer_note IS NULL OR char_length(reviewer_note) <= 1000);
