-- Migration 0005: Add live_test_enabled flag on bench.contenders and roster_slugs
-- on bench.runs strictly inside the `bench` schema.
-- Daily Runs evaluate all enabled contenders (20); public on-demand Live Tests evaluate
-- contenders with both enabled = TRUE and live_test_enabled = TRUE (18 pure OSS by default,
-- excluding proprietary-binary contenders CloakBrowser and ShardBrowser).
-- Direct SQL replay is idempotent and preserves subsequent admin edits.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = 'bench'
          AND table_name = 'contenders'
          AND column_name = 'live_test_enabled'
    ) THEN
        ALTER TABLE bench.contenders
            ADD COLUMN live_test_enabled BOOLEAN NOT NULL DEFAULT TRUE;

        UPDATE bench.contenders
        SET live_test_enabled = FALSE
        WHERE slug IN ('cloakbrowser', 'shardbrowser');
    END IF;
END
$$;

ALTER TABLE bench.runs
    ADD COLUMN IF NOT EXISTS roster_slugs TEXT[] NULL;
