-- Migration 0005: Add live_test_enabled flag on bench.contenders strictly inside `bench`.
-- Daily Runs evaluate all enabled contenders (20); public on-demand Live Tests evaluate
-- contenders with both enabled = TRUE and live_test_enabled = TRUE (18 pure OSS by default,
-- excluding proprietary-binary contenders CloakBrowser and ShardBrowser).

ALTER TABLE bench.contenders
    ADD COLUMN IF NOT EXISTS live_test_enabled BOOLEAN NOT NULL DEFAULT TRUE;

UPDATE bench.contenders
SET live_test_enabled = FALSE
WHERE slug IN ('cloakbrowser', 'shardbrowser');
