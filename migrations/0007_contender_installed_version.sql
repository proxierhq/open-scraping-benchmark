-- Migration 0007: Record exact runtime-reported contender version (`installed_version`)
-- on both bench.contenders (latest observed) and bench.run_contender_rollups (per-run snapshot).

ALTER TABLE bench.contenders
    ADD COLUMN IF NOT EXISTS installed_version TEXT NULL;

ALTER TABLE bench.run_contender_rollups
    ADD COLUMN IF NOT EXISTS installed_version TEXT NULL;
