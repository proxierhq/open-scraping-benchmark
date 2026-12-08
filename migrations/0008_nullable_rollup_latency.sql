-- Migration 0008: Allow NULL latency_p50_ms and latency_p95_ms on bench.run_contender_rollups.
-- Rollup latency and memory percentiles are computed strictly over passed attempts,
-- so contenders with zero passed attempts have NULL latency percentiles.

ALTER TABLE bench.run_contender_rollups
    ALTER COLUMN latency_p50_ms DROP NOT NULL,
    ALTER COLUMN latency_p95_ms DROP NOT NULL;
