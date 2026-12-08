-- Migration 0008: Allow NULL latency_p50_ms and latency_p95_ms on bench.run_contender_rollups
-- and backfill all stored latency/memory percentiles strictly over passed attempts.

ALTER TABLE bench.run_contender_rollups
    ALTER COLUMN latency_p50_ms DROP NOT NULL,
    ALTER COLUMN latency_p95_ms DROP NOT NULL;

UPDATE bench.run_contender_rollups r
SET
    latency_p50_ms = pass_stats.lat_p50,
    latency_p95_ms = pass_stats.lat_p95,
    memory_p50_mb  = pass_stats.mem_p50,
    memory_p95_mb  = pass_stats.mem_p95
FROM (
    SELECT
        rr.run_id,
        rr.contender_slug,
        PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY a.timing_ms::double precision)
            FILTER (WHERE a.verdict = 'pass') AS lat_p50,
        PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY a.timing_ms::double precision)
            FILTER (WHERE a.verdict = 'pass') AS lat_p95,
        PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY a.peak_memory_mb)
            FILTER (WHERE a.verdict = 'pass' AND a.peak_memory_mb IS NOT NULL) AS mem_p50,
        PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY a.peak_memory_mb)
            FILTER (WHERE a.verdict = 'pass' AND a.peak_memory_mb IS NOT NULL) AS mem_p95
    FROM bench.run_contender_rollups rr
    LEFT JOIN bench.attempts a
      ON a.run_id = rr.run_id
     AND a.contender_slug = rr.contender_slug
    WHERE rr.pass_count = 0
       OR a.id IS NOT NULL
    GROUP BY rr.run_id, rr.contender_slug
) AS pass_stats
WHERE r.run_id = pass_stats.run_id
  AND r.contender_slug = pass_stats.contender_slug;
