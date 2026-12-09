-- Retire crawlee-python from active daily and live-test rosters while
-- preserving its historical attempts, rollups, and screenshots intact.
UPDATE bench.contenders
SET enabled = FALSE,
    live_test_enabled = FALSE,
    updated_at = NOW()
WHERE slug = 'crawlee-python'
  AND (enabled = TRUE OR live_test_enabled = TRUE);
