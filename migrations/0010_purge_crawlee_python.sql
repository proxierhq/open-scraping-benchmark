-- Permanently purge retired crawlee-python rows and queue any orphaned
-- screenshot blobs for background deletion in FK-safe order.

INSERT INTO bench.pending_screenshot_deletions (screenshot_id, delete_after)
SELECT DISTINCT a.screenshot_id, NOW()
FROM bench.attempts a
WHERE a.contender_slug = 'crawlee-python'
  AND a.screenshot_id IS NOT NULL
  AND btrim(a.screenshot_id) <> ''
  AND NOT EXISTS (
      SELECT 1
      FROM bench.attempts other
      WHERE other.screenshot_id = a.screenshot_id
        AND other.contender_slug <> 'crawlee-python'
  )
ON CONFLICT (screenshot_id) DO UPDATE
SET delete_after = LEAST(bench.pending_screenshot_deletions.delete_after, EXCLUDED.delete_after);

DELETE FROM bench.flagged_verdicts
WHERE attempt_id IN (
    SELECT id FROM bench.attempts WHERE contender_slug = 'crawlee-python'
);

DELETE FROM bench.attempts
WHERE contender_slug = 'crawlee-python';

DELETE FROM bench.run_contender_rollups
WHERE contender_slug = 'crawlee-python';

UPDATE bench.runs
SET roster_slugs = array_remove(roster_slugs, 'crawlee-python')
WHERE roster_slugs IS NOT NULL
  AND 'crawlee-python' = ANY(roster_slugs);

DELETE FROM bench.contenders
WHERE slug = 'crawlee-python';
