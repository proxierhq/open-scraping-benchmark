-- Pin Invisible Playwright to 0.62.0 (last MIT AND Apache-2.0 release; 0.63.1+ is PolyForm Noncommercial).
UPDATE bench.contenders
SET version_pin = '0.62.0',
    license = 'MIT AND Apache-2.0 (pinned 0.62.0)',
    notes = 'Pinned to 0.62.0, the last MIT AND Apache-2.0 release (invisible-core 72.86.0). 0.63.1+ is PolyForm Noncommercial (source-available). Patched Firefox binary MPL-2.0.',
    updated_at = NOW()
WHERE slug = 'invisible-playwright'
  AND (
      version_pin IS DISTINCT FROM '0.62.0'
      OR license IS DISTINCT FROM 'MIT AND Apache-2.0 (pinned 0.62.0)'
      OR notes IS DISTINCT FROM 'Pinned to 0.62.0, the last MIT AND Apache-2.0 release (invisible-core 72.86.0). 0.63.1+ is PolyForm Noncommercial (source-available). Patched Firefox binary MPL-2.0.'
  );
