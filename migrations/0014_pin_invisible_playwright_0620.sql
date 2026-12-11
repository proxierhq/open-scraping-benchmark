-- Pin Invisible Playwright to 0.62.0 (last MIT release; 0.63.1+ is PolyForm Noncommercial).
UPDATE bench.contenders
SET version_pin = '0.62.0',
    license = 'MIT (pinned 0.62.0)',
    notes = 'Pinned to 0.62.0, the last MIT release. 0.63.1+ is PolyForm Noncommercial (source-available). Patched Firefox binary MPL-2.0.',
    updated_at = NOW()
WHERE slug = 'invisible-playwright'
  AND (
      version_pin IS DISTINCT FROM '0.62.0'
      OR license IS DISTINCT FROM 'MIT (pinned 0.62.0)'
      OR notes IS DISTINCT FROM 'Pinned to 0.62.0, the last MIT release. 0.63.1+ is PolyForm Noncommercial (source-available). Patched Firefox binary MPL-2.0.'
  );
