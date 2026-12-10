-- Retire sec.gov from the active daily target roster because .gov domains
-- are disallowed by the runner SSRF/restricted-TLD policy.
UPDATE bench.targets
SET enabled = FALSE,
    updated_at = NOW()
WHERE domain = 'sec.gov'
  AND enabled = TRUE;
