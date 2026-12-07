-- Migration 0006: Persist the admission-time Live Test contender roster on bench.runs
-- so retries never mix two different rosters and 24h host cache lookups strictly match
-- the active live-test roster.

ALTER TABLE bench.runs
    ADD COLUMN IF NOT EXISTS roster_slugs TEXT[] NULL;
