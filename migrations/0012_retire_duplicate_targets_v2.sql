-- Retire 14 redundant sister-site clones and low-signal retail duplicates
-- from the active daily target roster as part of the 150-site v2 corpus,
-- while preserving all historical attempts, rollups, and screenshots intact.
UPDATE bench.targets
SET enabled = FALSE,
    updated_at = NOW()
WHERE domain IN (
    'kidsfootlocker.com',
    'champssports.com',
    'nordstromrack.com',
    'safeway.com',
    'commercialtrucktrader.com',
    'equipmenttrader.com',
    'aerotrader.com',
    'atvtrader.com',
    'hotpads.com',
    'apartmentguide.com',
    'alamo.com',
    'budget.com',
    'bedbathandbeyond.com',
    'jcpenney.com'
)
  AND enabled = TRUE;

-- Fold the lone remaining F5/Shape target into Custom so every active
-- anti-bot bucket represents a statistically meaningful cohort (>= 5 sites).
UPDATE bench.targets
SET anti_bot = 'Custom',
    updated_at = NOW()
WHERE domain = 'nordstrom.com'
  AND anti_bot <> 'Custom';
