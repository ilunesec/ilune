-- Standard terms: the mass-absence guard is the deletion threshold. The
-- run's override flag is renamed, and units it held in finished runs' coverage take the
-- new reconciliation value.

-- +goose Up
ALTER TABLE scan_runs RENAME COLUMN allow_mass_absence TO override_deletion_threshold;

-- The control plane's role owns scan_runs but is bound by its policy; lifting FORCE for
-- this transaction lets it rewrite every workspace's runs.
ALTER TABLE scan_runs NO FORCE ROW LEVEL SECURITY;
UPDATE scan_runs
SET coverage = (
    SELECT jsonb_agg(CASE WHEN unit->>'reconciliation' = 'held_by_mass_absence_guard'
                          THEN jsonb_set(unit, '{reconciliation}', '"held_by_deletion_threshold"')
                          ELSE unit END ORDER BY position)
    FROM jsonb_array_elements(coverage) WITH ORDINALITY AS u(unit, position))
WHERE coverage @> '[{"reconciliation": "held_by_mass_absence_guard"}]';
ALTER TABLE scan_runs FORCE ROW LEVEL SECURITY;

-- +goose Down
ALTER TABLE scan_runs NO FORCE ROW LEVEL SECURITY;
UPDATE scan_runs
SET coverage = (
    SELECT jsonb_agg(CASE WHEN unit->>'reconciliation' = 'held_by_deletion_threshold'
                          THEN jsonb_set(unit, '{reconciliation}', '"held_by_mass_absence_guard"')
                          ELSE unit END ORDER BY position)
    FROM jsonb_array_elements(coverage) WITH ORDINALITY AS u(unit, position))
WHERE coverage @> '[{"reconciliation": "held_by_deletion_threshold"}]';
ALTER TABLE scan_runs FORCE ROW LEVEL SECURITY;

ALTER TABLE scan_runs RENAME COLUMN override_deletion_threshold TO allow_mass_absence;
