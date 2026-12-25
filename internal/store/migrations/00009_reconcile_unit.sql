-- Reconciliation counts and marks a unit's present records by the sequence of
-- the run that last saw them, in one statement per unit. Row-level
-- security adds the workspace to every query, so the index leads with it.
--
-- Plain CREATE INDEX blocks writes to records while it builds; see 00008.

-- +goose Up
CREATE INDEX records_unit_present ON records
    (workspace_id, connection_id, unit, last_seen_sequence)
    WHERE presence = 'present';

-- +goose Down
DROP INDEX records_unit_present;
