-- records_unit indexed every record by unit. Every query that filters records by
-- unit reads only present records, which records_unit_present covers, and
-- queries by source alone use the primary key. So the index only slowed writes.

-- +goose Up
DROP INDEX records_unit;

-- +goose Down
CREATE INDEX records_unit ON records (workspace_id, source_id, unit, presence);
