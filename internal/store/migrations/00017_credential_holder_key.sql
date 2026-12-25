-- The holder of a credential as a column. Under row-level
-- security, Postgres uses an index only for conditions it can apply before the
-- policy, which rules out jsonb operators: the expression index on
-- content->'holder'->>'key' served superusers but never the control plane.
-- Equality on a plain text column is safe to apply early, so this index serves it.

-- +goose Up
ALTER TABLE records
    ADD COLUMN holder_key text GENERATED ALWAYS AS (content->'holder'->>'key') STORED;
DROP INDEX records_holder;
CREATE INDEX records_holder ON records (workspace_id, connection_id, holder_key)
    WHERE record_type = 'credential';
-- The inventory view shows the column too, so its readers can use the index.
CREATE OR REPLACE VIEW inventory WITH (security_invoker = true) AS
SELECT o.id AS object_id,
       r.workspace_id,
       r.connection_id,
       r.record_type,
       r.key,
       r.kind,
       r.unit,
       r.presence,
       (us.last_status IS DISTINCT FROM 'complete') AS unverified,
       r.version,
       r.last_seen_at,
       r.content,
       r.from_key,
       r.to_key,
       r.holder_key
FROM records r
JOIN objects o ON o.workspace_id = r.workspace_id AND o.key = r.key
LEFT JOIN unit_status us
    ON us.workspace_id = r.workspace_id AND us.connection_id = r.connection_id AND us.unit = r.unit;

-- +goose Down
-- A view cannot drop a column in place, so the original is restored whole.
DROP VIEW inventory;
CREATE VIEW inventory WITH (security_invoker = true) AS
SELECT o.id AS object_id,
       r.workspace_id,
       r.connection_id,
       r.record_type,
       r.key,
       r.kind,
       r.unit,
       r.presence,
       (us.last_status IS DISTINCT FROM 'complete') AS unverified,
       r.version,
       r.last_seen_at,
       r.content,
       r.from_key,
       r.to_key
FROM records r
JOIN objects o ON o.workspace_id = r.workspace_id AND o.key = r.key
LEFT JOIN unit_status us
    ON us.workspace_id = r.workspace_id AND us.connection_id = r.connection_id AND us.unit = r.unit;

DROP INDEX records_holder;
ALTER TABLE records DROP COLUMN holder_key;
CREATE INDEX records_holder ON records (workspace_id, connection_id, (content->'holder'->>'key'))
    WHERE record_type = 'credential';
