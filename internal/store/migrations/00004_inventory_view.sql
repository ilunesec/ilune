-- +goose Up
-- The inventory as the API shows it: each record with its object's canonical ID
-- and whether its coverage unit was complete in the connection's
-- latest run. security_invoker applies row-level security as the
-- caller, so the view sees exactly what the caller's workspace may see.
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

-- +goose Down
DROP VIEW inventory;
