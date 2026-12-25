-- Indexes for the lists the API serves most, measured at 1M records, 200k runs
-- and 1M change events. Row-level security adds the
-- workspace to every query, so each index leads with it.
--
-- Plain CREATE INDEX blocks writes to these tables while it builds. Ilune applies
-- migrations when serve or import starts, before the server takes requests, so
-- that is a maintenance window; CONCURRENTLY would need a migration outside a
-- transaction and can leave an invalid index behind if it fails.

-- +goose Up
-- The runs page, newest first, across a workspace or for one connection.
CREATE INDEX scan_runs_recent ON scan_runs (workspace_id, created_at DESC, id DESC);
CREATE INDEX scan_runs_connection_recent
    ON scan_runs (workspace_id, connection_id, created_at DESC, id DESC);

-- The identities page orders by lower-cased display name, then key and connection.
CREATE INDEX records_identity_name ON records
    (workspace_id, (lower(coalesce(content->>'display_name', ''))), key, connection_id)
    WHERE record_type = 'identity';

-- The events feed for one connection.
CREATE INDEX change_events_connection ON change_events (workspace_id, connection_id, id DESC);

-- An object's history.
CREATE INDEX record_versions_key
    ON record_versions (workspace_id, key, recorded_at DESC, version DESC);

-- +goose Down
DROP INDEX record_versions_key;
DROP INDEX change_events_connection;
DROP INDEX records_identity_name;
DROP INDEX scan_runs_connection_recent;
DROP INDEX scan_runs_recent;
