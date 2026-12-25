-- An object's history, newest first (GET /events?object_id=). Row-level
-- security adds the workspace to every query, so the index leads with it. As
-- in 00008, a plain CREATE INDEX runs before the server takes requests.

-- +goose Up
CREATE INDEX change_events_key ON change_events (workspace_id, key, id DESC);

-- +goose Down
DROP INDEX change_events_key;
