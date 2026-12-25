-- +goose Up
-- The identities list counts each identity's credentials by holder key.
CREATE INDEX records_holder ON records (workspace_id, connection_id, (content->'holder'->>'key'))
    WHERE record_type = 'credential';

-- +goose Down
DROP INDEX records_holder;
