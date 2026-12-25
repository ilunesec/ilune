-- +goose Up
-- One source, one connection: two connections with the same connector and
-- settings would each hold a copy of every record.
CREATE UNIQUE INDEX connections_source ON connections (workspace_id, connector, config)
    WHERE deleted_at IS NULL;

-- +goose Down
DROP INDEX connections_source;
