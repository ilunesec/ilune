-- When an expired API token was last presented, so health can show
-- pipelines still using one.

-- +goose Up
ALTER TABLE api_tokens ADD COLUMN expired_presented_at timestamptz;

-- +goose Down
ALTER TABLE api_tokens DROP COLUMN expired_presented_at;
