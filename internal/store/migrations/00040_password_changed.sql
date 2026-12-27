-- When a local account's password was last reset or changed. Ilune refuses the
-- ID tokens issued before that time.

-- +goose Up
ALTER TABLE users ADD COLUMN password_changed_at timestamptz;

-- +goose Down
ALTER TABLE users DROP COLUMN password_changed_at;
