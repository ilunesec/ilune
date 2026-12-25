-- Disabled local accounts. Dex cannot disable an account, so Ilune
-- locks its password and records here that it did, so the account never looks
-- active.

-- +goose Up
ALTER TABLE users ADD COLUMN disabled_at timestamptz;

-- +goose Down
ALTER TABLE users DROP COLUMN disabled_at;
