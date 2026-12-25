-- +goose Up
-- A connection created from an uploaded scan file has no credential profile
-- until someone sets one.
ALTER TABLE connections ALTER COLUMN credential_profile DROP NOT NULL;
ALTER TABLE connections DROP CONSTRAINT connections_credential_profile_check;
ALTER TABLE connections ADD CONSTRAINT connections_credential_profile_check
    CHECK (credential_profile IS NULL OR credential_profile <> '');

-- +goose Down
UPDATE connections SET credential_profile = 'unset' WHERE credential_profile IS NULL;
ALTER TABLE connections DROP CONSTRAINT connections_credential_profile_check;
ALTER TABLE connections ALTER COLUMN credential_profile SET NOT NULL;
ALTER TABLE connections ADD CONSTRAINT connections_credential_profile_check
    CHECK (credential_profile <> '');
