-- What a scanner last showed about signing in to a source on its list: a fixed
-- word, never an error text, and when the sign-in was tried. NULL means not
-- tested.

-- +goose Up
ALTER TABLE scanner_sources
    ADD COLUMN sign_in_result text CHECK (sign_in_result IN (
                   'signed_in', 'sign_in_failed', 'unreachable', 'setup_failed')),
    ADD COLUMN sign_in_checked_at timestamptz,
    ADD CONSTRAINT scanner_sources_sign_in_pair
        CHECK ((sign_in_result IS NULL) = (sign_in_checked_at IS NULL));

-- +goose Down
ALTER TABLE scanner_sources
    DROP COLUMN sign_in_result,
    DROP COLUMN sign_in_checked_at;
