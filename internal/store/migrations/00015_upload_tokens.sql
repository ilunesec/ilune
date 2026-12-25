-- Upload-only API tokens limited to named connections.

-- +goose Up
-- A token's scope narrows what its role allows: "role" acts with the role,
-- "upload" may only upload scans to the listed connections.
ALTER TABLE api_tokens
    ADD COLUMN scope text NOT NULL DEFAULT 'role' CHECK (scope IN ('role', 'upload')),
    ADD COLUMN connections uuid[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT api_tokens_upload_names_connections
        CHECK ((scope = 'upload') = (cardinality(connections) > 0));

-- +goose Down
ALTER TABLE api_tokens
    DROP CONSTRAINT api_tokens_upload_names_connections,
    DROP COLUMN connections,
    DROP COLUMN scope;
