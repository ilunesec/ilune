-- Scanners: a scanner is known by its token, may scan the
-- sources on its list, reports itself in pings, and picks up the scans an
-- Operator requests in the reply to its next ping or upload. Scanner tokens
-- replace upload tokens, so the token's own source list goes.

-- +goose Up
CREATE TABLE scanners (
    workspace_id            uuid NOT NULL REFERENCES workspaces (id),
    id                      uuid NOT NULL DEFAULT gen_random_uuid(),
    name                    text NOT NULL CHECK (name <> ''),
    -- Set in Ilune, never reported by the scanner.
    environment             text NOT NULL CHECK (environment IN (
                                'production', 'pre-production', 'staging', 'testing',
                                'development')),
    -- The scanner is late once its last contact is older than this.
    expected_interval_hours integer CHECK (expected_interval_hours >= 1),
    created_by              text NOT NULL,
    created_at              timestamptz NOT NULL DEFAULT now(),
    retired_at              timestamptz,
    -- What the scanner last reported, unverified, and when.
    last_contact_at         timestamptz,
    reported_version        text,
    reported_host           text,
    -- Sources the latest ping named that are not on the list, as
    -- [{"name": ..., "integration": ...}].
    not_allowed             jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(not_allowed) = 'array'),
    PRIMARY KEY (workspace_id, id)
);
CREATE UNIQUE INDEX scanners_name ON scanners (workspace_id, name) WHERE retired_at IS NULL;

-- The sources a scanner may scan and upload to. reported_at is when a ping
-- last named the source: NULL means not detected yet, or dropped from the file.
CREATE TABLE scanner_sources (
    workspace_id uuid NOT NULL,
    scanner_id   uuid NOT NULL,
    source_id    uuid NOT NULL,
    added_at     timestamptz NOT NULL DEFAULT now(),
    reported_at  timestamptz,
    PRIMARY KEY (workspace_id, scanner_id, source_id),
    FOREIGN KEY (workspace_id, scanner_id) REFERENCES scanners (workspace_id, id),
    FOREIGN KEY (workspace_id, source_id) REFERENCES sources (workspace_id, id)
);
CREATE INDEX scanner_sources_source ON scanner_sources (workspace_id, source_id);

-- A scan an Operator asked a remote scanner for. Each reply that
-- carries it is a try; an upload of the source by the scanner closes it, and
-- after three tries without one it fails.
CREATE TABLE scan_requests (
    workspace_id                uuid NOT NULL,
    id                          uuid NOT NULL DEFAULT gen_random_uuid(),
    scanner_id                  uuid NOT NULL,
    source_id                   uuid NOT NULL,
    requested_by                text NOT NULL,
    requested_at                timestamptz NOT NULL DEFAULT now(),
    override_deletion_threshold boolean NOT NULL DEFAULT false,
    tries                       integer NOT NULL DEFAULT 0 CHECK (tries >= 0),
    closed_at                   timestamptz,
    outcome                     text CHECK (outcome IN ('uploaded', 'failed', 'cancelled')),
    CHECK ((closed_at IS NULL) = (outcome IS NULL)),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, scanner_id) REFERENCES scanners (workspace_id, id),
    FOREIGN KEY (workspace_id, source_id) REFERENCES sources (workspace_id, id)
);
-- At most one open request per scanner and source.
CREATE UNIQUE INDEX scan_requests_open ON scan_requests (workspace_id, scanner_id, source_id)
    WHERE closed_at IS NULL;
-- A scanner's open and recently closed requests are read on every scanner view.
CREATE INDEX scan_requests_scanner ON scan_requests (workspace_id, scanner_id, closed_at);

-- +goose StatementBegin
DO $$
DECLARE
    scanner_table text;
BEGIN
    FOREACH scanner_table IN ARRAY ARRAY['scanners', 'scanner_sources', 'scan_requests'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', scanner_table);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', scanner_table);
        EXECUTE format(
            'CREATE POLICY workspace_isolation ON %I '
            'USING (workspace_id = NULLIF(current_setting(''ilune.workspace_id'', true), '''')::uuid) '
            'WITH CHECK (workspace_id = NULLIF(current_setting(''ilune.workspace_id'', true), '''')::uuid)',
            scanner_table);
    END LOOP;
END
$$;
-- +goose StatementEnd

-- Upload tokens go: before the first release, stored data is disposable. The
-- control plane's role owns the table but is bound by its policy; lifting
-- FORCE for this transaction lets it remove every workspace's.
ALTER TABLE api_tokens NO FORCE ROW LEVEL SECURITY;
DELETE FROM api_tokens WHERE scope = 'upload';
ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY;

ALTER TABLE api_tokens
    DROP CONSTRAINT api_tokens_upload_names_sources,
    DROP CONSTRAINT api_tokens_scope_check,
    DROP COLUMN sources,
    ADD COLUMN scanner_id uuid,
    ADD CONSTRAINT api_tokens_scope_check CHECK (scope IN ('role', 'scanner')),
    ADD CONSTRAINT api_tokens_scanner_scope CHECK ((scope = 'scanner') = (scanner_id IS NOT NULL)),
    ADD CONSTRAINT api_tokens_scanner_fkey FOREIGN KEY (workspace_id, scanner_id)
        REFERENCES scanners (workspace_id, id);
CREATE INDEX api_tokens_scanner ON api_tokens (workspace_id, scanner_id)
    WHERE scanner_id IS NOT NULL;

-- +goose Down
ALTER TABLE api_tokens NO FORCE ROW LEVEL SECURITY;
DELETE FROM api_tokens WHERE scope = 'scanner';
ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY;
DROP INDEX api_tokens_scanner;
ALTER TABLE api_tokens
    DROP CONSTRAINT api_tokens_scanner_fkey,
    DROP CONSTRAINT api_tokens_scanner_scope,
    DROP CONSTRAINT api_tokens_scope_check,
    DROP COLUMN scanner_id,
    ADD COLUMN sources uuid[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT api_tokens_scope_check CHECK (scope IN ('role', 'upload')),
    ADD CONSTRAINT api_tokens_upload_names_sources
        CHECK ((scope = 'upload') = (cardinality(sources) > 0));
DROP TABLE scan_requests;
DROP TABLE scanner_sources;
DROP TABLE scanners;
