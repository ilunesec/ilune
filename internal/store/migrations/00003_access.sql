-- +goose Up

-- People granted the administrator role, by OIDC issuer and subject.
CREATE TABLE administrators (
    workspace_id uuid NOT NULL REFERENCES workspaces (id),
    issuer       text NOT NULL CHECK (issuer <> ''),
    subject      text NOT NULL CHECK (subject <> ''),
    name         text NOT NULL DEFAULT '',
    granted_by   text NOT NULL,
    granted_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, issuer, subject)
);

-- Tokens for automation. Only a hash of each token is stored.
CREATE TABLE api_tokens (
    workspace_id uuid NOT NULL REFERENCES workspaces (id),
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    name         text NOT NULL CHECK (name <> ''),
    token_hash   bytea NOT NULL UNIQUE,
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    last_used_at timestamptz,
    PRIMARY KEY (workspace_id, id)
);

-- The bootstrap token of a workspace that has no administrator yet.
CREATE TABLE bootstrap_tokens (
    workspace_id uuid PRIMARY KEY REFERENCES workspaces (id),
    token_hash   bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    claimed_at   timestamptz,
    claimed_by   text
);

-- The audit log. Append-only.
CREATE TABLE audit_events (
    workspace_id uuid NOT NULL REFERENCES workspaces (id),
    id           bigint GENERATED ALWAYS AS IDENTITY,
    occurred_at  timestamptz NOT NULL DEFAULT now(),
    actor        text NOT NULL,
    action       text NOT NULL CHECK (action <> ''),
    target       text NOT NULL DEFAULT '',
    outcome      text NOT NULL CHECK (outcome IN ('succeeded', 'denied', 'failed')),
    detail       jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(detail) = 'object'),
    PRIMARY KEY (workspace_id, id)
);
CREATE INDEX audit_events_recent ON audit_events (workspace_id, occurred_at DESC);

-- +goose StatementBegin
DO $$
DECLARE
    workspace_table text;
BEGIN
    FOREACH workspace_table IN ARRAY ARRAY[
        'administrators', 'api_tokens', 'bootstrap_tokens', 'audit_events'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', workspace_table);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', workspace_table);
        EXECUTE format(
            'CREATE POLICY workspace_isolation ON %I '
            'USING (workspace_id = NULLIF(current_setting(''ilune.workspace_id'', true), '''')::uuid) '
            'WITH CHECK (workspace_id = NULLIF(current_setting(''ilune.workspace_id'', true), '''')::uuid)',
            workspace_table);
    END LOOP;
END
$$;
-- +goose StatementEnd

-- The audit log is append-only: the application role may not change or remove events.
-- +goose StatementBegin
CREATE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit events cannot be changed or deleted';
END
$$;
-- +goose StatementEnd
CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();

-- +goose Down
DROP TRIGGER audit_events_append_only ON audit_events;
DROP FUNCTION audit_events_append_only();
DROP TABLE audit_events;
DROP TABLE bootstrap_tokens;
DROP TABLE api_tokens;
DROP TABLE administrators;
