-- Findings and manual owners.

-- +goose Up
-- A finding is one check's result for one object, kept across runs so its
-- history belongs to one row. It is derived from records and never edited by
-- hand.
CREATE TABLE findings (
    workspace_id    uuid NOT NULL,
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    check_id        text NOT NULL CHECK (check_id IN (
                        'credential_expired', 'credential_expiring', 'secret_no_expiry',
                        'unused', 'privileged_unused', 'no_owner', 'owner_gone',
                        'owner_disabled', 'key_not_rotated', 'sas_no_expiry_policy',
                        'external_privileged')),
    severity        text NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
    object_id       uuid NOT NULL,
    -- The connection and unit whose records last matched, and the run.
    connection_id   uuid NOT NULL,
    unit            text NOT NULL,
    last_run        uuid NOT NULL,
    -- The evaluation that last matched it. An evaluation resolves what it did
    -- not match, also when it reruns after a manual owner change.
    evaluation      uuid NOT NULL,
    -- The records that triggered it: [{record_type, key}].
    records         jsonb NOT NULL CHECK (jsonb_typeof(records) = 'array'),
    -- What the check saw, such as the expiry, for display.
    detail          jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(detail) = 'object'),
    first_seen      timestamptz NOT NULL DEFAULT now(),
    last_seen       timestamptz NOT NULL DEFAULT now(),
    resolved_at     timestamptz,
    resolved_reason text CHECK (resolved_reason IN ('no_longer_matches', 'object_absent')),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, check_id, object_id),
    FOREIGN KEY (workspace_id, object_id) REFERENCES objects (workspace_id, id),
    FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
    CHECK ((resolved_at IS NULL) = (resolved_reason IS NULL))
);
CREATE INDEX findings_open ON findings (workspace_id, check_id, severity)
    WHERE resolved_at IS NULL;
CREATE INDEX findings_connection ON findings (workspace_id, connection_id)
    WHERE resolved_at IS NULL;

-- An owner an Operator assigned to an NHI, apart from source records. The
-- owner is a person Ilune has seen as an owner or sponsor.
CREATE TABLE manual_owners (
    workspace_id uuid NOT NULL,
    object_id    uuid NOT NULL,
    owner_key    text NOT NULL CHECK (owner_key <> ''),
    display_name text NOT NULL DEFAULT '',
    contact      text NOT NULL DEFAULT '',
    assigned_by  text NOT NULL,
    assigned_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, object_id, owner_key),
    FOREIGN KEY (workspace_id, object_id) REFERENCES objects (workspace_id, id)
);

-- +goose StatementBegin
DO $$
DECLARE
    workspace_table text;
BEGIN
    FOREACH workspace_table IN ARRAY ARRAY['findings', 'manual_owners'] LOOP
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

-- +goose Down
DROP TABLE manual_owners;
DROP TABLE findings;
