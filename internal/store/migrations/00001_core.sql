-- +goose Up

-- Workspaces are the security boundary. This is the only table without
-- row-level security: it lists the boundaries themselves and holds only names.
CREATE TABLE workspaces (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL UNIQUE CHECK (name <> ''),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- A connection is one configured leaf scope of one source, such as a tenant.
-- It holds non-secret settings and the name of a credential profile only.
CREATE TABLE connections (
    workspace_id       uuid NOT NULL REFERENCES workspaces (id),
    id                 uuid NOT NULL DEFAULT gen_random_uuid(),
    name               text NOT NULL CHECK (name <> ''),
    connector          text NOT NULL CHECK (connector <> ''),
    config             jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(config) = 'object'),
    credential_profile text NOT NULL CHECK (credential_profile <> ''),
    enabled            boolean NOT NULL DEFAULT true,
    -- The last sequence number given to a run of this connection.
    last_run_sequence  bigint NOT NULL DEFAULT 0,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    deleted_at         timestamptz,
    PRIMARY KEY (workspace_id, id)
);
CREATE UNIQUE INDEX connections_name ON connections (workspace_id, name)
    WHERE deleted_at IS NULL;

-- A scan run is the user-visible scan. Its sequence orders the runs of a
-- connection; timestamps never do.
CREATE TABLE scan_runs (
    workspace_id    uuid NOT NULL,
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    connection_id   uuid NOT NULL,
    sequence        bigint NOT NULL CHECK (sequence > 0),
    trigger         text NOT NULL CHECK (trigger IN ('scheduled', 'on_demand', 'upload')),
    actor           text NOT NULL,
    state           text NOT NULL CHECK (state IN (
                        'queued', 'running', 'cancel_requested', 'complete',
                        'complete_with_warnings', 'partial', 'failed', 'cancelled')),
    queued_reason   text CHECK (queued_reason IN (
                        'awaiting_runner', 'retry_backoff', 'no_eligible_runner')),
    requested_scope text[] NOT NULL DEFAULT '{}',
    -- Per-unit coverage from the verified trailer, set when the run finishes.
    coverage        jsonb,
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    finished_at     timestamptz,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
    UNIQUE (workspace_id, connection_id, sequence)
);
-- At most one run of a connection is not yet finished.
CREATE UNIQUE INDEX scan_runs_one_active ON scan_runs (workspace_id, connection_id)
    WHERE state IN ('queued', 'running', 'cancel_requested');

-- A job attempt is one execution of a run. Only the highest-numbered
-- attempt of an unfinished run may submit results.
CREATE TABLE job_attempts (
    workspace_id uuid NOT NULL,
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    run_id       uuid NOT NULL,
    number       integer NOT NULL CHECK (number > 0),
    state        text NOT NULL CHECK (state IN ('running', 'finished', 'failed', 'superseded')),
    error        text,
    started_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, run_id) REFERENCES scan_runs (workspace_id, id),
    UNIQUE (workspace_id, run_id, number)
);

-- Accepted batches, so a replayed batch is recognised and not applied twice.
CREATE TABLE ingestion_batches (
    workspace_id uuid NOT NULL,
    attempt_id   uuid NOT NULL,
    sequence     integer NOT NULL CHECK (sequence >= 0),
    record_count integer NOT NULL CHECK (record_count >= 0),
    accepted_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, attempt_id, sequence),
    FOREIGN KEY (workspace_id, attempt_id) REFERENCES job_attempts (workspace_id, id)
);

-- One canonical ID per workspace and key. Two records are the same
-- object only when their keys are equal.
CREATE TABLE objects (
    workspace_id uuid NOT NULL REFERENCES workspaces (id),
    key          text NOT NULL CHECK (key <> ''),
    id           uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (workspace_id, key),
    UNIQUE (workspace_id, id)
);

-- The current inventory projection, one row per connection, record type and key.
-- Relationship endpoints are typed columns so the identity
-- graph is a query over them.
CREATE TABLE records (
    workspace_id       uuid NOT NULL,
    connection_id      uuid NOT NULL,
    record_type        text NOT NULL CHECK (record_type IN (
                           'identity', 'credential', 'relationship', 'usage')),
    key                text NOT NULL CHECK (key <> ''),
    unit               text NOT NULL CHECK (unit <> ''),
    -- Identity kind, credential kind, relationship type, or 'usage'.
    kind               text NOT NULL CHECK (kind <> ''),
    presence           text NOT NULL CHECK (presence IN ('present', 'absent')),
    content            jsonb NOT NULL,
    content_hash       bytea NOT NULL,
    version            integer NOT NULL CHECK (version > 0),
    from_key           text,
    to_key             text,
    first_seen_run     uuid NOT NULL,
    last_seen_run      uuid NOT NULL,
    last_seen_sequence bigint NOT NULL,
    last_seen_at       timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, connection_id, record_type, key),
    FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
    FOREIGN KEY (workspace_id, key) REFERENCES objects (workspace_id, key),
    CHECK ((record_type = 'relationship') = (from_key IS NOT NULL AND to_key IS NOT NULL))
);
CREATE INDEX records_kind ON records (workspace_id, record_type, kind);
CREATE INDEX records_key ON records (workspace_id, key);
CREATE INDEX records_unit ON records (workspace_id, connection_id, unit, presence);
CREATE INDEX records_from ON records (workspace_id, from_key) WHERE record_type = 'relationship';
CREATE INDEX records_to ON records (workspace_id, to_key) WHERE record_type = 'relationship';

-- Every content version of a record. A version is written only when content
-- changes. Usage keeps its latest value only and has no history.
CREATE TABLE record_versions (
    workspace_id  uuid NOT NULL,
    connection_id uuid NOT NULL,
    record_type   text NOT NULL,
    key           text NOT NULL,
    version       integer NOT NULL CHECK (version > 0),
    content       jsonb NOT NULL,
    run_id        uuid NOT NULL,
    recorded_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, connection_id, record_type, key, version),
    FOREIGN KEY (workspace_id, connection_id, record_type, key)
        REFERENCES records (workspace_id, connection_id, record_type, key)
);

-- Append-only change events derived from history.
CREATE TABLE change_events (
    workspace_id   uuid NOT NULL,
    id             bigint GENERATED ALWAYS AS IDENTITY,
    connection_id  uuid NOT NULL,
    run_id         uuid NOT NULL,
    record_type    text NOT NULL,
    key            text NOT NULL,
    event          text NOT NULL CHECK (event IN ('appeared', 'changed', 'absent', 'reappeared')),
    changed_fields text[] NOT NULL DEFAULT '{}',
    occurred_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id)
);
CREATE INDEX change_events_recent ON change_events (workspace_id, occurred_at DESC);

-- The latest status of each coverage unit instance of a connection. A unit that
-- has never been complete is a baseline and produces no 'appeared' events.
-- A unit not complete in the latest run is shown as unverified.
CREATE TABLE unit_status (
    workspace_id       uuid NOT NULL,
    connection_id      uuid NOT NULL,
    unit               text NOT NULL,
    last_run           uuid NOT NULL,
    last_status        text NOT NULL CHECK (last_status IN (
                           'complete', 'partial', 'failed', 'skipped')),
    first_complete_run uuid,
    last_complete_run  uuid,
    PRIMARY KEY (workspace_id, connection_id, unit),
    FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id)
);

-- Row-level security. Each request sets ilune.workspace_id for its
-- transaction. FORCE applies the policy to the table owner too, and an unset
-- workspace matches no row, so a query that forgets its workspace sees nothing.
-- +goose StatementBegin
DO $$
DECLARE
    workspace_table text;
BEGIN
    FOREACH workspace_table IN ARRAY ARRAY[
        'connections', 'scan_runs', 'job_attempts', 'ingestion_batches', 'objects',
        'records', 'record_versions', 'change_events', 'unit_status'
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

-- +goose Down
DROP TABLE unit_status;
DROP TABLE change_events;
DROP TABLE record_versions;
DROP TABLE records;
DROP TABLE objects;
DROP TABLE ingestion_batches;
DROP TABLE job_attempts;
DROP TABLE scan_runs;
DROP TABLE connections;
DROP TABLE workspaces;
