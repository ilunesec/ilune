-- Scans the control plane runs itself.

-- +goose Up
-- Every connection that has a credential profile is scanned every 24 hours
-- unless an Operator changes its interval or turns its schedule off.
ALTER TABLE connections
    ADD COLUMN schedule_enabled boolean NOT NULL DEFAULT true,
    ADD COLUMN schedule_interval_hours integer NOT NULL DEFAULT 24
        CHECK (schedule_interval_hours >= 1);

-- A requested scan carries the deletion threshold override; a run waiting to be retried
-- carries when it may run again.
ALTER TABLE scan_runs
    ADD COLUMN allow_mass_absence boolean NOT NULL DEFAULT false,
    ADD COLUMN retry_at timestamptz;

-- The embedded worker's latest heartbeat, one row per workspace.
CREATE TABLE worker_status (
    workspace_id uuid PRIMARY KEY REFERENCES workspaces (id),
    -- Each start of the control plane picks a new instance ID.
    instance     uuid NOT NULL,
    started_at   timestamptz NOT NULL,
    heartbeat_at timestamptz NOT NULL
);
ALTER TABLE worker_status ENABLE ROW LEVEL SECURITY;
ALTER TABLE worker_status FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON worker_status
    USING (workspace_id = NULLIF(current_setting('ilune.workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('ilune.workspace_id', true), '')::uuid);

-- Queued runs are claimed oldest first.
CREATE INDEX scan_runs_queued ON scan_runs (workspace_id, created_at, id) WHERE state = 'queued';

-- +goose Down
DROP INDEX scan_runs_queued;
DROP TABLE worker_status;
ALTER TABLE scan_runs DROP COLUMN retry_at, DROP COLUMN allow_mass_absence;
ALTER TABLE connections DROP COLUMN schedule_interval_hours, DROP COLUMN schedule_enabled;
