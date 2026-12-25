-- A run starts when its upload starts, and nothing asks it to stop. So it is never
-- queued and never waits to be cancelled.

-- +goose Up
DROP INDEX scan_runs_queued;
DROP INDEX scan_runs_one_active;
ALTER TABLE scan_runs
    DROP COLUMN queued_reason,
    DROP CONSTRAINT scan_runs_state_check,
    ADD CONSTRAINT scan_runs_state_check CHECK (state IN (
        'running', 'complete', 'complete_with_warnings', 'partial', 'failed', 'cancelled'));
-- At most one run of a source is not yet finished.
CREATE UNIQUE INDEX scan_runs_one_active ON scan_runs (workspace_id, source_id)
    WHERE state = 'running';

-- +goose Down
DROP INDEX scan_runs_one_active;
ALTER TABLE scan_runs
    DROP CONSTRAINT scan_runs_state_check,
    ADD CONSTRAINT scan_runs_state_check CHECK (state IN (
        'queued', 'running', 'cancel_requested', 'complete',
        'complete_with_warnings', 'partial', 'failed', 'cancelled')),
    ADD COLUMN queued_reason text CHECK (queued_reason IN (
        'awaiting_runner', 'retry_backoff', 'no_eligible_runner'));
CREATE UNIQUE INDEX scan_runs_one_active ON scan_runs (workspace_id, source_id)
    WHERE state IN ('queued', 'running', 'cancel_requested');
CREATE INDEX scan_runs_queued ON scan_runs (workspace_id, created_at, id) WHERE state = 'queued';
