-- The control plane never scans. A source
-- no longer names an entry in the server's own scanner configuration; it
-- records its environment and an optional end date. A scheduled
-- or requested scan is a scan request a scanner picks up, and the
-- run its upload creates names that request, so history can tell a scheduled scan,
-- a person's request and an unrequested upload apart.

-- +goose Up
-- Runs the old embedded worker left unfinished can no longer end: nothing runs
-- them, and an unfinished run blocks every new request of its source.
ALTER TABLE scan_runs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE job_attempts NO FORCE ROW LEVEL SECURITY;
UPDATE scan_runs
SET state = CASE WHEN state = 'cancel_requested' THEN 'cancelled' ELSE 'failed' END,
    coverage = coalesce(coverage, '[]'), finished_at = now(), queued_reason = NULL
WHERE trigger IN ('scheduled', 'on_demand')
  AND state IN ('queued', 'running', 'cancel_requested');
UPDATE job_attempts a
SET state = 'failed', error = 'the control plane no longer runs scans', finished_at = now()
FROM scan_runs r
WHERE a.run_id = r.id AND a.state = 'running' AND r.trigger IN ('scheduled', 'on_demand');
ALTER TABLE job_attempts FORCE ROW LEVEL SECURITY;
ALTER TABLE scan_runs FORCE ROW LEVEL SECURITY;

ALTER TABLE sources
    DROP COLUMN credential_profile,
    ADD COLUMN environment text CHECK (environment IN (
        'production', 'pre-production', 'staging', 'testing', 'development')),
    ADD COLUMN ends_on date;

ALTER TABLE scan_requests
    ADD COLUMN trigger text NOT NULL DEFAULT 'on_demand'
        CHECK (trigger IN ('on_demand', 'scheduled'));
ALTER TABLE scan_requests ALTER COLUMN trigger DROP DEFAULT;
CREATE INDEX scan_requests_scheduled ON scan_requests (workspace_id, source_id, requested_at)
    WHERE trigger = 'scheduled';

-- Every run is now an upload, whatever asked for it, so any run may record where
-- it came from.
ALTER TABLE scan_runs
    DROP CONSTRAINT scan_runs_origin_only_uploads,
    ADD COLUMN scan_request_id uuid,
    ADD CONSTRAINT scan_runs_scan_request_fkey FOREIGN KEY (workspace_id, scan_request_id)
        REFERENCES scan_requests (workspace_id, id);

-- +goose Down
ALTER TABLE scan_runs NO FORCE ROW LEVEL SECURITY;
UPDATE scan_runs SET trigger = 'upload' WHERE scan_request_id IS NOT NULL;
ALTER TABLE scan_runs FORCE ROW LEVEL SECURITY;
ALTER TABLE scan_runs
    DROP CONSTRAINT scan_runs_scan_request_fkey,
    DROP COLUMN scan_request_id,
    ADD CONSTRAINT scan_runs_origin_only_uploads CHECK (trigger = 'upload' OR (
        client_address IS NULL AND client_agent IS NULL AND reported_host IS NULL
        AND reported_ci_job_url IS NULL));
DROP INDEX scan_requests_scheduled;
ALTER TABLE scan_requests DROP COLUMN trigger;
ALTER TABLE sources
    DROP COLUMN ends_on,
    DROP COLUMN environment,
    ADD COLUMN credential_profile text CHECK (credential_profile <> '');
