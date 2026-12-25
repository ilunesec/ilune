-- Where an uploaded scan came from. The control plane
-- records the uploader's address and client itself; the host and CI job link
-- come from the scan's header and are only what the scanner reports. Runs the
-- control plane starts have neither.

-- +goose Up
ALTER TABLE scan_runs
    ADD COLUMN client_address      inet,
    ADD COLUMN client_agent        text,
    ADD COLUMN reported_host       text,
    ADD COLUMN reported_ci_job_url text,
    ADD CONSTRAINT scan_runs_origin_only_uploads CHECK (
        trigger = 'upload' OR (client_address IS NULL AND client_agent IS NULL
                               AND reported_host IS NULL AND reported_ci_job_url IS NULL));

-- +goose Down
ALTER TABLE scan_runs
    DROP CONSTRAINT scan_runs_origin_only_uploads,
    DROP COLUMN reported_ci_job_url,
    DROP COLUMN reported_host,
    DROP COLUMN client_agent,
    DROP COLUMN client_address;
