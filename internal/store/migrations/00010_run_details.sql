-- What a finished run carried besides its outcome and coverage: its
-- statistics on the run, and its warnings in their own table, so that listing
-- runs does not read them.

-- +goose Up
ALTER TABLE scan_runs ADD COLUMN statistics jsonb;

CREATE TABLE run_warnings (
    workspace_id uuid NOT NULL,
    run_id       uuid NOT NULL,
    -- The warning's place among the run's warnings, from 0.
    position     integer NOT NULL CHECK (position >= 0),
    code         text NOT NULL CHECK (code <> ''),
    unit         text,
    message      text NOT NULL,
    count        integer NOT NULL CHECK (count > 0),
    PRIMARY KEY (workspace_id, run_id, position),
    FOREIGN KEY (workspace_id, run_id) REFERENCES scan_runs (workspace_id, id)
);
ALTER TABLE run_warnings ENABLE ROW LEVEL SECURITY;
ALTER TABLE run_warnings FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON run_warnings
    USING (workspace_id = NULLIF(current_setting('ilune.workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('ilune.workspace_id', true), '')::uuid);

-- +goose Down
DROP TABLE run_warnings;
ALTER TABLE scan_runs DROP COLUMN statistics;
