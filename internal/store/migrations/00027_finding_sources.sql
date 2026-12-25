-- Each connection that matches a finding keeps its own evidence. A
-- finding is open while any connection still matches it and resolves when the
-- last one stops, so one source can neither take over nor resolve a finding
-- another source still reports.

-- +goose Up
CREATE TABLE finding_sources (
    workspace_id  uuid NOT NULL,
    finding_id    uuid NOT NULL,
    connection_id uuid NOT NULL,
    -- The connection's evaluation that last matched it, and the unit of the
    -- records it matched: an evaluation drops the evidence it did not renew
    -- where it saw the object absent or the unit complete.
    evaluation    uuid NOT NULL,
    unit          text NOT NULL,
    last_seen     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, finding_id, connection_id),
    FOREIGN KEY (workspace_id, finding_id) REFERENCES findings (workspace_id, id)
        ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id)
);
CREATE INDEX finding_sources_connection ON finding_sources (workspace_id, connection_id);

ALTER TABLE finding_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_sources FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON finding_sources
    USING (workspace_id = NULLIF(current_setting('ilune.workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('ilune.workspace_id', true), '')::uuid);

-- Each open finding's evidence so far is the connection that last matched it.
-- The control plane's role owns these tables but is bound by their policies;
-- lifting FORCE for this transaction lets it copy every workspace's rows.
ALTER TABLE findings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE finding_sources NO FORCE ROW LEVEL SECURITY;
INSERT INTO finding_sources (workspace_id, finding_id, connection_id, evaluation, unit,
                             last_seen)
SELECT workspace_id, id, connection_id, evaluation, unit, last_seen
FROM findings
WHERE resolved_at IS NULL;
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
ALTER TABLE finding_sources FORCE ROW LEVEL SECURITY;

-- +goose Down
DROP TABLE finding_sources;
