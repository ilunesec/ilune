-- Identity counts per connection and day, for the Overview's changes since 7
-- days ago and its 90-day trend. Today's row is
-- upserted after each findings evaluation; earlier days are filled in once
-- per connection from history (BackfillDailyCounts).

-- +goose Up
CREATE TABLE daily_counts (
    workspace_id  uuid NOT NULL,
    connection_id uuid NOT NULL,
    -- A UTC calendar day; the counts are as of its last evaluation.
    day           date NOT NULL,
    identities    integer NOT NULL CHECK (identities >= 0),
    -- Identities by their worst open issue.
    high          integer NOT NULL CHECK (high >= 0),
    medium        integer NOT NULL CHECK (medium >= 0),
    low           integer NOT NULL CHECK (low >= 0),
    privileged    integer NOT NULL CHECK (privileged >= 0),
    agents        integer NOT NULL CHECK (agents >= 0),
    -- Identities from another organisation (origin third_party).
    external      integer NOT NULL CHECK (external >= 0),
    -- Whether the row was rebuilt from history, where privileged, agents and
    -- external use the identities' values at the time of the rebuild.
    backfilled    boolean NOT NULL DEFAULT false,
    PRIMARY KEY (workspace_id, connection_id, day),
    FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id)
);
CREATE INDEX daily_counts_day ON daily_counts (workspace_id, day);

ALTER TABLE daily_counts ENABLE ROW LEVEL SECURITY;
ALTER TABLE daily_counts FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON daily_counts
    USING (workspace_id = NULLIF(current_setting('ilune.workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('ilune.workspace_id', true), '')::uuid);

-- +goose Down
DROP TABLE daily_counts;
