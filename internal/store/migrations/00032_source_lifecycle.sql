-- A source can be changed, disabled, deleted and purged. Deleting
-- a source hides its records, history and events from every query at once: a
-- restrictive policy on each table with a source_id leaves out the rows of deleted
-- sources, for queries written now and later. A finding is the exception: one row
-- serves every source that reports it, and source_id names the one it is shown
-- with, so it has no policy (an upsert onto a hidden row fails) and is read
-- through live_findings instead; deleting a source first points its findings at
-- another source that still reports them. A purge, which removes them for good,
-- lifts it for its own transaction with ilune.include_deleted_sources. The policy's
-- check also applies to writes, so nothing can be added to a deleted source.

-- +goose Up
ALTER TABLE sources
    ADD COLUMN created_by text,
    ADD COLUMN deleted_by text,
    ADD COLUMN purge_requested_at timestamptz,
    ADD COLUMN purge_requested_by text,
    ADD CONSTRAINT sources_purge_after_delete
        CHECK (purge_requested_at IS NULL OR deleted_at IS NOT NULL);

-- A purge deletes by source; these two tables had no index that starts with it
-- for every row (findings_source covers open findings only).
CREATE INDEX findings_by_source ON findings (workspace_id, source_id);
CREATE INDEX scan_requests_source ON scan_requests (workspace_id, source_id);

-- +goose StatementBegin
DO $$
DECLARE
    source_table text;
BEGIN
    FOREACH source_table IN ARRAY ARRAY[
        'change_events', 'daily_counts', 'finding_sources', 'identity_attention',
        'record_versions', 'records', 'scan_requests', 'scan_runs', 'scanner_sources',
        'unit_status'
    ] LOOP
        EXECUTE format(
            'CREATE POLICY source_not_deleted ON %I AS RESTRICTIVE '
            'USING (current_setting(''ilune.include_deleted_sources'', true) = ''on'' '
            'OR source_id NOT IN (SELECT id FROM sources WHERE deleted_at IS NOT NULL))',
            source_table);
    END LOOP;
END
$$;
-- +goose StatementEnd

-- Findings shown with a source that is not deleted. Its columns are those of
-- findings when it was created; recreate it when findings gains one.
CREATE VIEW live_findings WITH (security_invoker = true) AS
SELECT f.* FROM findings f
WHERE f.source_id NOT IN (SELECT id FROM sources WHERE deleted_at IS NOT NULL);

-- +goose Down
DROP VIEW live_findings;

-- +goose StatementBegin
DO $$
DECLARE
    source_table text;
BEGIN
    FOREACH source_table IN ARRAY ARRAY[
        'change_events', 'daily_counts', 'finding_sources', 'identity_attention',
        'record_versions', 'records', 'scan_requests', 'scan_runs', 'scanner_sources',
        'unit_status'
    ] LOOP
        EXECUTE format('DROP POLICY source_not_deleted ON %I', source_table);
    END LOOP;
END
$$;
-- +goose StatementEnd

DROP INDEX scan_requests_source;
DROP INDEX findings_by_source;
ALTER TABLE sources
    DROP CONSTRAINT sources_purge_after_delete,
    DROP COLUMN purge_requested_by,
    DROP COLUMN purge_requested_at,
    DROP COLUMN deleted_by,
    DROP COLUMN created_by;
