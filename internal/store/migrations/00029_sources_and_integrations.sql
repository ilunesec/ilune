-- Standard terms: a connection is a source, and a source's
-- connector is its integration. One system read twice would be two sources of
-- one system, so the unique index on a connection's source becomes the index on
-- a source's system. Indexes and constraints named after connections follow.
-- +goose Up
ALTER TABLE connections RENAME TO sources;
ALTER TABLE sources RENAME COLUMN connector TO integration;
ALTER TABLE api_tokens RENAME COLUMN connections TO sources;
ALTER TABLE change_events RENAME COLUMN connection_id TO source_id;
ALTER TABLE daily_counts RENAME COLUMN connection_id TO source_id;
ALTER TABLE finding_sources RENAME COLUMN connection_id TO source_id;
ALTER TABLE findings RENAME COLUMN connection_id TO source_id;
ALTER TABLE identity_attention RENAME COLUMN connection_id TO source_id;
ALTER TABLE record_versions RENAME COLUMN connection_id TO source_id;
ALTER TABLE records RENAME COLUMN connection_id TO source_id;
ALTER TABLE scan_runs RENAME COLUMN connection_id TO source_id;
ALTER TABLE unit_status RENAME COLUMN connection_id TO source_id;
ALTER VIEW inventory RENAME COLUMN connection_id TO source_id;
ALTER VIEW identity_facts RENAME COLUMN connection_id TO source_id;

ALTER INDEX connections_source RENAME TO sources_system;
ALTER TABLE sources RENAME CONSTRAINT connections_connector_check TO sources_integration_check;

-- +goose StatementBegin
DO $$
DECLARE r record;
BEGIN
    -- Before PostgreSQL 18, NOT NULL constraints have no name to rename.
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'connections_connector_not_null') THEN
        ALTER TABLE sources RENAME CONSTRAINT connections_connector_not_null
            TO sources_integration_not_null;
    END IF;
    FOR r IN SELECT c.conrelid::regclass AS tbl, c.conname FROM pg_constraint c
             WHERE c.connamespace = current_schema()::regnamespace AND c.conname LIKE '%connection%'
    LOOP
        EXECUTE format('ALTER TABLE %s RENAME CONSTRAINT %I TO %I',
            r.tbl, r.conname, replace(r.conname, 'connection', 'source'));
    END LOOP;
    FOR r IN SELECT indexname FROM pg_indexes
             WHERE schemaname = current_schema() AND indexname LIKE '%connection%'
    LOOP
        EXECUTE format('ALTER INDEX %I RENAME TO %I',
            r.indexname, replace(r.indexname, 'connection', 'source'));
    END LOOP;
END $$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE r record;
BEGIN
    -- finding_sources was named for sources before this migration; only what
    -- follows its prefix was renamed.
    FOR r IN SELECT c.conrelid::regclass AS tbl, c.conname,
                    CASE WHEN c.conname LIKE 'finding\_sources\_%'
                         THEN 'finding_sources_' || replace(substr(c.conname, 17), 'source', 'connection')
                         ELSE replace(c.conname, 'source', 'connection') END AS old
             FROM pg_constraint c
             WHERE c.connamespace = current_schema()::regnamespace AND c.conname LIKE '%source%'
               AND c.conname NOT IN ('sources_integration_check', 'sources_integration_not_null')
    LOOP
        IF r.old <> r.conname THEN
            EXECUTE format('ALTER TABLE %s RENAME CONSTRAINT %I TO %I', r.tbl, r.conname, r.old);
        END IF;
    END LOOP;
    FOR r IN SELECT indexname,
                    CASE WHEN indexname LIKE 'finding\_sources\_%'
                         THEN 'finding_sources_' || replace(substr(indexname, 17), 'source', 'connection')
                         ELSE replace(indexname, 'source', 'connection') END AS old
             FROM pg_indexes
             WHERE schemaname = current_schema() AND indexname LIKE '%source%'
               AND indexname <> 'sources_system'
    LOOP
        IF r.old <> r.indexname THEN
            EXECUTE format('ALTER INDEX %I RENAME TO %I', r.indexname, r.old);
        END IF;
    END LOOP;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'sources_integration_not_null') THEN
        ALTER TABLE sources RENAME CONSTRAINT sources_integration_not_null
            TO connections_connector_not_null;
    END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE sources RENAME CONSTRAINT sources_integration_check TO connections_connector_check;
ALTER INDEX sources_system RENAME TO connections_source;

ALTER VIEW identity_facts RENAME COLUMN source_id TO connection_id;
ALTER VIEW inventory RENAME COLUMN source_id TO connection_id;
ALTER TABLE unit_status RENAME COLUMN source_id TO connection_id;
ALTER TABLE scan_runs RENAME COLUMN source_id TO connection_id;
ALTER TABLE records RENAME COLUMN source_id TO connection_id;
ALTER TABLE record_versions RENAME COLUMN source_id TO connection_id;
ALTER TABLE identity_attention RENAME COLUMN source_id TO connection_id;
ALTER TABLE findings RENAME COLUMN source_id TO connection_id;
ALTER TABLE finding_sources RENAME COLUMN source_id TO connection_id;
ALTER TABLE daily_counts RENAME COLUMN source_id TO connection_id;
ALTER TABLE change_events RENAME COLUMN source_id TO connection_id;
ALTER TABLE api_tokens RENAME COLUMN sources TO connections;
ALTER TABLE sources RENAME COLUMN integration TO connector;
ALTER TABLE sources RENAME TO connections;
