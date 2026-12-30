-- A policy that calls current_setting directly calls it for every row that a
-- query reads. Inside a scalar SELECT the setting is read once for the query.
-- The policies keep their meaning.

-- +goose Up
-- +goose StatementBegin
DO $$
DECLARE
    policy_table text;
BEGIN
    FOR policy_table IN SELECT tablename FROM pg_policies
        WHERE schemaname = current_schema() AND policyname = 'workspace_isolation'
    LOOP
        EXECUTE format(
            'ALTER POLICY workspace_isolation ON %I '
            'USING (workspace_id = '
            '(SELECT NULLIF(current_setting(''ilune.workspace_id'', true), '''')::uuid)) '
            'WITH CHECK (workspace_id = '
            '(SELECT NULLIF(current_setting(''ilune.workspace_id'', true), '''')::uuid))',
            policy_table);
    END LOOP;
    -- These have no WITH CHECK, so USING applies to writes too.
    FOR policy_table IN SELECT tablename FROM pg_policies
        WHERE schemaname = current_schema() AND policyname = 'source_not_deleted'
    LOOP
        EXECUTE format(
            'ALTER POLICY source_not_deleted ON %I '
            'USING ((SELECT current_setting(''ilune.include_deleted_sources'', true) = ''on'') '
            'OR source_id NOT IN (SELECT id FROM sources WHERE deleted_at IS NOT NULL))',
            policy_table);
    END LOOP;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE
    policy_table text;
BEGIN
    FOR policy_table IN SELECT tablename FROM pg_policies
        WHERE schemaname = current_schema() AND policyname = 'workspace_isolation'
    LOOP
        EXECUTE format(
            'ALTER POLICY workspace_isolation ON %I '
            'USING (workspace_id = '
            'NULLIF(current_setting(''ilune.workspace_id'', true), '''')::uuid) '
            'WITH CHECK (workspace_id = '
            'NULLIF(current_setting(''ilune.workspace_id'', true), '''')::uuid)',
            policy_table);
    END LOOP;
    FOR policy_table IN SELECT tablename FROM pg_policies
        WHERE schemaname = current_schema() AND policyname = 'source_not_deleted'
    LOOP
        EXECUTE format(
            'ALTER POLICY source_not_deleted ON %I '
            'USING (current_setting(''ilune.include_deleted_sources'', true) = ''on'' '
            'OR source_id NOT IN (SELECT id FROM sources WHERE deleted_at IS NOT NULL))',
            policy_table);
    END LOOP;
END
$$;
-- +goose StatementEnd
