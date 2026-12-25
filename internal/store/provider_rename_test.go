package store

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/ilunesec/ilune/internal/store/db"
)

const providerRename = 35

// The rename changes the AWS and Google Cloud integration IDs and record kinds,
// including those of deleted sources. It does not change other integrations or
// the content of records. The Down section restores the old names.
func TestProviderRenameMigration(t *testing.T) {
	ctx := context.Background()
	s, provider := storeBefore(t, providerRename)
	workspace := newWorkspace(t, s)
	seedOldProviderNames(t, s, workspace)
	before := providerSnapshot(t, s, workspace)

	if _, err := provider.UpTo(ctx, providerRename); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	want := strings.Join([]string{
		"aws-account=aws,deleted-project=gcp,tenant=entra",
		"aws-secret:a=aws.secrets_manager_secret/aws_secrets_manager.secret," +
			"entra:app=entra.application/entra.application," +
			"gcp-secret:b=gcp.secret_manager_secret/gcp_secret_manager.secret",
		`[{"name": "a", "integration": "aws"}, {"name": "b", "integration": "entra"}, ` +
			`{"name": "c", "integration": "gcp"}]`,
		"forced: records,scanners,sources",
	}, "\n")
	if got := providerSnapshot(t, s, workspace); got != want {
		t.Errorf("after the rename:\n%s\nwant:\n%s", got, want)
	}
	err := s.InWorkspace(ctx, workspace, func(q *db.Queries) error {
		rows, err := q.ListRecords(ctx, db.ListRecordsParams{
			Kind:     pgtype.Text{String: "aws.secrets_manager_secret", Valid: true},
			PageSize: 10,
		})
		if err == nil && (len(rows) != 1 || rows[0].Key != "aws-secret:a") {
			t.Errorf("records of the new AWS kind = %+v, want aws-secret:a", rows)
		}
		return err
	})
	if err != nil {
		t.Fatalf("list records by the new kind: %v", err)
	}

	if _, err := provider.DownTo(ctx, providerRename-1); err != nil {
		t.Fatalf("migrate down: %v", err)
	}
	if got := providerSnapshot(t, s, workspace); got != before {
		t.Errorf("after the Down section:\n%s\nwant the old names:\n%s", got, before)
	}
}

// storeBefore returns a store in a new schema, migrated to just before version.
func storeBefore(t *testing.T, version int64) (*Store, *goose.Provider) {
	t.Helper()
	base := openTestStore(t)
	ctx := context.Background()
	schema := "provider_rename_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := base.pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := base.pool.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
	s, err := Open(ctx, withSearchPath(t, os.Getenv(testDatabaseVariable), schema))
	if err != nil {
		t.Fatalf("open with a new schema: %v", err)
	}
	t.Cleanup(s.Close)
	conn := stdlib.OpenDBFromPool(s.pool)
	t.Cleanup(func() { closeQuietly(conn) })
	files, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, conn, files)
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	if _, err := provider.UpTo(ctx, version-1); err != nil {
		t.Fatalf("migrate to %d: %v", version-1, err)
	}
	return s, provider
}

// seedOldProviderNames stores data under the old names, including a deleted
// source. An Entra ID source checks that other names stay.
func seedOldProviderNames(t *testing.T, s *Store, workspace uuid.UUID) {
	t.Helper()
	for _, source := range []struct{ name, integration, key, kind string }{
		{"aws-account", "aws_secrets_manager", "aws-secret:a", "aws_secrets_manager.secret"},
		{"deleted-project", "gcp_secret_manager", "gcp-secret:b", "gcp_secret_manager.secret"},
		{"tenant", "entra", "entra:app", "entra.application"},
	} {
		id := idInWorkspace(t, s, workspace, `INSERT INTO sources
			(workspace_id, name, integration, config) VALUES ($1, $2, $3, '{}') RETURNING id`,
			workspace, source.name, source.integration)
		content := `{"type": "secret_entry", "key": "` + source.key + `", "kind": "` +
			source.kind + `"}`
		idInWorkspace(t, s, workspace, `WITH object AS (
				INSERT INTO objects (workspace_id, key) VALUES ($1, $3)),
			record AS (
				INSERT INTO records (workspace_id, source_id, record_type, key, unit, kind,
					presence, content, content_hash, version, first_seen_run, last_seen_run,
					last_seen_sequence, last_seen_at)
				VALUES ($1, $2, 'secret_entry', $3, 'secrets/account', $4, 'present', $5,
					'\x00', 1, gen_random_uuid(), gen_random_uuid(), 1, now()))
			SELECT $2::uuid`, workspace, id, source.key, source.kind, content)
	}
	idInWorkspace(t, s, workspace, `INSERT INTO scanners
		(workspace_id, name, environment, created_by, not_allowed)
		VALUES ($1, 'ci', 'production', 'test', $2) RETURNING id`, workspace,
		`[{"name": "a", "integration": "aws_secrets_manager"}, `+
			`{"name": "b", "integration": "entra"}, {"name": "c", "integration": "gcp_secret_manager"}]`)
	idInWorkspace(t, s, workspace,
		`UPDATE sources SET deleted_at = now() WHERE name = 'deleted-project' RETURNING id`)
}

// providerSnapshot lists what the migration can change, including rows of deleted
// sources and whether the tables still force row-level security.
func providerSnapshot(t *testing.T, s *Store, workspace uuid.UUID) string {
	t.Helper()
	got := make([]string, 4)
	err := s.inTx(context.Background(), workspace, pgx.TxOptions{}, true, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT
			(SELECT string_agg(name || '=' || integration, ',' ORDER BY name) FROM sources),
			(SELECT string_agg(key || '=' || kind || '/' || (content->>'kind'), ',' ORDER BY key)
			 FROM records),
			(SELECT string_agg(not_allowed::text, ',' ORDER BY name) FROM scanners),
			(SELECT 'forced: ' || string_agg(relname, ',' ORDER BY relname) FROM pg_class
			 WHERE relnamespace = current_schema()::regnamespace AND relforcerowsecurity
			   AND relname IN ('sources', 'records', 'scanners'))`,
		).Scan(&got[0], &got[1], &got[2], &got[3])
	})
	if err != nil {
		t.Fatalf("read the stored names: %v", err)
	}
	return strings.Join(got, "\n")
}
