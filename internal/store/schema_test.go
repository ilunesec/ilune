package store

import (
	"context"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// openInNewSchema uses an empty schema, so that the test does not change the
// shared one.
func openInNewSchema(t *testing.T) *Store {
	t.Helper()
	base := openTestStore(t)
	ctx := context.Background()
	schema := "schema_version_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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
		t.Fatalf("Open an empty schema: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

func reopen(t *testing.T, s *Store) (*Store, error) {
	t.Helper()
	schema := s.pool.Config().ConnConfig.RuntimeParams["search_path"]
	again, err := Open(context.Background(),
		withSearchPath(t, os.Getenv(testDatabaseVariable), schema))
	if err == nil {
		t.Cleanup(again.Close)
	}
	return again, err
}

func schemaVersion(t *testing.T, s *Store) int64 {
	t.Helper()
	var version int64
	err := s.pool.QueryRow(context.Background(),
		`SELECT coalesce(max(version_id), 0) FROM goose_db_version WHERE is_applied`,
	).Scan(&version)
	if err != nil {
		t.Fatalf("read the schema version: %v", err)
	}
	return version
}

func knownVersion(t *testing.T) int64 {
	t.Helper()
	known, err := highestMigration()
	if err != nil {
		t.Fatalf("highestMigration: %v", err)
	}
	if known < 2 {
		t.Fatalf("the binary embeds migrations up to %d; these tests need at least 2", known)
	}
	return known
}

func TestMigrateFromAnEmptyDatabase(t *testing.T) {
	s := openInNewSchema(t)
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate an empty database: %v", err)
	}
	if got, want := schemaVersion(t, s), knownVersion(t); got != want {
		t.Errorf("schema version after Migrate = %d, want %d", got, want)
	}
}

func TestOpenAcceptsTheSameSchemaVersion(t *testing.T) {
	s := openInNewSchema(t)
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	again, err := reopen(t, s)
	if err != nil {
		t.Fatalf("Open a database at this binary's schema version: %v", err)
	}
	if err := again.Migrate(context.Background()); err != nil {
		t.Errorf("Migrate a database at this binary's schema version: %v", err)
	}
}

func TestOpenMigratesAnOlderSchema(t *testing.T) {
	s := openInNewSchema(t)
	known := knownVersion(t)
	migrateTo(t, s, known-1)
	again, err := reopen(t, s)
	if err != nil {
		t.Fatalf("Open a database one migration behind: %v", err)
	}
	if err := again.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate a database one migration behind: %v", err)
	}
	if got := schemaVersion(t, again); got != known {
		t.Errorf("schema version after Migrate = %d, want %d", got, known)
	}
}

func TestOpenRefusesANewerSchema(t *testing.T) {
	s := openInNewSchema(t)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	known := knownVersion(t)
	newer := known + 1
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`,
		newer); err != nil {
		t.Fatalf("record a newer migration: %v", err)
	}
	before := tableSnapshot(t, s)

	_, err := reopen(t, s)
	if err == nil {
		t.Fatal("Open accepted a database migrated past this binary's migrations")
	}
	for _, want := range []string{
		"version " + strconv.FormatInt(newer, 10),
		"version " + strconv.FormatInt(known, 10),
		"docs/operate/upgrade.md",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Open error %q does not name %q", err, want)
		}
	}
	if after := tableSnapshot(t, s); after != before {
		t.Errorf("the refused Open changed the database: %s, then %s", before, after)
	}
}

// A newer Ilune can migrate while this process waits for the lock, so Migrate
// checks the version again.
func TestMigrateRefusesASchemaMigratedPastItAfterOpen(t *testing.T) {
	s := openInNewSchema(t)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	newer := knownVersion(t) + 1
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`,
		newer); err != nil {
		t.Fatalf("record a newer migration: %v", err)
	}
	err := s.Migrate(ctx)
	if err == nil || !strings.Contains(err.Error(), "version "+strconv.FormatInt(newer, 10)) {
		t.Errorf("Migrate after a newer Ilune migrated: err = %v, want a refusal naming %d",
			err, newer)
	}
}

// If the version table cannot be read, Open must fail and not assume version 0.
func TestOpenFailsWhenTheSchemaVersionCannotBeRead(t *testing.T) {
	s := openInNewSchema(t)
	if _, err := s.pool.Exec(context.Background(),
		`CREATE TABLE goose_db_version (unexpected int)`); err != nil {
		t.Fatalf("create an unreadable version table: %v", err)
	}
	_, err := reopen(t, s)
	if err == nil || !strings.Contains(err.Error(), "read the database schema version") {
		t.Errorf("Open with an unreadable version table: err = %v, want a read failure", err)
	}
}

func migrateTo(t *testing.T, s *Store, version int64) {
	t.Helper()
	conn := stdlib.OpenDBFromPool(s.pool)
	t.Cleanup(func() { closeQuietly(conn) })
	files, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatalf("read embedded migrations: %v", err)
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, conn, files)
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	if _, err := provider.UpTo(context.Background(), version); err != nil {
		t.Fatalf("migrate to %d: %v", version, err)
	}
}

// tableSnapshot describes the tables and version rows, to show whether anything
// was written.
func tableSnapshot(t *testing.T, s *Store) string {
	t.Helper()
	var snapshot string
	err := s.pool.QueryRow(context.Background(), `SELECT
		(SELECT string_agg(tablename, ',' ORDER BY tablename) FROM pg_tables
			WHERE schemaname = current_schema()) || ' / ' ||
		(SELECT string_agg(version_id || ':' || is_applied, ',' ORDER BY id)
			FROM goose_db_version) || ' / ' ||
		(SELECT count(*) FROM workspaces)`).Scan(&snapshot)
	if err != nil {
		t.Fatalf("snapshot the schema: %v", err)
	}
	return snapshot
}
