package store

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3/lock"

	"github.com/ilunesec/ilune/internal/store/db"
)

// testDatabaseVariable holds the URL of the test database. The role must own the
// database and must not be a superuser. deploy/compose.yaml creates such a
// database, with the password set as ILUNE_DB_PASSWORD in deploy/.env, and
// deploy/compose.dev.yaml publishes its port:
//
//	ILUNE_TEST_DATABASE_URL=postgres://ilune:<password>@127.0.0.1:5432/ilune_test?sslmode=disable
const testDatabaseVariable = "ILUNE_TEST_DATABASE_URL"

func openTestStore(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv(testDatabaseVariable)
	if url == "" {
		t.Skipf("set %s to run the database tests; CI always sets it", testDatabaseVariable)
	}
	ctx := context.Background()
	s, err := Open(ctx, url)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(s.Close)
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return s
}

func newWorkspace(t *testing.T, s *Store) uuid.UUID {
	t.Helper()
	id, err := s.EnsureWorkspace(context.Background(), "test-"+uuid.NewString())
	if err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	return id
}

func createSource(t *testing.T, s *Store, workspace uuid.UUID, name string) error {
	t.Helper()
	return s.InWorkspace(context.Background(), workspace, func(q *db.Queries) error {
		_, err := q.CreateSource(context.Background(), db.CreateSourceParams{
			WorkspaceID: workspace, Name: name, Integration: "entra",
			Config: []byte(`{"tenant_id":"1111"}`),
		})
		return err
	})
}

func listSources(t *testing.T, s *Store, workspace uuid.UUID) []string {
	t.Helper()
	var names []string
	err := s.InWorkspace(context.Background(), workspace, func(q *db.Queries) error {
		rows, err := q.ListSources(context.Background())
		for _, row := range rows {
			names = append(names, row.Name)
		}
		return err
	})
	if err != nil {
		t.Fatalf("ListSources: %v", err)
	}
	return names
}

func TestMigrateIsRepeatable(t *testing.T) {
	s := openTestStore(t)
	if err := s.Migrate(context.Background()); err != nil {
		t.Errorf("a second Migrate failed: %v", err)
	}
}

// A server that starts while an import migrates must wait. goose takes the lock
// only if migrations are pending, so the test uses a new schema.
func TestMigrateWaitsForTheMigrationLock(t *testing.T) {
	base := openTestStore(t)
	ctx := context.Background()
	schema := "migrate_lock_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := base.pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := base.pool.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
	fresh, err := Open(ctx, withSearchPath(t, os.Getenv(testDatabaseVariable), schema))
	if err != nil {
		t.Fatalf("Open with a new schema: %v", err)
	}
	t.Cleanup(fresh.Close)

	holder, err := base.pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire a connection: %v", err)
	}
	defer holder.Release()
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_lock($1)", lock.DefaultLockID); err != nil {
		t.Fatalf("take the migration lock: %v", err)
	}
	// Cancel at the end of the test, so that a stuck Migrate does not block
	// Close.
	migrateCtx, cancelMigrate := context.WithCancel(ctx)
	t.Cleanup(cancelMigrate)
	done := make(chan error, 1)
	go func() { done <- fresh.Migrate(migrateCtx) }()
	select {
	case err := <-done:
		t.Fatalf("Migrate finished while another session held the lock (err %v)", err)
	case <-time.After(1500 * time.Millisecond):
	}
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_unlock($1)", lock.DefaultLockID); err != nil {
		t.Fatalf("release the migration lock: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Migrate after the lock was released: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Migrate did not finish after the lock was released")
	}
}

func withSearchPath(t *testing.T, raw, schema string) string {
	t.Helper()
	return withParameter(t, raw, "search_path", schema)
}

func withParameter(t *testing.T, raw, key, value string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", testDatabaseVariable, err)
	}
	query := parsed.Query()
	query.Del(key)
	if value != "" {
		query.Set(key, value)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func TestEnsureWorkspaceReturnsTheSameID(t *testing.T) {
	s := openTestStore(t)
	name := "test-" + uuid.NewString()
	first, err := s.EnsureWorkspace(context.Background(), name)
	if err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	second, err := s.EnsureWorkspace(context.Background(), name)
	if err != nil || second != first {
		t.Errorf("second EnsureWorkspace = %v, %v; want %v", second, err, first)
	}
}

func TestWorkspaceIsolation(t *testing.T) {
	s := openTestStore(t)
	a, b := newWorkspace(t, s), newWorkspace(t, s)
	if err := createSource(t, s, a, "tenant-a"); err != nil {
		t.Fatalf("create in workspace A: %v", err)
	}

	t.Run("another workspace sees nothing", func(t *testing.T) {
		if got := listSources(t, s, b); len(got) != 0 {
			t.Errorf("workspace B sees %v", got)
		}
		if got := listSources(t, s, a); len(got) != 1 || got[0] != "tenant-a" {
			t.Errorf("workspace A sees %v, want [tenant-a]", got)
		}
	})

	t.Run("a row for another workspace cannot be written", func(t *testing.T) {
		err := s.InWorkspace(context.Background(), b, func(q *db.Queries) error {
			_, err := q.CreateSource(context.Background(), db.CreateSourceParams{
				WorkspaceID: a, Name: "smuggled", Integration: "entra",
				Config: []byte(`{}`),
			})
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "row-level security") {
			t.Errorf("writing workspace A's row from B: error %v, want a row-level security refusal", err)
		}
		if got := listSources(t, s, a); len(got) != 1 {
			t.Errorf("workspace A now has %v", got)
		}
	})

	t.Run("a query without a workspace sees nothing", func(t *testing.T) {
		var count int
		err := s.pool.QueryRow(context.Background(), `SELECT count(*) FROM sources`).Scan(&count)
		if err != nil {
			t.Fatalf("count: %v", err)
		}
		if count != 0 {
			t.Errorf("a query with no workspace set sees %d sources, want 0", count)
		}
	})
}

func TestInWorkspaceRefusesNoWorkspace(t *testing.T) {
	s := openTestStore(t)
	err := s.InWorkspace(context.Background(), uuid.Nil, func(*db.Queries) error { return nil })
	if err == nil {
		t.Error("InWorkspace ran with no workspace")
	}
}

func TestInWorkspaceRollsBackOnError(t *testing.T) {
	s := openTestStore(t)
	workspace := newWorkspace(t, s)
	boom := errors.New("boom")
	err := s.InWorkspace(context.Background(), workspace, func(q *db.Queries) error {
		_, err := q.CreateSource(context.Background(), db.CreateSourceParams{
			WorkspaceID: workspace, Name: "rolled-back", Integration: "entra",
			Config: []byte(`{}`),
		})
		if err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want boom", err)
	}
	if got := listSources(t, s, workspace); len(got) != 0 {
		t.Errorf("the failed transaction left %v", got)
	}
}

// A snapshot transaction does not see later commits and cannot write.
func TestInWorkspaceSnapshotSeesOneSnapshot(t *testing.T) {
	s := openTestStore(t)
	workspace := newWorkspace(t, s)
	ctx := context.Background()
	if err := createSource(t, s, workspace, "before"); err != nil {
		t.Fatal(err)
	}
	var first, second int
	err := s.InWorkspaceSnapshot(ctx, workspace, func(q *db.Queries) error {
		rows, err := q.ListSources(ctx)
		if err != nil {
			return err
		}
		first = len(rows)
		err = s.InWorkspace(ctx, workspace, func(other *db.Queries) error {
			_, err := other.CreateSource(ctx, db.CreateSourceParams{
				WorkspaceID: workspace, Name: "during", Integration: "entra",
				Config: []byte(`{"tenant_id":"2222"}`),
			})
			return err
		})
		if err != nil {
			return err
		}
		rows, err = q.ListSources(ctx)
		second = len(rows)
		return err
	})
	if err != nil {
		t.Fatalf("InWorkspaceSnapshot: %v", err)
	}
	if first != 1 || second != 1 {
		t.Errorf("sources seen = %d then %d, want 1 both times", first, second)
	}
	if got := listSources(t, s, workspace); len(got) != 2 {
		t.Errorf("after the snapshot sources = %v, want both", got)
	}
	err = s.InWorkspaceSnapshot(ctx, workspace, func(q *db.Queries) error {
		_, err := q.CreateSource(ctx, db.CreateSourceParams{
			WorkspaceID: workspace, Name: "written", Integration: "entra", Config: []byte(`{}`),
		})
		return err
	})
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "25006" {
		t.Errorf("a write in a snapshot: error = %v, want read_only_sql_transaction", err)
	}
}

// This needs a superuser URL in ILUNE_TEST_SUPERUSER_URL, such as for the Compose
// postgres user.
func TestOpenRefusesARoleThatBypassesIsolation(t *testing.T) {
	url := os.Getenv("ILUNE_TEST_SUPERUSER_URL")
	if url == "" {
		t.Skip("set ILUNE_TEST_SUPERUSER_URL to a superuser connection string to run this test")
	}
	s, err := Open(context.Background(), url)
	if err == nil {
		s.Close()
		t.Fatal("Open accepted a superuser")
	}
	if !strings.Contains(err.Error(), "bypass row-level security") {
		t.Errorf("error = %v", err)
	}
}

// PostgreSQL must plan each of Ilune's statements with its parameters. Its own
// statements, such as foreign-key checks, stay cached.
func TestStatementsArePlannedWithTheirParameters(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer conn.Release()
	for i := range 7 {
		var n int
		if err := conn.QueryRow(ctx, "SELECT $1::int + 1", i).Scan(&n); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	var prepared int
	err = conn.QueryRow(ctx, "SELECT count(*) FROM pg_prepared_statements").Scan(&prepared)
	if err != nil {
		t.Fatalf("count prepared statements: %v", err)
	}
	if prepared != 0 {
		t.Errorf("%d named prepared statements on the connection, want none", prepared)
	}
}

func TestHealthReportsTheSchemaAndSize(t *testing.T) {
	s := openTestStore(t)
	health, err := s.Health(context.Background())
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	// No other query is using the pool.
	if health.SchemaVersion < 11 || health.SizeBytes <= 0 || health.ConnectionsMax < 1 ||
		health.ConnectionsInUse != 0 {
		t.Errorf("health = %+v, want schema 11 or later, a size, a pool and none in use",
			health)
	}
}

// The health page shows the pool size, which the URL can override with
// pool_max_conns.
func TestOpenSizesThePool(t *testing.T) {
	openTestStore(t) // Health reads the migrations table.
	raw := os.Getenv(testDatabaseVariable)
	for _, tt := range []struct {
		url  string
		want int
	}{
		{withParameter(t, raw, "pool_max_conns", ""), poolSize},
		{withParameter(t, raw, "pool_max_conns", "3"), 3},
	} {
		s, err := Open(context.Background(), tt.url)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		health, err := s.Health(context.Background())
		s.Close()
		if err != nil {
			t.Fatalf("Health: %v", err)
		}
		if health.ConnectionsMax != tt.want {
			t.Errorf("ConnectionsMax = %d, want %d", health.ConnectionsMax, tt.want)
		}
	}
}

// Without the rollback, each panic would lose a connection until the pool was
// empty.
func TestAPanicInWorkspaceReturnsItsConnection(t *testing.T) {
	s := openTestStore(t)
	workspace := newWorkspace(t, s)
	before := s.pool.Stat().AcquiredConns()
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic did not reach the caller")
			}
		}()
		_ = s.InWorkspace(context.Background(), workspace, func(*db.Queries) error {
			panic("boom")
		})
	}()
	if after := s.pool.Stat().AcquiredConns(); after != before {
		t.Errorf("connections in use after a panic = %d, want %d", after, before)
	}
}

// A cancelled transaction must still roll back and keep its connection.
func TestACancelledWorkspaceTransactionKeepsItsConnection(t *testing.T) {
	s := openTestStore(t)
	workspace := newWorkspace(t, s)
	if err := s.InWorkspace(context.Background(), workspace, func(*db.Queries) error {
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	err := s.InWorkspace(ctx, workspace, func(*db.Queries) error {
		cancel()
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("InWorkspace = %v, want context.Canceled", err)
	}
	// A closed connection would make the next query open a new one.
	before := s.pool.Stat().NewConnsCount()
	if _, err := s.pool.Exec(context.Background(), "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if opened := s.pool.Stat().NewConnsCount() - before; opened != 0 {
		t.Errorf("the next query opened %d connections; the cancelled transaction's was closed",
			opened)
	}
}

// Request limits must not stay on the connection after the transaction.
func TestRequestLimitsLastOnlyForTheTransaction(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	workspace := newWorkspace(t, s)
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	show := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	},
	) string {
		t.Helper()
		var statement, whole string
		if err := q.QueryRow(ctx, "SHOW statement_timeout").Scan(&statement); err != nil {
			t.Fatal(err)
		}
		if err := q.QueryRow(ctx, "SHOW transaction_timeout").Scan(&whole); err != nil {
			t.Fatal(err)
		}
		return statement + " " + whole
	}
	before := show(conn)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := scope(WithRequestLimits(ctx, 90*time.Second), tx, workspace); err != nil {
		t.Fatal(err)
	}
	inside := show(tx)
	// Commit, then read on the same connection to see that no setting stayed.
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if after := show(conn); inside != "90s 135s" || after != before {
		t.Errorf("statement and transaction timeouts before %q, inside %q, after %q; want "+
			"\"90s 135s\" inside and the same before and after", before, inside, after)
	}
}

// Work that is not a request keeps the database's defaults.
func TestWorkWithoutRequestLimitsKeepsTheDefaults(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	workspace := newWorkspace(t, s)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// A default set by the operator, as on a managed database.
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '45s'"); err != nil {
		t.Fatal(err)
	}
	var before, inside string
	if err := tx.QueryRow(ctx, "SHOW statement_timeout").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := scope(ctx, tx, workspace); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, "SHOW statement_timeout").Scan(&inside); err != nil {
		t.Fatal(err)
	}
	if inside != before {
		t.Errorf("statement_timeout without request limits = %q, want the default %q", inside,
			before)
	}
}

// A request must not hold a connection while it waits for a lock.
func TestARequestStopsWaitingForALockAtItsLimit(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	workspace := newWorkspace(t, s)
	holder, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	// This is the lock that LockFindings takes.
	key := "ilune.findings:" + workspace.String()
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_lock(hashtextextended($1, 0))",
		key); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = holder.Exec(ctx, "SELECT pg_advisory_unlock(hashtextextended($1, 0))", key)
	}()
	waited, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	start := time.Now()
	err = s.InWorkspace(WithRequestLimits(waited, 200*time.Millisecond), workspace,
		func(q *db.Queries) error { return q.LockFindings(waited) })
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" || time.Since(start) > 5*time.Second {
		t.Errorf("a request waiting on a held lock = %v after %v; want its statement cancelled "+
			"(57014), which keeps the connection, within its limit", err, time.Since(start))
	}
}

// openFullStore returns a store with one connection, which is already taken.
func openFullStore(t *testing.T) (*Store, *pgxpool.Conn, uuid.UUID) {
	t.Helper()
	workspace := newWorkspace(t, openTestStore(t))
	ctx := context.Background()
	s, err := Open(ctx, withParameter(t, os.Getenv(testDatabaseVariable), "pool_max_conns", "1"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(s.Close)
	held, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("take the only connection: %v", err)
	}
	// Close waits for every connection, so release this one.
	t.Cleanup(held.Release)
	return s, held, workspace
}

// A request must stop waiting for a connection in time.
func TestARequestStopsWaitingForAConnectionAtItsLimit(t *testing.T) {
	s, held, workspace := openFullStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	err := s.InWorkspace(WithRequestLimits(ctx, 400*time.Millisecond), workspace,
		func(q *db.Queries) error { _, err := q.ListSources(ctx); return err })
	if waited := time.Since(start); !errors.Is(err, ErrNoConnection) || waited > 5*time.Second {
		t.Errorf("a request with every connection taken = %v after %v; want ErrNoConnection "+
			"within its bound", err, waited)
	}
	var one int
	if err := held.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Errorf("the held connection after the refused request = %d, %v; want 1", one, err)
	}
	if _, err := s.Health(WithRequestLimits(ctx, 400*time.Millisecond)); !errors.Is(err,
		ErrNoConnection) {
		t.Errorf("Health with every connection taken = %v, want ErrNoConnection", err)
	}
	held.Release()
	if err := s.InWorkspace(WithRequestLimits(ctx, 400*time.Millisecond), workspace,
		func(q *db.Queries) error { _, err := q.ListSources(ctx); return err }); err != nil {
		t.Errorf("a request once the connection is free = %v, want it to run", err)
	}
}

// The wait is at least minConnectionWait, although a quarter of the limit is only
// 100ms.
func TestARequestThatGetsAConnectionInTimeRuns(t *testing.T) {
	s, held, workspace := openFullStore(t)
	released := make(chan struct{})
	go func() {
		defer close(released)
		time.Sleep(300 * time.Millisecond)
		held.Release()
	}()
	defer func() { <-released }()
	ctx := WithRequestLimits(context.Background(), 400*time.Millisecond)
	if err := createSourceIn(ctx, s, workspace, "in time"); err != nil {
		t.Fatalf("a request whose connection came free in time = %v, want it to run", err)
	}
	if got := listSources(t, s, workspace); len(got) != 1 || got[0] != "in time" {
		t.Errorf("sources = %v, want the request's one", got)
	}
}

// A caller that gives up gets its own error, not ErrNoConnection.
func TestACallerThatGivesUpWaitingIsNotToldBusy(t *testing.T) {
	s, _, workspace := openFullStore(t)
	for name, limited := range map[string]bool{"request": true, "other work": false} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		if limited {
			ctx = WithRequestLimits(ctx, 10*time.Second)
		}
		err := s.InWorkspace(ctx, workspace, func(*db.Queries) error { return nil })
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrNoConnection) {
			t.Errorf("%s: a caller past its own deadline = %v, want its deadline", name, err)
		}
	}
}

func createSourceIn(ctx context.Context, s *Store, workspace uuid.UUID, name string) error {
	return s.InWorkspace(ctx, workspace, func(q *db.Queries) error {
		_, err := q.CreateSource(ctx, db.CreateSourceParams{
			WorkspaceID: workspace, Name: name, Integration: "entra",
			Config: []byte(`{"tenant_id":"1111"}`),
		})
		return err
	})
}

// A cancelled caller must not commit, and the connection must go back to the
// pool.
func TestACancelledCallerIsNotCommitted(t *testing.T) {
	s := openTestStore(t)
	workspace := newWorkspace(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	err := s.InWorkspace(ctx, workspace, func(q *db.Queries) error {
		if _, err := q.CreateSource(ctx, db.CreateSourceParams{
			WorkspaceID: workspace, Name: "gone", Integration: "entra",
			Config: []byte(`{"tenant_id":"1111"}`),
		}); err != nil {
			return err
		}
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("InWorkspace = %v, want context.Canceled", err)
	}
	before := s.pool.Stat().NewConnsCount()
	if err := createSource(t, s, workspace, "gone"); err != nil {
		t.Errorf("the cancelled caller's source was committed: %v", err)
	}
	if opened := s.pool.Stat().NewConnsCount() - before; opened != 0 {
		t.Errorf("the next transaction opened %d connections; the cancelled one's was closed",
			opened)
	}
}

// PostgreSQL treats 0 as no limit, so a tiny limit becomes 1ms.
func TestATinyRequestLimitStillLimits(t *testing.T) {
	for limit, want := range map[time.Duration]string{
		time.Microsecond: "1ms", 0: "1ms", -time.Second: "1ms", 2 * time.Minute: "120000ms",
	} {
		if got := limitSetting(limit); got != want {
			t.Errorf("limitSetting(%v) = %q, want %q", limit, got, want)
		}
	}
}

// The transaction ends at its limit even if no single statement is slow.
func TestARequestTransactionEndsAtItsLimit(t *testing.T) {
	s := openTestStore(t)
	ctx := WithRequestLimits(context.Background(), 200*time.Millisecond)
	err := s.InWorkspace(ctx, newWorkspace(t, s), func(q *db.Queries) error {
		if _, err := q.ListSources(ctx); err != nil {
			return err
		}
		time.Sleep(500 * time.Millisecond)
		_, err := q.ListSources(ctx)
		return err
	})
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "25P04" {
		t.Errorf("a request transaction past its limit = %v, want a transaction timeout (25P04)",
			err)
	}
}

// The request's limit must replace a timer that is already running from the
// database's default.
func TestARequestLimitReplacesARunningTransactionTimer(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL transaction_timeout = '10s'"); err != nil {
		t.Fatal(err)
	}
	limited := WithRequestLimits(ctx, 200*time.Millisecond)
	if err := scope(limited, tx, newWorkspace(t, s)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	var one int
	err = tx.QueryRow(ctx, "SELECT 1").Scan(&one)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "25P04" {
		t.Errorf("after the request's limit = %v, want a transaction timeout (25P04)", err)
	}
}

// A PostgreSQL older than 17 is refused.
func TestOnlyPostgreSQL17OrLaterIsUsed(t *testing.T) {
	for version, ok := range map[int]bool{
		90624: false, 160004: false, 160099: false, 170000: true, 170012: true, 180006: true,
	} {
		err := versionError(version)
		if ok != (err == nil) {
			t.Errorf("server_version_num %d: error %v, want accepted %v", version, err, ok)
		}
		if err != nil && !strings.Contains(err.Error(), "PostgreSQL 17 or later") {
			t.Errorf("server_version_num %d: %v does not say what is needed", version, err)
		}
	}
}

func TestVersionNames(t *testing.T) {
	for version, want := range map[int]string{90624: "9.6.24", 160004: "16.4", 180006: "18.6"} {
		if got := versionName(version); got != want {
			t.Errorf("versionName(%d) = %q, want %q", version, got, want)
		}
	}
}
