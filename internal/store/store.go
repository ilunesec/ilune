// Package store is the control plane's PostgreSQL storage.
//
// The database keeps workspaces apart. Every table of Ilune's, except workspaces,
// has a forced row-level security policy. Apart from migrations, this package
// reaches their rows only in a transaction that sets the workspace, such as
// InWorkspace. Rows of other workspaces cannot be seen or written.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/ilunesec/ilune/internal/store/db"
)

//go:embed migrations/*.sql
var migrations embed.FS

// DefaultWorkspace is the only workspace in the first release.
const DefaultWorkspace = "default"

const (
	// rollbackTimeout limits a rollback. A rollback does not use the caller's
	// context, because pgx closes the connection if the context is cancelled.
	rollbackTimeout = 5 * time.Second
	// minConnectionWait is the shortest time a request waits for a connection. It
	// leaves time to open a new one on a busy host.
	minConnectionWait = time.Second
	// poolSize is the size of the connection pool. It is based on the work the
	// control plane does, not on the number of CPUs as in pgx's default. It
	// leaves room for all of these at once:
	//
	//	1   the scheduler's lock, on its own connection
	//	1   the scheduler's work, one transaction at a time
	//	4   uploads (internal/ingest, defaultUploadLimit), one transaction each
	//	10  API requests, including authentication, which have no limit
	//	16
	//
	// PostgreSQL allows 100 connections by default and keeps 3 for superusers.
	// That leaves room for Dex, which uses at most 5 by default, and for one
	// ilune-server import.
	poolSize = 16
)

// limitsKey is the context key for request limits.
type limitsKey struct{}

// WithRequestLimits marks ctx as a request. In a workspace transaction, each
// statement, including waits for locks, then ends after limit. The whole
// transaction ends after one and a half times limit. Without this, a request that
// is too late to answer could still hold one of the few connections. Other work,
// such as an upload, the scheduler or an import, uses the database's defaults.
func WithRequestLimits(ctx context.Context, limit time.Duration) context.Context {
	return context.WithValue(ctx, limitsKey{}, limit)
}

// ErrNoConnection means no connection was free in time, or a new one did not
// connect in time (see acquire). Nothing ran in the database.
var ErrNoConnection = errors.New("no database connection came free in time")

// RequestLimit returns the limit from WithRequestLimits.
func RequestLimit(ctx context.Context) (time.Duration, bool) {
	limit, ok := ctx.Value(limitsKey{}).(time.Duration)
	return limit, ok
}

// Store is a connection pool to the database.
type Store struct {
	pool *pgxpool.Pool
}

// Open connects to the database. It fails if PostgreSQL is too old, if the role
// can bypass row-level security, or if a newer Ilune migrated the schema. It does
// not change the schema. Use Migrate for that.
//
// Statements are unnamed, so PostgreSQL plans each execution with its parameters.
// The best plan for Ilune's queries depends on the values. After five runs, a
// named statement can switch to a generic plan that scans a whole workspace for
// each batch. Setting plan_cache_mode for the session would also replan every
// foreign-key check.
//
// The pool has up to poolSize connections, unless the URL sets pool_max_conns.
func Open(ctx context.Context, url string) (*Store, error) {
	connConfig, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, parseError()
	}
	// Only this parser shows whether the URL sets pool_max_conns.
	_, sized := connConfig.RuntimeParams["pool_max_conns"]
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, parseError()
	}
	if !sized {
		config.MaxConns = poolSize
	}
	config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("connect to the database: %w", err)
	}
	s := &Store{pool: pool}
	checks := []func(context.Context) error{s.checkVersion, s.checkRole, s.checkSchema}
	for _, check := range checks {
		if err := check(ctx); err != nil {
			pool.Close()
			return nil, err
		}
	}
	return s, nil
}

// minimumServerVersion is PostgreSQL 17.0, because request limits need
// transaction_timeout, which was added in that version. CI runs the tests on 17
// and 18, and Compose runs 18.
const minimumServerVersion = 170000

// checkVersion refuses an old PostgreSQL at start-up with a clear message,
// instead of failing on a later query.
func (s *Store) checkVersion(ctx context.Context) error {
	var version int
	if err := s.pool.QueryRow(ctx,
		`SELECT current_setting('server_version_num')::int`).Scan(&version); err != nil {
		return fmt.Errorf("check the PostgreSQL version: %w", err)
	}
	return versionError(version)
}

// versionError returns the error for a PostgreSQL version that is too old, or
// nil.
func versionError(version int) error {
	if version >= minimumServerVersion {
		return nil
	}
	return fmt.Errorf("the database runs PostgreSQL %s, and Ilune needs PostgreSQL 17 or "+
		"later: upgrade it, or use the one deploy/compose.yaml starts", versionName(version))
}

// versionName formats a server_version_num as PostgreSQL writes versions, such as
// 18.0 or 9.6.24.
func versionName(version int) string {
	if version >= 100000 {
		return fmt.Sprintf("%d.%d", version/10000, version%10000)
	}
	return fmt.Sprintf("%d.%d.%d", version/10000, version/100%100, version%100)
}

// undefinedTable is the PostgreSQL error code for a missing table.
const undefinedTable = "42P01"

// checkSchema refuses a database that a newer Ilune has migrated. This version's
// queries do not fit it, and Migrate only moves forward. Open calls it before any
// query of Ilune's tables, so every command refuses such a database. Migrate calls
// it again at the end. A database that was never migrated is version 0. A running
// control plane is not checked again.
func (s *Store) checkSchema(ctx context.Context) error {
	var applied int64
	err := s.pool.QueryRow(ctx,
		`SELECT coalesce(max(version_id), 0) FROM goose_db_version WHERE is_applied`,
	).Scan(&applied)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == undefinedTable {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the database schema version: %w", err)
	}
	known, err := highestMigration()
	if err != nil {
		return err
	}
	return schemaError(applied, known)
}

// schemaError returns the error if the database schema is newer than this version
// knows, or nil.
func schemaError(applied, known int64) error {
	if applied <= known {
		return nil
	}
	return fmt.Errorf("the database schema is at version %d, but this Ilune version knows "+
		"migrations only up to version %d, so a newer Ilune version migrated it; run that newer "+
		"version again, or restore the backup made before the upgrade, as "+
		"docs/operate/upgrade.md describes under \"Roll back an upgrade\"", applied, known)
}

// highestMigration returns the version of the newest migration in the binary.
func highestMigration() (int64, error) {
	entries, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return 0, fmt.Errorf("read embedded migrations: %w", err)
	}
	var highest int64
	for _, entry := range entries {
		version, err := goose.NumericComponent(entry.Name())
		if err != nil {
			return 0, fmt.Errorf("read embedded migration %s: %w", entry.Name(), err)
		}
		highest = max(highest, version)
	}
	return highest, nil
}

// parseError does not include any of pgx's error text, because it can quote parts
// of a password, and pgx does not mask them reliably. The URL could also be a
// file with another secret in it.
func parseError() error {
	return errors.New("parse the database URL: it could not be parsed as a PostgreSQL " +
		"connection string such as postgres://ilune@db.example.com:5432/ilune; check its host, " +
		"port, escapes and query parameters")
}

// AnalyzeInventory updates the planner's statistics. It runs outside a workspace
// transaction, so that its lock is held only while it runs.
func (s *Store) AnalyzeInventory(ctx context.Context) error {
	if err := db.New(s.pool).AnalyzeInventory(ctx); err != nil {
		return fmt.Errorf("update the inventory's statistics: %w", err)
	}
	return nil
}

// RecordsEstimate returns the number of rows in records, as estimated at the last
// analyse or vacuum. It returns false if neither has happened yet.
func (s *Store) RecordsEstimate(ctx context.Context) (int64, bool, error) {
	var rows float64
	err := s.pool.QueryRow(ctx,
		`SELECT reltuples FROM pg_class WHERE oid = 'records'::regclass`).Scan(&rows)
	if err != nil {
		return 0, false, fmt.Errorf("read the records table's row estimate: %w", err)
	}
	// -1 means the table was never analysed or vacuumed.
	if rows < 0 {
		return 0, false, nil
	}
	return int64(rows), true, nil
}

// checkRole refuses a role that ignores row-level security.
func (s *Store) checkRole(ctx context.Context) error {
	var role string
	var superuser, bypassRLS bool
	err := s.pool.QueryRow(ctx,
		`SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`,
	).Scan(&role, &superuser, &bypassRLS)
	if err != nil {
		return fmt.Errorf("check the database role: %w", err)
	}
	if superuser || bypassRLS {
		return fmt.Errorf(
			"the database role %q can bypass row-level security, so workspace isolation "+
				"would not hold; connect as a role without SUPERUSER and BYPASSRLS", role)
	}
	return nil
}

// Close closes all connections.
func (s *Store) Close() {
	s.pool.Close()
}

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// Migrate applies the migrations that have not been applied yet.
func (s *Store) Migrate(ctx context.Context) error {
	conn := stdlib.OpenDBFromPool(s.pool)
	defer closeQuietly(conn)
	files, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}
	// Both serve and import migrate at start-up. The session lock makes the
	// second one wait, so that a migration is not applied twice. It tries every
	// second for up to five minutes.
	locker, err := lock.NewPostgresSessionLocker(lock.WithLockTimeout(1, 300))
	if err != nil {
		return fmt.Errorf("create the migration lock: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, conn, files,
		goose.WithSessionLocker(locker))
	if err != nil {
		return fmt.Errorf("load migrations: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	// Check again, because a newer Ilune may have migrated while we waited for the
	// lock.
	return s.checkSchema(ctx)
}

func closeQuietly(conn *sql.DB) {
	// This does not close the shared pool, so there is nothing to report.
	_ = conn.Close()
}

// EnsureWorkspace returns the ID of the workspace with this name, and creates it
// if needed.
func (s *Store) EnsureWorkspace(ctx context.Context, name string) (uuid.UUID, error) {
	id, err := db.New(s.pool).EnsureWorkspace(ctx, name)
	if err != nil {
		return uuid.Nil, fmt.Errorf("ensure workspace %q: %w", name, err)
	}
	return id, nil
}

// InWorkspace runs fn in a transaction for one workspace, with the limits from
// WithRequestLimits if ctx has them. It commits only if fn returns nil and ctx is
// not cancelled. Otherwise it rolls back, also if fn panics.
func (s *Store) InWorkspace(
	ctx context.Context, workspace uuid.UUID, fn func(*db.Queries) error,
) error {
	return s.inTx(ctx, workspace, pgx.TxOptions{}, false,
		func(tx pgx.Tx) error { return fn(db.New(tx)) })
}

// InWorkspaceSnapshot is like InWorkspace, but read-only, and every query sees
// the same state of the database. Use it when several queries must agree, as for
// a report and its coverage.
func (s *Store) InWorkspaceSnapshot(
	ctx context.Context, workspace uuid.UUID, fn func(*db.Queries) error,
) error {
	options := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	return s.inTx(ctx, workspace, options, false,
		func(tx pgx.Tx) error { return fn(db.New(tx)) })
}

// inTx runs fn in a workspace transaction. includeDeleted also shows deleted
// sources, which a purge needs.
func (s *Store) inTx(
	ctx context.Context, workspace uuid.UUID, options pgx.TxOptions, includeDeleted bool,
	fn func(pgx.Tx) error,
) (err error) {
	if workspace == uuid.Nil {
		return errors.New("no workspace given; refusing to run a workspace query")
	}
	conn, err := s.acquire(ctx)
	if err != nil {
		return err
	}
	// Deferred first, so it runs after the rollback below.
	defer conn.Release()
	tx, err := conn.BeginTx(ctx, options)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	// Roll back on every path, also after a panic, or the connection is never
	// freed. After a commit this does nothing. The rollback does not use ctx,
	// because pgx closes the connection if the context is cancelled.
	defer func() {
		detached, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		err = errors.Join(err, rollback(detached, tx))
	}()
	if err := scopeWith(ctx, tx, workspace, includeDeleted); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	// Committing with a cancelled context would also close the connection.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("not committed, the caller has gone: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// acquire takes a connection from the pool. A request waits at most a quarter of
// its limit, but at least minConnectionWait, and then gets ErrNoConnection. Its
// transaction can still take one and a half times the limit, so a longer wait
// could miss the deadline for the answer. A full pool means the server is busy,
// so the caller should hear that soon. Other work waits as long as ctx allows.
func (s *Store) acquire(ctx context.Context) (*pgxpool.Conn, error) {
	limit, ok := RequestLimit(ctx)
	if !ok {
		conn, err := s.pool.Acquire(ctx)
		if err != nil {
			return nil, fmt.Errorf("acquire a database connection: %w", err)
		}
		return conn, nil
	}
	wait := max(limit/4, minConnectionWait)
	waitCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	conn, err := s.pool.Acquire(waitCtx)
	switch {
	case err == nil:
		return conn, nil
	case ctx.Err() == nil && errors.Is(waitCtx.Err(), context.DeadlineExceeded):
		return nil, fmt.Errorf("%w: waited %v", ErrNoConnection, wait)
	default:
		return nil, fmt.Errorf("acquire a database connection: %w", err)
	}
}

// scopeWith calls scope. With includeDeleted the transaction also sees deleted
// sources.
func scopeWith(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, includeDeleted bool) error {
	if err := scope(ctx, tx, workspace); err != nil || !includeDeleted {
		return err
	}
	if _, err := tx.Exec(ctx,
		`SELECT set_config('ilune.include_deleted_sources', 'on', true)`); err != nil {
		return fmt.Errorf("include deleted sources: %w", err)
	}
	return nil
}

// scope sets the workspace of the transaction and, for a request, its limits.
// They apply to this transaction only, so the connection returns to the pool with
// the database's defaults.
//
// A slow statement is cancelled (57014) and the connection is kept. The
// transaction limit is longer, so it ends only a transaction with many statements
// or pauses, and it ends the session too (25P04). PostgreSQL does not restart a
// running transaction timer, such as one from the database's default, so the
// timer is stopped before it is set.
func scope(ctx context.Context, tx pgx.Tx, workspace uuid.UUID) error {
	limit, ok := RequestLimit(ctx)
	if !ok {
		if _, err := tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`,
			workspace.String()); err != nil {
			return fmt.Errorf("set the workspace: %w", err)
		}
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true),
		set_config('statement_timeout', $2, true), set_config('transaction_timeout', '0', true)`,
		workspace.String(), limitSetting(limit)); err != nil {
		return fmt.Errorf("set the workspace and its statement limit: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('transaction_timeout', $1, true)`,
		limitSetting(limit*3/2)); err != nil {
		return fmt.Errorf("set the request's transaction limit: %w", err)
	}
	return nil
}

// limitSetting formats a limit in whole milliseconds, at least 1, because 0 means
// no limit.
func limitSetting(limit time.Duration) string {
	return strconv.FormatInt(max(limit.Milliseconds(), 1), 10) + "ms"
}

func rollback(ctx context.Context, tx pgx.Tx) error {
	if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		return fmt.Errorf("roll back: %w", err)
	}
	return nil
}
