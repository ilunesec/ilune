package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// SchedulerLockKey is the advisory lock of the scheduler. Only the instance that
// holds it requests the scheduled scans. goose uses another lock for migrations.
const SchedulerLockKey int64 = 0x696c756e_65776b31 // "ilunewk1"

// ErrLockHeld means another session holds the lock.
var ErrLockHeld = errors.New("another session holds the lock")

// Lock is an advisory lock that is held on its own connection. The lock ends if
// the session of that connection ends.
type Lock struct {
	conn *pgxpool.Conn
	key  int64
}

// TryLock takes the lock, or returns ErrLockHeld if another session holds it.
func (s *Store) TryLock(ctx context.Context, key int64) (*Lock, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire a connection for lock %d: %w", key, err)
	}
	var held bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&held); err != nil {
		conn.Release()
		return nil, fmt.Errorf("take lock %d: %w", key, err)
	}
	if !held {
		conn.Release()
		return nil, ErrLockHeld
	}
	return &Lock{conn: conn, key: key}, nil
}

// Check returns an error if the lock is no longer held, for example because its
// session ended.
func (l *Lock) Check(ctx context.Context) error {
	var held bool
	err := l.conn.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted
		   AND pid = pg_backend_pid() AND objsubid = 1
		   AND classid = ($1::bigint >> 32)::oid AND objid = ($1::bigint & 4294967295)::oid)`,
		l.key).Scan(&held)
	if err != nil {
		return fmt.Errorf("check lock %d: %w", l.key, err)
	}
	if !held {
		return errors.New("lock is no longer held")
	}
	return nil
}

// Release unlocks and returns the connection. If unlocking fails, it closes the
// connection, which also ends the lock.
func (l *Lock) Release(ctx context.Context) error {
	_, err := l.conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", l.key)
	if err != nil {
		err = errors.Join(fmt.Errorf("release lock %d: %w", l.key, err), l.conn.Conn().Close(ctx))
	}
	l.conn.Release()
	return err
}
