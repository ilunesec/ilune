package store

import (
	"context"
	"fmt"
)

// DatabaseHealth describes the database for the health page.
type DatabaseHealth struct {
	SchemaVersion    int64
	SizeBytes        int64
	ConnectionsInUse int
	ConnectionsMax   int
}

// Health returns the schema version, the database size and the use of the pool. A
// request waits for a connection only as long as acquire allows.
func (s *Store) Health(ctx context.Context) (DatabaseHealth, error) {
	var health DatabaseHealth
	conn, err := s.acquire(ctx)
	if err != nil {
		return DatabaseHealth{}, fmt.Errorf("read database health: %w", err)
	}
	err = conn.QueryRow(ctx, `SELECT
		(SELECT coalesce(max(version_id), 0) FROM goose_db_version WHERE is_applied),
		pg_database_size(current_database())`).Scan(&health.SchemaVersion, &health.SizeBytes)
	// Release first, so that this connection is not counted as in use.
	conn.Release()
	if err != nil {
		return DatabaseHealth{}, fmt.Errorf("read database health: %w", err)
	}
	stat := s.pool.Stat()
	health.ConnectionsInUse = int(stat.AcquiredConns())
	health.ConnectionsMax = int(stat.MaxConns())
	return health, nil
}
