package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/store/db"
)

// purgeStep deletes up to $2 rows of source $1. If keys is true, it also returns
// the keys of the deleted records, so that unused objects can be removed.
type purgeStep struct {
	name, sql string
	keys      bool
}

// purgeSteps delete the rows of a source. Child tables come first, so that no
// foreign key breaks.
var purgeSteps = []purgeStep{
	{"ingestion batches", `DELETE FROM ingestion_batches WHERE ctid = ANY(ARRAY(
		SELECT b.ctid FROM ingestion_batches b
		JOIN job_attempts a ON a.workspace_id = b.workspace_id AND a.id = b.attempt_id
		JOIN scan_runs r ON r.workspace_id = a.workspace_id AND r.id = a.run_id
		WHERE r.source_id = $1 LIMIT $2))`, false},
	{"job attempts", `DELETE FROM job_attempts WHERE ctid = ANY(ARRAY(
		SELECT a.ctid FROM job_attempts a
		JOIN scan_runs r ON r.workspace_id = a.workspace_id AND r.id = a.run_id
		WHERE r.source_id = $1 LIMIT $2))`, false},
	{"run warnings", `DELETE FROM run_warnings WHERE ctid = ANY(ARRAY(
		SELECT w.ctid FROM run_warnings w
		JOIN scan_runs r ON r.workspace_id = w.workspace_id AND r.id = w.run_id
		WHERE r.source_id = $1 LIMIT $2))`, false},
	{"record versions", bySource("record_versions"), false},
	{"change events", bySource("change_events"), false},
	{"finding sources", bySource("finding_sources"), false},
	// A finding that another source still reports is kept and moved to that
	// source. Deleting it would also delete the evidence of that source.
	// RepointFindingsAwayFrom in queries/findings.sql does the same, so keep the
	// two alike.
	{"findings shown with the source", `UPDATE findings f SET (source_id, unit) = (
		SELECT s.source_id, s.unit FROM finding_sources s
		WHERE s.workspace_id = f.workspace_id AND s.finding_id = f.id
		  AND s.source_id NOT IN (SELECT id FROM sources WHERE deleted_at IS NOT NULL)
		ORDER BY s.last_seen DESC, s.source_id LIMIT 1)
		WHERE f.ctid = ANY(ARRAY(
			SELECT g.ctid FROM findings g WHERE g.source_id = $1
			  AND EXISTS (SELECT 1 FROM finding_sources s
			              WHERE s.workspace_id = g.workspace_id AND s.finding_id = g.id
			                AND s.source_id NOT IN (
			                    SELECT id FROM sources WHERE deleted_at IS NOT NULL))
			LIMIT $2))`, false},
	{"findings", bySource("findings"), false},
	{"unit status", bySource("unit_status"), false},
	{"identity attention", bySource("identity_attention"), false},
	{"daily counts", bySource("daily_counts"), false},
	{"records", `DELETE FROM records WHERE ctid = ANY(ARRAY(
		SELECT ctid FROM records WHERE source_id = $1 LIMIT $2))
		RETURNING key`, true},
	{"scanner sources", bySource("scanner_sources"), false},
	{"scan runs", bySource("scan_runs"), false},
	{"scan requests", bySource("scan_requests"), false},
}

func bySource(table string) string {
	return fmt.Sprintf(`DELETE FROM %[1]s WHERE ctid = ANY(ARRAY(
		SELECT ctid FROM %[1]s WHERE source_id = $1 LIMIT $2))`, table)
}

// ErrNotPurgeable means the source is not deleted, or no purge was requested for
// it.
var ErrNotPurgeable = errors.New("the source is not deleted with a purge requested")

// orphans finds the objects for these keys that no record uses and no finding
// points at. They are removed together with the owners that people assigned to
// them.
const (
	orphans = `SELECT o.id FROM objects o
		WHERE o.key = ANY($1::text[])
		  AND NOT EXISTS (SELECT 1 FROM records r
		                  WHERE r.workspace_id = o.workspace_id AND r.key = o.key)
		  AND NOT EXISTS (SELECT 1 FROM findings f
		                  WHERE f.workspace_id = o.workspace_id AND f.object_id = o.id)`
	orphanOwners  = `DELETE FROM manual_owners WHERE object_id = ANY($1::uuid[])`
	orphanObjects = `DELETE FROM objects WHERE id = ANY($1::uuid[])`
)

// PurgeBatch deletes up to batch rows of a source in one transaction. The source
// must be deleted and have a purge requested. The transaction can see deleted
// sources. Child tables are emptied first. When no rows are left, it deletes the
// source, calls finish in the same transaction to write the audit log, and
// returns true.
func (s *Store) PurgeBatch(
	ctx context.Context, workspace, source uuid.UUID, batch int,
	finish func(*db.Queries) error,
) (bool, error) {
	done := false
	err := s.inTx(ctx, workspace, pgx.TxOptions{}, true, func(tx pgx.Tx) error {
		// Check that the source is still deleted with a purge requested. The lock
		// keeps it that way until the commit.
		tag, err := tx.Exec(ctx, `SELECT 1 FROM sources
			WHERE id = $1 AND deleted_at IS NOT NULL AND purge_requested_at IS NOT NULL
			FOR UPDATE`, source)
		if err != nil {
			return fmt.Errorf("lock source %s: %w", source, err)
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: %s", ErrNotPurgeable, source)
		}
		// Lock the findings, so that moving them does not clash with an
		// evaluation or a delete.
		if err := db.New(tx).LockFindings(ctx); err != nil {
			return fmt.Errorf("lock the findings: %w", err)
		}
		removed, err := purgeOnce(ctx, tx, source, batch)
		if err != nil || removed {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sources WHERE id = $1`, source); err != nil {
			return fmt.Errorf("delete source %s: %w", source, err)
		}
		done = true
		return finish(db.New(tx))
	})
	return done, err
}

// purgeOnce deletes one batch from the first step that has rows. It reports
// whether it deleted any.
func purgeOnce(ctx context.Context, tx pgx.Tx, source uuid.UUID, batch int) (bool, error) {
	for _, step := range purgeSteps {
		if step.keys {
			removed, err := purgeRecords(ctx, tx, step.sql, source, batch)
			if err != nil || removed {
				return removed, err
			}
			continue
		}
		tag, err := tx.Exec(ctx, step.sql, source, batch)
		if err != nil {
			return false, fmt.Errorf("purge %s of source %s: %w", step.name, source, err)
		}
		if tag.RowsAffected() > 0 {
			return true, nil
		}
	}
	return false, nil
}

// purgeRecords deletes a batch of records and then the objects and owners that
// are no longer used. These are separate statements, because within one statement
// the deleted rows are still visible.
func purgeRecords(
	ctx context.Context, tx pgx.Tx, sql string, source uuid.UUID, batch int,
) (bool, error) {
	rows, err := tx.Query(ctx, sql, source, batch)
	if err != nil {
		return false, fmt.Errorf("purge records of source %s: %w", source, err)
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, fmt.Errorf("purge records of source %s: %w", source, err)
	}
	if len(keys) == 0 {
		return false, nil
	}
	rows, err = tx.Query(ctx, orphans, keys)
	if err != nil {
		return false, fmt.Errorf("find the objects of purged records of source %s: %w", source, err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return false, fmt.Errorf("find the objects of purged records of source %s: %w", source, err)
	}
	for _, statement := range []string{orphanOwners, orphanObjects} {
		if _, err := tx.Exec(ctx, statement, ids); err != nil {
			return false, fmt.Errorf("remove objects of purged records of source %s: %w",
				source, err)
		}
	}
	return true, nil
}
