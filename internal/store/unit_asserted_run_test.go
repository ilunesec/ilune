package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const unitAssertedRun = 37

// Before this migration, the last run of an instance was always one that asserted
// it.
func TestUnitAssertedRunMigration(t *testing.T) {
	ctx := context.Background()
	s, provider := storeBefore(t, unitAssertedRun)
	runs := map[uuid.UUID]uuid.UUID{}
	for _, name := range []string{"tenant-a", "tenant-b"} {
		workspace, run := newWorkspace(t, s), uuid.New()
		source := addSource(t, s, workspace, name, "azure")
		idInWorkspace(t, s, workspace, `INSERT INTO unit_status (workspace_id, source_id, unit,
				last_run, last_status) VALUES ($1, $2, 'secrets/billing-kv', $3, 'complete')
			RETURNING source_id`, workspace, source, run)
		runs[workspace] = run
	}
	if _, err := provider.UpTo(ctx, unitAssertedRun); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	for workspace, run := range runs {
		var asserted uuid.UUID
		err := s.inTx(ctx, workspace, pgx.TxOptions{}, false, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT asserted_run FROM unit_status`).Scan(&asserted)
		})
		if err != nil {
			t.Fatalf("read the instance of workspace %s: %v", workspace, err)
		}
		if asserted != run {
			t.Errorf("asserted run = %s, want the last run %s", asserted, run)
		}
	}
	if _, err := provider.DownTo(ctx, unitAssertedRun-1); err != nil {
		t.Fatalf("migrate down: %v", err)
	}
}
