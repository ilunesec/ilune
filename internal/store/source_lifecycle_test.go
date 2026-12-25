package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func countUnitStatus(t *testing.T, s *Store, workspace uuid.UUID, includeDeleted bool) int {
	t.Helper()
	var n int
	err := s.inTx(context.Background(), workspace, pgx.TxOptions{}, includeDeleted,
		func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT count(*) FROM unit_status`).Scan(&n)
		})
	if err != nil {
		t.Fatalf("count unit_status: %v", err)
	}
	return n
}

func addUnitStatus(s *Store, workspace, source uuid.UUID, unit string) error {
	return s.inTx(context.Background(), workspace, pgx.TxOptions{}, false, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO unit_status
			(workspace_id, source_id, unit, last_run, last_status)
			VALUES ($1, $2, $3, gen_random_uuid(), 'complete')`, workspace, source, unit)
		return err
	})
}

func idInWorkspace(t *testing.T, s *Store, workspace uuid.UUID, sql string, args ...any) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := s.inTx(context.Background(), workspace, pgx.TxOptions{}, false, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), sql, args...).Scan(&id)
	})
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return id
}

// A deleted source's rows are hidden from every query, and nothing can be added
// to it. Only a transaction like the purge's can see them.
func TestDeletedSourceRowsAreHidden(t *testing.T) {
	s := openTestStore(t)
	workspace := newWorkspace(t, s)
	ids := map[string]uuid.UUID{}
	for i, name := range []string{"kept", "gone"} {
		id := idInWorkspace(t, s, workspace, `INSERT INTO sources
			(workspace_id, name, integration, config) VALUES ($1, $2, 'entra', $3) RETURNING id`,
			workspace, name, []byte(`{"tenant_id":"tenant-`+string(rune('a'+i))+`"}`))
		ids[name] = id
		if err := addUnitStatus(s, workspace, id, "apps/tenant"); err != nil {
			t.Fatalf("add %s's unit status: %v", name, err)
		}
	}
	idInWorkspace(t, s, workspace,
		`UPDATE sources SET deleted_at = now() WHERE id = $1 RETURNING id`, ids["gone"])

	if n := countUnitStatus(t, s, workspace, false); n != 1 {
		t.Errorf("visible unit statuses = %d, want 1: the deleted source's is hidden", n)
	}
	if n := countUnitStatus(t, s, workspace, true); n != 2 {
		t.Errorf("unit statuses with the policy lifted = %d, want 2", n)
	}
	if err := addUnitStatus(s, workspace, ids["gone"], "activity/tenant"); err == nil {
		t.Error("a row was added to a deleted source")
	}
	if err := addUnitStatus(s, workspace, ids["kept"], "activity/tenant"); err != nil {
		t.Errorf("a row of a kept source was refused: %v", err)
	}
}
