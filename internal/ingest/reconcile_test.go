package ingest_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
)

// seedPresent adds n present records, as if the earlier run had stored them.
// Uploading that many would take minutes.
func (h *harness) seedPresent(run ingest.Result, n int) {
	h.t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		h.t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		h.t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	statements := []string{
		`SELECT set_config('ilune.workspace_id', $1::text, true)`,
		`INSERT INTO objects (workspace_id, key)
		 SELECT $1, 'fake:seed-' || i FROM generate_series(1, $2::int) AS i`,
		`INSERT INTO records (workspace_id, source_id, record_type, key, unit, kind, presence,
		                      content, content_hash, version, first_seen_run, last_seen_run,
		                      last_seen_sequence, last_seen_at)
		 SELECT $1, c.id, 'identity', 'fake:seed-' || i, $3, 'fake.app', 'present', '{}',
		        '\x00', 1, $4, $4, r.sequence, now()
		 FROM generate_series(1, $2::int) AS i, sources c, scan_runs r
		 WHERE c.name = $5 AND r.id = $4`,
	}
	args := [][]any{
		{h.workspace},
		{h.workspace, n},
		{h.workspace, n, string(unitApps), run.Run, h.source},
	}
	for i, statement := range statements {
		if _, err := tx.Exec(ctx, statement, args[i]...); err != nil {
			h.t.Fatalf("seed statement %d: %v", i+1, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		h.t.Fatalf("commit the seed: %v", err)
	}
}

func TestReconcilesALargeUnit(t *testing.T) {
	if testing.Short() {
		t.Skip("reconciles 100,000 records")
	}
	const seeded = 100_000
	h := newHarness(t)
	first := h.mustUpload(scan{records: apps(1), coverage: complete()})
	h.seedPresent(first, seeded)

	started := time.Now()
	result, err := h.upload(scan{coverage: complete()}, true)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	t.Logf("an empty scan of %d records took %s", seeded+1, time.Since(started))
	if got := unitResult(result, unitApps); got.Reconciliation != ingest.ReconciliationApplied ||
		got.Absent != seeded+1 {
		t.Errorf("apps = %+v, want applied with %d absent", got, seeded+1)
	}
	if got := result.Events[ingest.EventAbsent]; got != seeded+1 {
		t.Errorf("%d absent events, want %d", got, seeded+1)
	}
	if presence, _ := h.stored(record.TypeIdentity, "fake:seed-50000"); presence != "absent" {
		t.Errorf("a seeded record is %s, want absent", presence)
	}
}

func BenchmarkUpload(b *testing.B) {
	renamed := make([]record.Line, 10_000)
	for i := range renamed {
		renamed[i] = app(i, fmt.Sprintf("renamed-%d", i))
	}
	for b.Loop() {
		b.StopTimer()
		h := newHarness(b)
		b.StartTimer()
		h.mustUpload(scan{records: apps(10_000), coverage: complete()})
		h.mustUpload(scan{records: renamed, coverage: complete()})
	}
}
