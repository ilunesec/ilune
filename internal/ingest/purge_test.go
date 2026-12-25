package ingest_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

func (h *harness) sourceID(name string) uuid.UUID {
	h.t.Helper()
	var id uuid.UUID
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id FROM sources WHERE name = $1`, name).Scan(&id)
	})
	return id
}

// countBySource counts the rows of a source in every table with a source_id,
// including hidden rows. It reads the table list from the database, so new tables
// are checked too.
func (h *harness) countBySource(source uuid.UUID) map[string]int {
	h.t.Helper()
	counts := map[string]int{}
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`SELECT set_config('ilune.include_deleted_sources', 'on', true)`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT table_name FROM information_schema.columns
			WHERE column_name = 'source_id' AND table_schema = current_schema()
			  AND table_name IN (SELECT table_name FROM information_schema.tables
			                     WHERE table_type = 'BASE TABLE')`)
		if err != nil {
			return err
		}
		tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, table := range tables {
			var n int
			sql := fmt.Sprintf(`SELECT count(*) FROM %s WHERE source_id = $1`,
				pgx.Identifier{table}.Sanitize())
			if err := tx.QueryRow(ctx, sql, source).Scan(&n); err != nil {
				return err
			}
			counts[table] = n
		}
		return nil
	})
	return counts
}

func (h *harness) giveOwner(key string) {
	h.t.Helper()
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO manual_owners
			(workspace_id, object_id, owner_key, display_name, contact, assigned_by, assigned_at)
			SELECT workspace_id, id, 'entra-object:t/owner', 'Owner', '', 'test', now()
			FROM objects WHERE key = $1`, key)
		return err
	})
}

func (h *harness) exists(sql string, args ...any) bool {
	h.t.Helper()
	var found bool
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (`+sql+`)`, args...).Scan(&found)
	})
	return found
}

// A purge removes all rows of the source and the objects that no other source
// uses. The other source keeps everything.
func TestPurgeRemovesEverythingOfTheSource(t *testing.T) {
	h := newHarness(t)
	h.source = "kept"
	h.mustUpload(withRecords(scan{coverage: complete(), tenant: "tenant-two"}, apps(2)...))
	kept := h.sourceID("kept")

	// The purged source uploads last, so the shared findings are shown with it.
	// The purge must keep the other source's evidence.
	h.source = "purged"
	h.mustUpload(withRecords(scan{coverage: complete()}, apps(3)...))
	renamed := withRecords(scan{coverage: complete()}, app(0, "renamed"), app(1, "app-1"),
		app(2, "app-2"))
	h.mustUpload(renamed)
	purged := h.sourceID("purged")
	keptBefore := h.countBySource(kept)
	if keptBefore["finding_sources"] == 0 {
		t.Fatal("the kept source has no findings, so the shared-finding case is not tested")
	}

	h.giveOwner("fake:2")
	h.giveOwner("fake:0")
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE sources SET deleted_at = now(), deleted_by = 'test',
			purge_requested_at = now(), purge_requested_by = 'test' WHERE id = $1`, purged)
		return err
	})

	calls, finished := 0, false
	for !finished {
		calls++
		if calls > 500 {
			t.Fatal("the purge did not finish in 500 batches")
		}
		done, err := h.store.PurgeBatch(context.Background(), h.workspace, purged, 1,
			func(*db.Queries) error { finished = true; return nil })
		if err != nil {
			t.Fatalf("purge batch %d: %v", calls, err)
		}
		if done != finished {
			t.Fatalf("batch %d reported done=%v, but finish ran=%v", calls, done, finished)
		}
	}
	if calls < 10 {
		t.Errorf("the purge took %d batches of one row, want many: it must work in batches", calls)
	}

	for table, n := range h.countBySource(purged) {
		if n != 0 {
			t.Errorf("%s still has %d rows of the purged source", table, n)
		}
	}
	keptAfter := h.countBySource(kept)
	for table, n := range keptAfter {
		if table != "findings" && n != keptBefore[table] {
			t.Errorf("%s has %d rows of the kept source, had %d", table, n, keptBefore[table])
		}
	}
	if keptAfter["findings"] != keptBefore["finding_sources"] {
		t.Errorf("%d findings are shown with the kept source, want the %d it reports",
			keptAfter["findings"], keptBefore["finding_sources"])
	}
	if h.exists(`SELECT 1 FROM sources WHERE id = $1`, purged) {
		t.Error("the purged source still exists")
	}
	if h.exists(`SELECT 1 FROM objects WHERE key = 'fake:2'`) {
		t.Error("fake:2, used by no other source, kept its object")
	}
	if h.exists(`SELECT 1 FROM manual_owners mo JOIN objects o ON o.id = mo.object_id
		WHERE o.key = 'fake:2'`) {
		t.Error("fake:2 kept its hand-given owner")
	}
	if !h.exists(`SELECT 1 FROM manual_owners mo JOIN objects o ON o.id = mo.object_id
		WHERE o.key = 'fake:0'`) {
		t.Error("fake:0, which the kept source still has, lost its owner")
	}
	if !h.exists(`SELECT 1 FROM records WHERE key = 'fake:0' AND record_type = $1`,
		string(record.TypeIdentity)) {
		t.Error("the kept source lost its record of fake:0")
	}
}

// The source can be deleted, and its name used again, while an upload is on the
// way. The upload must be refused.
func TestUploadToAReusedNameIsRefused(t *testing.T) {
	h := newHarness(t)
	h.source = "named"
	h.mustUpload(withRecords(scan{coverage: complete()}, apps(1)...))
	cases := map[string]string{"named": "its name reused", "never-created": "was deleted"}
	for name, want := range cases {
		_, err := h.service.Upload(context.Background(), ingest.Upload{
			Workspace: h.workspace, Source: name, SourceID: uuid.New(), Actor: "test",
			Stream: bytes.NewReader(h.file(withRecords(scan{coverage: complete()}, apps(1)...))),
		})
		if !errors.Is(err, ingest.ErrRefused) || !strings.Contains(err.Error(), want) {
			t.Errorf("upload to %s = %v, want refused: %s", name, err, want)
		}
	}
	if h.exists(`SELECT 1 FROM sources WHERE name = 'never-created'`) {
		t.Error("an upload for a known source ID created a source by name")
	}
}

func TestPurgeOfALiveSourceRemovesNothing(t *testing.T) {
	h := newHarness(t)
	h.source = "live"
	h.mustUpload(withRecords(scan{coverage: complete()}, apps(2)...))
	live := h.sourceID("live")
	before := h.countBySource(live)
	_, err := h.store.PurgeBatch(context.Background(), h.workspace, live, 1,
		func(*db.Queries) error { return nil })
	if !errors.Is(err, store.ErrNotPurgeable) {
		t.Errorf("purge of a live source = %v, want ErrNotPurgeable", err)
	}
	if after := h.countBySource(live); !maps.Equal(after, before) {
		t.Errorf("rows after the refused purge = %v, want %v", after, before)
	}
}

// A source can be disabled after an upload found it. The upload must still be
// refused, because the source is checked again under its lock.
func TestDisableDuringAnUploadRefusesIt(t *testing.T) {
	h := newHarness(t)
	h.source = "raced"
	h.mustUpload(withRecords(scan{coverage: complete()}, apps(1)...))
	source := h.sourceID("raced")
	file := h.file(withRecords(scan{coverage: complete()}, apps(2)...))

	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`,
		h.workspace.String()); err != nil {
		t.Fatalf("scope: %v", err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM sources WHERE id = $1 FOR UPDATE`, source); err != nil {
		t.Fatalf("lock the source: %v", err)
	}

	// Stop a blocked upload when the test ends.
	uploadCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := h.service.Upload(uploadCtx, ingest.Upload{
			Workspace: h.workspace, Source: "raced", Actor: "test", Stream: bytes.NewReader(file),
		})
		result <- err
	}()
	// Wait until the upload is blocked on the source's lock, which means it has
	// found the source enabled. pg_locks is read live, but pg_stat_activity would
	// not change within tx.
	deadline := time.Now().Add(10 * time.Second)
	for waiting := false; !waiting; {
		select {
		case err := <-result:
			t.Fatalf("the upload ended before it waited for the source's lock: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the upload never waited for the source's lock")
		}
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks
			WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting)
		if err != nil {
			t.Fatalf("read the waiting locks: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := tx.Exec(ctx, `UPDATE sources SET enabled = false WHERE id = $1`, source); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit the disable: %v", err)
	}
	if err := <-result; !errors.Is(err, ingest.ErrSourceDisabled) {
		t.Errorf("upload raced by a disable = %v, want ErrSourceDisabled", err)
	}
}
