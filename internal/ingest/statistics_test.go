package ingest_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// requestLimit is the database time limit of an API request (server.WriteTimeout
// / 2).
const requestLimit = time.Minute

// newFreshHarness uses new tables in a separate schema, so that other tests do
// not affect the statistics.
func newFreshHarness(tb testing.TB) *harness {
	tb.Helper()
	base := testDatabaseURL(tb)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		tb.Fatalf("connect: %v", err)
	}
	schema := "ingest_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		tb.Fatalf("create schema: %v", err)
	}
	tb.Cleanup(func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			tb.Errorf("drop schema %s: %v", schema, err)
		}
		if err := conn.Close(ctx); err != nil {
			tb.Errorf("close: %v", err)
		}
	})
	parsed, err := url.Parse(base)
	if err != nil {
		tb.Fatalf("parse ILUNE_TEST_DATABASE_URL: %v", err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	return newHarnessAt(tb, parsed.String())
}

type countedStatistics struct {
	store       *store.Store
	estimateErr error
	analyzeErr  error
	// rows, if set, is returned as the size of the table.
	rows    int64
	updates int
	// counted holds the size of the table as each update left it.
	counted []int64
}

func (c *countedStatistics) RecordsEstimate(ctx context.Context) (int64, bool, error) {
	if c.estimateErr != nil {
		// This large size would make any run look small. A failed read must not
		// use it.
		return 1_000_000_000, true, c.estimateErr
	}
	if c.rows != 0 {
		return c.rows, true, nil
	}
	return c.store.RecordsEstimate(ctx)
}

func (c *countedStatistics) AnalyzeInventory(ctx context.Context) error {
	c.updates++
	if c.analyzeErr != nil {
		return c.analyzeErr
	}
	if err := c.store.AnalyzeInventory(ctx); err != nil {
		return err
	}
	rows, _, err := c.store.RecordsEstimate(ctx)
	c.counted = append(c.counted, rows)
	return err
}

func (h *harness) countStatistics() *countedStatistics {
	counted := &countedStatistics{store: h.store}
	h.service.SetStatistics(counted)
	return counted
}

func (h *harness) logTo(out *bytes.Buffer) {
	h.service.Logger = slog.New(slog.NewJSONHandler(out, nil))
}

func renamedApps(n, renamed int) []record.Line {
	lines := apps(n)
	for i := range renamed {
		lines[i] = app(i, fmt.Sprintf("renamed-%d", i))
	}
	return lines
}

// The statistics are updated if they were never gathered, on a source's first
// records, or if a tenth of the records changed. A small change to a large
// inventory leaves them.
func TestStatisticsFollowTheShareOfRecordsChanged(t *testing.T) {
	h := newFreshHarness(t)
	counted := h.countStatistics()
	runs := []struct {
		name    string
		records []record.Line
		event   string
		count   int
		update  bool
	}{
		{"a source's first run, which records no events", apps(1000), "", 0, true},
		{"one change in 1,000", renamedApps(1000, 1), ingest.EventChanged, 1, false},
		{"150 new records in 1,000", renamedApps(1150, 1), ingest.EventAppeared, 150, true},
		{"150 changes in 1,150", renamedApps(1150, 150), ingest.EventChanged, 149, true},
		{"150 absent in 1,150", renamedApps(1000, 150), ingest.EventAbsent, 150, true},
		{"150 seen again in 1,150", renamedApps(1150, 150), ingest.EventReappeared, 150, true},
	}
	want := 0
	for _, run := range runs {
		result := h.mustUpload(scan{records: run.records, coverage: complete()})
		if run.event != "" && result.Events[run.event] != run.count {
			t.Fatalf("%s: %s events = %d, want %d", run.name, run.event,
				result.Events[run.event], run.count)
		}
		if run.update {
			want++
		}
		if counted.updates != want {
			t.Fatalf("%s: updates = %d, want %d", run.name, counted.updates, want)
		}
	}
	h.source = "tenant-two"
	h.mustUpload(scan{records: apps(5), coverage: complete(), tenant: "tenant-2"})
	if counted.updates != want+1 {
		t.Fatalf("updates after a new source's first 5 records = %d, want %d",
			counted.updates, want+1)
	}
}

func TestFailedStatisticsUpdateLeavesTheRun(t *testing.T) {
	h := newFreshHarness(t)
	counted := h.countStatistics()
	counted.analyzeErr = errors.New("analyse refused")
	var logs bytes.Buffer
	h.logTo(&logs)
	// Two batches, so that the update after the first batch fails too.
	result := h.mustUpload(scan{records: apps(1500), coverage: complete()})
	if counted.updates != 2 {
		t.Fatalf("updates = %d, want 2", counted.updates)
	}
	if result.Outcome != record.OutcomeComplete || h.runState(result.Run) != "complete" {
		t.Fatalf("outcome %s, state %s, want complete", result.Outcome, h.runState(result.Run))
	}
	if !strings.Contains(logs.String(), "analyse refused") {
		t.Fatalf("the failure is not logged: %s", logs.String())
	}
}

// The first batch of new records updates statistics that are missing or far too
// old, so that the later batches are not planned for an empty table. The rows of
// that batch are already counted.
func TestStatisticsAreUpdatedAfterTheFirstBatch(t *testing.T) {
	h := newFreshHarness(t)
	counted := h.countStatistics()
	h.mustUpload(scan{records: apps(1500), coverage: complete()})
	if want := []int64{1000, 1500}; !slices.Equal(counted.counted, want) {
		t.Fatalf("a first upload: rows counted by each update = %v, want %v",
			counted.counted, want)
	}
	h.mustUpload(scan{records: apps(1500), coverage: complete()})
	if counted.updates != 2 {
		t.Fatalf("the same records again: updates = %d, want 2", counted.updates)
	}
	h.source = "tenant-two"
	h.mustUpload(scan{records: apps(1500), coverage: complete(), tenant: "tenant-2"})
	if want := []int64{1000, 1500, 2500, 3000}; !slices.Equal(counted.counted, want) {
		t.Fatalf("a second source in a small inventory: rows counted = %v, want %v",
			counted.counted, want)
	}
	// One batch is a small share of a large inventory, so only the end of the run
	// updates the statistics.
	counted.rows = 1_000_000
	h.source = "tenant-three"
	h.mustUpload(scan{records: apps(1500), coverage: complete(), tenant: "tenant-3"})
	if counted.updates != 5 {
		t.Fatalf("a new source in a large inventory: updates = %d, want 5", counted.updates)
	}
}

// If the table size is unknown, the run updates the statistics.
func TestUnknownSizeUpdatesStatistics(t *testing.T) {
	h := newFreshHarness(t)
	counted := h.countStatistics()
	h.mustUpload(scan{records: apps(1000), coverage: complete()})
	counted.estimateErr = errors.New("size unreadable")
	var logs bytes.Buffer
	h.logTo(&logs)
	renamed := apps(1000)
	renamed[0] = app(0, "renamed")
	result := h.mustUpload(scan{records: renamed, coverage: complete()})
	if counted.updates != 2 {
		t.Fatalf("updates = %d, want 2", counted.updates)
	}
	if h.runState(result.Run) != "complete" {
		t.Fatalf("state %s, want complete", h.runState(result.Run))
	}
	if !strings.Contains(logs.String(), "size unreadable") {
		t.Fatalf("the failure is not logged: %s", logs.String())
	}
}

// entryMetadata adds secret entries and their grants to the apps unit.
func entryMetadata(id string) (sdk.Metadata, bool) {
	meta := testMetadata()
	meta.Units[0].Produces = append(meta.Units[0].Produces, record.TypeSecretEntry)
	meta.Units[0].Relationships = append(meta.Units[0].Relationships, record.RelHasPermission)
	return meta, id == meta.ID
}

// wideEntry returns an entry with n access scopes and one grant on each.
func wideEntry(n int) ([]record.Line, []string) {
	scopes := make([]string, n)
	lines := make([]record.Line, 0, n+1)
	for i := range n {
		scopes[i] = fmt.Sprintf("fake:scope-%04d", i)
		lines = append(lines, record.Relationship{
			Type: record.TypeRelationship, Key: fmt.Sprintf("fake:grant-%d", i), Unit: unitApps,
			Rel: record.RelHasPermission, From: record.Ref{Key: fmt.Sprintf("fake:%d", i)},
			To:     record.Ref{Key: scopes[i], RefKind: record.RefResource},
			Access: []record.EntryClass{record.ClassSecret},
		})
	}
	return append(lines, record.SecretEntry{
		Type: record.TypeSecretEntry, Key: "fake:wide", Unit: unitApps, Kind: "fake.entry",
		Class: record.ClassSecret, Store: record.Ref{Key: "fake:store", RefKind: record.RefResource},
		DisplayName: "wide", Expiry: "2027-01-01T00:00:00Z", State: record.CredentialActive,
		AccessScopes: scopes,
	}), scopes
}

// Old statistics once made this lookup take minutes, after a run added many
// records that the statistics had not seen. The test uses a separate workspace,
// where this is worst. With one workspace, old statistics still make the lookup
// 10 to 30 times slower at 2,000 grants.
func TestEntryAccessAfterARunTheStatisticsHaveNotSeen(t *testing.T) {
	const grants = 4000
	h := newFreshHarness(t)
	h.service.Metadata = entryMetadata
	lines, scopes := wideEntry(grants)
	h.mustUpload(scan{records: lines, coverage: complete()})
	// Gather statistics now, so that they know only the first workspace.
	if err := h.store.AnalyzeInventory(context.Background()); err != nil {
		t.Fatalf("update the statistics: %v", err)
	}
	workspace, err := h.store.EnsureWorkspace(context.Background(), "test-"+uuid.NewString())
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	h.workspace = workspace
	h.mustUpload(scan{records: lines, coverage: complete()})
	ctx := store.WithRequestLimits(context.Background(), requestLimit)
	var rows []db.EntryAccessGrantsRow
	started := time.Now()
	err = h.store.InWorkspace(ctx, h.workspace, func(q *db.Queries) error {
		var err error
		rows, err = q.EntryAccessGrants(ctx, db.EntryAccessGrantsParams{
			Scopes: scopes, Class: string(record.ClassSecret),
		})
		return err
	})
	if err != nil {
		t.Fatalf("look up the entry's grants after %v: %v", time.Since(started), err)
	}
	if len(rows) != grants {
		t.Fatalf("grants = %d, want %d", len(rows), grants)
	}
}
