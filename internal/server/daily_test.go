package server_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
)

// dailyRows reads GET /identities/daily-counts as day → row.
func dailyRows(t *testing.T, f *inventoryFixture, days int) map[string]map[string]any {
	t.Helper()
	path := fmt.Sprintf("/api/v1/identities/daily-counts?days=%d", days)
	res := f.expect(http.StatusOK, http.MethodGet, path, aliceToken, nil)
	rows := map[string]map[string]any{}
	for _, item := range res.list {
		row, _ := item.(map[string]any)
		rows[row["day"].(string)] = row
	}
	return rows
}

func utcDay(offset int) string {
	return time.Now().UTC().AddDate(0, 0, offset).Format(time.DateOnly)
}

// After an evaluation, today's row holds the source's counts.
func TestDailyCountsRecordToday(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	rows := dailyRows(t, f, 7)
	if len(rows) != 1 {
		t.Fatalf("rows = %v, want today's only", rows)
	}
	today := rows[utcDay(0)]
	for field, want := range map[string]any{
		"identities": float64(5), "high": float64(2), "medium": float64(2), "low": float64(0),
		"privileged": float64(0), "agents": float64(0), "external": float64(0),
		"backfilled": false, "source_id": f.source,
	} {
		if today[field] != want {
			t.Errorf("today's %s = %v, want %v", field, today[field], want)
		}
	}
	for _, query := range []string{"days=0", "days=91"} {
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/identities/daily-counts?"+query,
			aliceToken, nil)
	}
}

// moveHistory shifts the workspace's recorded times back by days, as if its
// scans had happened then, and forgets its daily counts.
func moveHistory(t *testing.T, f *inventoryFixture, days int) {
	t.Helper()
	ctx := context.Background()
	tx, err := testConnection(t).Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	shift := fmt.Sprintf("%d days", days)
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{"SELECT set_config('ilune.workspace_id', $1, true)", []any{f.access.Workspace.String()}},
		{"UPDATE scan_runs SET created_at = created_at - $1::interval", []any{shift}},
		{"UPDATE change_events SET occurred_at = occurred_at - $1::interval", []any{shift}},
		{"UPDATE findings SET first_seen = first_seen - $1::interval, " +
			"resolved_at = resolved_at - $1::interval", []any{shift}},
		{"DELETE FROM daily_counts", nil},
	} {
		if _, err := tx.Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatalf("%s: %v", step.sql, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// Without earlier counts, the first evaluation rebuilds them from history. The
// first scan was 10 days ago. The second, 5 days ago, did not find payroll or
// any credential, so the credential issues of Billing and Cache resolved. It
// found a new identity with no owner, Late, and Docs had lost its owner.
func TestDailyCountsRebuiltFromHistory(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	moveHistory(t, f, 5)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(3, "archive"), app(4, "Cache"), app(5, "Docs"), app(6, "Late"),
		humanOwner(1, "fake:alice", record.AccountEnabled),
		humanOwner(3, "fake:bob", record.AccountDisabled),
		humanOwner(4, "fake:alice", record.AccountEnabled),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	moveHistory(t, f, 5)
	// Assigning an owner re-evaluates, which records today and rebuilds the rest.
	f.expect(http.StatusOK, http.MethodPost, "/api/v1/objects/"+f.objectID("fake:1")+"/owners",
		aliceToken, map[string]any{"key": "fake:alice"})
	rows := dailyRows(t, f, 30)
	if _, before := rows[utcDay(-11)]; before {
		t.Errorf("a day before the first scan has counts: %v", rows[utcDay(-11)])
	}
	type counts struct{ identities, high, medium float64 }
	for offset, want := range map[int]counts{
		// This is Billing, payroll, archive, Cache and Docs. archive and Cache
		// are high, and Billing and payroll are medium.
		-10: {5, 2, 2}, -6: {5, 2, 2},
		// This is Billing, archive, Cache, Docs and Late. archive and Docs,
		// which lost its owner, are high. Late is medium.
		-5: {5, 2, 1}, -1: {5, 2, 1}, 0: {5, 2, 1},
	} {
		row, ok := rows[utcDay(offset)]
		if !ok {
			t.Errorf("no counts for %s", utcDay(offset))
			continue
		}
		got := counts{row["identities"].(float64), row["high"].(float64), row["medium"].(float64)}
		if got != want {
			t.Errorf("%s: identities, high, medium = %v, want %v", utcDay(offset), got, want)
		}
		if backfilled := offset != 0; row["backfilled"] != backfilled {
			t.Errorf("%s backfilled = %v, want %v", utcDay(offset), row["backfilled"], backfilled)
		}
	}
	// A later evaluation records today again but leaves the rebuilt days alone.
	f.expect(http.StatusOK, http.MethodDelete,
		"/api/v1/objects/"+f.objectID("fake:1")+"/owners?key=fake:alice", aliceToken, nil)
	if again := dailyRows(t, f, 30)[utcDay(-6)]; fmt.Sprint(again) != fmt.Sprint(rows[utcDay(-6)]) {
		t.Errorf("a later evaluation changed %s: %v, was %v", utcDay(-6), again, rows[utcDay(-6)])
	}
}

// A source with no present identity still records a day, with zeros,
// rather than leaving no row for a reader to fill from an earlier day.
func TestDailyCountsRecordZero(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{entry(1, "db-password", record.ExpiryUnknown)},
		record.StatusComplete, "tenant-1"), http.StatusCreated)
	today := dailyRows(t, f, 1)[utcDay(0)]
	if today == nil || today["identities"] != float64(0) || today["high"] != float64(0) {
		t.Errorf("today with no identity = %v, want a row of zeros", today)
	}
}
