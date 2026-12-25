package ingest_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

var everySecret = []record.Unit{"secrets/*", "subscriptions/tenant"}

func asserted(unit record.Unit, status record.Status) record.Assertion {
	assertion := record.Assertion{Unit: unit, Status: status}
	if status != record.StatusComplete {
		assertion.Reason = "test"
	}
	return assertion
}

// areaInstances returns the status of each area instance, as GET /health reads
// it.
func (h *harness) areaInstances() map[string]string {
	h.t.Helper()
	instances := map[string]string{}
	for _, row := range h.areaRows() {
		instances[row.Unit] = row.LastStatus
	}
	return instances
}

func (h *harness) areaRows() []db.AreaInstancesRow {
	h.t.Helper()
	var instances []db.AreaInstancesRow
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		source, err := q.GetSourceByName(context.Background(), h.source)
		if err != nil {
			return err
		}
		rows, err := q.AreaInstances(context.Background())
		for _, row := range rows {
			if row.SourceID == source.ID {
				instances = append(instances, row)
			}
		}
		return err
	})
	if err != nil {
		h.t.Fatalf("read the area instances: %v", err)
	}
	return instances
}

func sortedKeys(m map[string]string) []string {
	return slices.Sorted(maps.Keys(m))
}

// A complete discovery retires an unlisted instance whatever its last status was.
func TestUnseenInstancesAreRetired(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusComplete),
		asserted("secrets/sub-c", record.StatusPartial),
	))
	result := h.mustUpload(fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete)))
	if !slices.Equal(result.Unseen, []record.Unit{"secrets/sub-b", "secrets/sub-c"}) {
		t.Errorf("unseen = %v, want sub-b and sub-c", result.Unseen)
	}
	want := map[string]string{
		"activity/tenant": "complete", "apps/tenant": "complete",
		"secrets/sub-a": "complete", "subscriptions/tenant": "complete",
	}
	if got := h.areaInstances(); !maps.Equal(got, want) {
		t.Errorf("area instances = %v, want %v", got, want)
	}
}

// Retiring every instance of a kind is held by the deletion threshold.
func TestEmptyDiscoveryIsHeld(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusFailed),
	))
	held := h.mustUpload(fanoutScan(everySecret))
	both := []record.Unit{"secrets/sub-a", "secrets/sub-b"}
	if !slices.Equal(held.UnseenHeld, both) || !slices.Equal(held.Unseen, both) {
		t.Errorf("held = %v, unseen = %v, want both", held.UnseenHeld, held.Unseen)
	}
	if got := h.areaInstances(); got["secrets/sub-a"] == "" || got["secrets/sub-b"] == "" {
		t.Errorf("area instances = %v, want both kept", got)
	}
	overridden, err := h.upload(fanoutScan(everySecret), true)
	if err != nil {
		t.Fatalf("upload with the override: %v", err)
	}
	if len(overridden.UnseenHeld) != 0 {
		t.Errorf("held with the override = %v, want none", overridden.UnseenHeld)
	}
	want := []string{"activity/tenant", "apps/tenant", "subscriptions/tenant"}
	if got := sortedKeys(h.areaInstances()); !slices.Equal(got, want) {
		t.Errorf("area instances = %v, want %v", got, want)
	}
}

// secretInstances asserts subscriptions from up to, but not including, to.
func secretInstances(from, to int) []record.Assertion {
	var assertions []record.Assertion
	for i := from; i < to; i++ {
		unit := record.Unit(fmt.Sprintf("secrets/sub-%02d", i))
		assertions = append(assertions, asserted(unit, record.StatusComplete))
	}
	return assertions
}

// The threshold for instances is the same as for records.
func TestRetirementThreshold(t *testing.T) {
	tests := []struct {
		name          string
		before, after int
		held          bool
	}{
		{"one of two gone", 2, 1, false},
		{"three of three gone", 3, 0, true},
		{"ten of forty gone, below the minimum", 40, 30, false},
		{"twenty of forty gone", 40, 20, true},
		{"nineteen of twenty gone", 20, 1, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.mustUpload(fanoutScan(everySecret, secretInstances(0, tt.before)...))
			result := h.mustUpload(fanoutScan(everySecret, secretInstances(0, tt.after)...))
			gone := tt.before - tt.after
			wantHeld := 0
			if tt.held {
				wantHeld = gone
			}
			if len(result.UnseenHeld) != wantHeld || len(result.Unseen) != gone {
				t.Errorf("held = %d, unseen = %d, want %d held of %d unseen",
					len(result.UnseenHeld), len(result.Unseen), wantHeld, gone)
			}
			secrets := 0
			for unit := range h.areaInstances() {
				if strings.HasPrefix(unit, "secrets/") {
					secrets++
				}
			}
			if want := tt.before - gone + wantHeld; secrets != want {
				t.Errorf("secrets instances = %d, want %d", secrets, want)
			}
		})
	}
}

// Retired instances do not count towards the threshold.
func TestRetiredInstancesDoNotCountTowardsTheThreshold(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret, secretInstances(0, 3)...))
	h.mustUpload(fanoutScan(everySecret, secretInstances(1, 3)...))
	result := h.mustUpload(fanoutScan(everySecret))
	want := []record.Unit{"secrets/sub-01", "secrets/sub-02"}
	if !slices.Equal(result.UnseenHeld, want) {
		t.Errorf("held = %v, want %v", result.UnseenHeld, want)
	}
}

// Instances are retired only if the run asked for the whole kind, listed it
// completely and may be reconciled.
func TestInstancesAreRetiredOnlyAfterACompleteDiscovery(t *testing.T) {
	discoveryFailed := fanoutScan(everySecret)
	discoveryFailed.extra[0] = asserted("subscriptions/tenant", record.StatusFailed)
	discoveryPartial := fanoutScan(everySecret)
	discoveryPartial.extra[0] = asserted("subscriptions/tenant", record.StatusPartial)
	failed := fanoutScan(everySecret)
	failed.noTrailer = true
	tests := map[string]scan{
		"discovery failed":         discoveryFailed,
		"discovery partial":        discoveryPartial,
		"stream without a trailer": failed,
		"one instance requested": fanoutScan(
			[]record.Unit{"secrets/sub-a", "subscriptions/tenant"},
			asserted("secrets/sub-a", record.StatusComplete)),
		"kind not requested": fanoutScan([]record.Unit{"subscriptions/tenant"}),
		"another kind requested": fanoutScan(
			[]record.Unit{"keys/*", "subscriptions/tenant"},
			asserted("keys/sub-a", record.StatusComplete)),
	}
	for name, s := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.mustUpload(fanoutScan(everySecret,
				asserted("secrets/sub-a", record.StatusComplete),
				asserted("secrets/sub-b", record.StatusPartial),
			))
			if _, err := h.upload(s, false); err != nil && !s.noTrailer {
				t.Fatalf("upload: %v", err)
			}
			got := h.areaInstances()
			if _, ok := got["secrets/sub-b"]; !ok {
				t.Errorf("area instances = %v, want secrets/sub-b kept", got)
			}
		})
	}
}

func TestAssertedInstancesStay(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusComplete),
	))
	h.mustUpload(fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusFailed),
		asserted("secrets/sub-b", record.StatusSkipped),
	))
	got := h.areaInstances()
	if got["secrets/sub-a"] != "failed" || got["secrets/sub-b"] != "skipped" {
		t.Errorf("area instances = %v, want sub-a failed and sub-b skipped", got)
	}
}

// An instance that comes back is not treated as new, so an entry added in the
// meantime gets an "appeared" event.
func TestARetiredInstanceComesBack(t *testing.T) {
	h := newHarness(t)
	first := fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusComplete),
	)
	first.records = append(first.records, fanoutEntry("secrets/sub-b", "fake:entry-1"))
	h.mustUpload(first)
	h.mustUpload(fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete)))
	back := fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusPartial),
	)
	back.records = append(back.records, fanoutEntry("secrets/sub-b", "fake:entry-2"))
	result := h.mustUpload(back)
	if got := h.areaInstances()["secrets/sub-b"]; got != "partial" {
		t.Errorf("secrets/sub-b = %q, want partial, counted again", got)
	}
	if got := h.events(result.Run); !slices.Contains(got, "appeared fake:entry-2") {
		t.Errorf("events = %v, want fake:entry-2 to appear", got)
	}
}

func TestRetiringLeavesOtherSourcesAndKinds(t *testing.T) {
	h := newHarness(t)
	everything := []record.Unit{"secrets/*", "keys/*", "subscriptions/tenant"}
	h.mustUpload(fanoutScan(everything,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusComplete),
		asserted("keys/sub-b", record.StatusComplete),
	))
	h.source = "tenant-two"
	other := fanoutScan(everySecret, asserted("secrets/sub-b", record.StatusComplete))
	other.tenant = "tenant-2"
	h.mustUpload(other)

	h.source = "tenant-one"
	h.mustUpload(fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete)))
	got := h.areaInstances()
	if _, ok := got["secrets/sub-b"]; ok {
		t.Errorf("area instances = %v, want secrets/sub-b retired", got)
	}
	if _, ok := got["keys/sub-b"]; !ok {
		t.Errorf("area instances = %v, want keys/sub-b kept", got)
	}
	h.source = "tenant-two"
	if got := h.areaInstances(); got["secrets/sub-b"] != "complete" {
		t.Errorf("other source's area instances = %v, want secrets/sub-b kept", got)
	}
}

func TestRetiringLeavesOtherWorkspaces(t *testing.T) {
	h, other := newHarness(t), newHarness(t)
	for _, each := range []*harness{h, other} {
		each.mustUpload(fanoutScan(everySecret,
			asserted("secrets/sub-a", record.StatusComplete),
			asserted("secrets/sub-b", record.StatusComplete)))
	}
	h.mustUpload(fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete)))
	if got := other.areaInstances(); got["secrets/sub-b"] != "complete" {
		t.Errorf("other workspace's area instances = %v, want secrets/sub-b kept", got)
	}
}

// If a retirement cannot be stored, the run fails. Otherwise the area would still
// show the instance.
func TestFailedRetirementFailsTheRun(t *testing.T) {
	h := newHarness(t)
	first := fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusComplete))
	first.records = apps(2)
	h.mustUpload(first)
	h.refuseRetiring()
	result, err := h.upload(fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete)), false)
	if got := result.Events[ingest.EventAbsent]; got != 1 {
		t.Errorf("absent events = %d, want the one apps stored before the failure", got)
	}
	if err == nil || !strings.Contains(err.Error(), "retire the instances") {
		t.Errorf("error = %v, want the retirement's failure", err)
	}
	if result.Outcome != record.OutcomeFailed || !strings.Contains(result.Problem, "retire") {
		t.Errorf("result = %+v, want a failed run naming the retirement", result)
	}
	if got := h.runState(result.Run); got != string(record.OutcomeFailed) {
		t.Errorf("run state = %q, want failed", got)
	}
	if _, ok := h.areaInstances()["secrets/sub-b"]; !ok {
		t.Error("secrets/sub-b was retired by a failed run")
	}
}

// A retired instance keeps the first run that found it gone.
func TestARetiredInstanceKeepsTheRunThatRetiredIt(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusComplete)))
	onlyA := fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete))
	retiring := h.mustUpload(onlyA)
	again := h.mustUpload(onlyA)
	if !slices.Equal(again.Unseen, []record.Unit{"secrets/sub-b"}) || len(again.UnseenHeld) != 0 {
		t.Errorf("unseen = %v, held = %v, want sub-b unseen, none held",
			again.Unseen, again.UnseenHeld)
	}
	if got := h.retiredRun("secrets/sub-b"); got != retiring.Run.String() {
		t.Errorf("retired by %s, want %s, the first run that found it gone", got, retiring.Run)
	}
}

// A failed lookup fails a run that would retire instances. A cancelled run
// retires nothing, so it only logs the error.
func TestFailedUnseenLookup(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancelled %t", cancelled), func(t *testing.T) {
			h := newHarness(t)
			h.mustUpload(fanoutScan(everySecret,
				asserted("secrets/sub-a", record.StatusComplete),
				asserted("secrets/sub-b", record.StatusComplete)))
			lift := h.refuseReading("secrets/sub-b")
			s := fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete))
			s.cancelled = cancelled
			result, err := h.upload(s, false)
			lift()
			if cancelled {
				if err != nil || result.Problem != "" || result.Outcome != record.OutcomeCancelled {
					t.Errorf("result = %+v, error = %v, want a cancelled run", result, err)
				}
			} else if err == nil || !strings.Contains(result.Problem, "list the source's units") {
				t.Errorf("result = %+v, error = %v, want a failed run naming the lookup", result, err)
			}
			if _, ok := h.areaInstances()["secrets/sub-b"]; !ok {
				t.Error("secrets/sub-b was retired")
			}
		})
	}
}

func (h *harness) retiredRun(unit string) string {
	h.t.Helper()
	var run string
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT coalesce(us.retired_run::text, '') FROM unit_status us
			JOIN sources s ON s.id = us.source_id
			WHERE s.name = $1 AND us.unit = $2`, h.source, unit).Scan(&run)
	})
	return run
}

// refuseReading makes reads of an instance's status fail until the returned
// function is called. Writes are not blocked.
func (h *harness) refuseReading(unit string) func() {
	h.t.Helper()
	var source string
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM sources WHERE name = $1`, h.source).
			Scan(&source)
	})
	name := "refuse_reading_" + strings.ReplaceAll(source, "-", "_")
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE FUNCTION `+name+`() RETURNS boolean LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'reading refused by the test'; END $$;
			CREATE POLICY `+name+` ON unit_status AS RESTRICTIVE FOR SELECT
			USING (NOT (source_id = '`+source+`' AND unit = '`+unit+`') OR `+name+`());`)
		return err
	})
	lifted := false
	lift := func() {
		if lifted {
			return
		}
		lifted = true
		h.exec(func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DROP POLICY `+name+` ON unit_status; DROP FUNCTION `+name+`();`)
			return err
		})
	}
	h.t.Cleanup(lift)
	return lift
}

func (h *harness) refuseRetiring() {
	h.t.Helper()
	h.refuseSetting("retired_run", "retiring")
}

// refuseSetting makes the database fail when column is set on an instance. what
// is used in the error.
func (h *harness) refuseSetting(column, what string) {
	h.t.Helper()
	var source string
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM sources WHERE name = $1`, h.source).
			Scan(&source)
	})
	name := "refuse_" + what + "_" + strings.ReplaceAll(source, "-", "_")
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE FUNCTION `+name+`() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION '`+what+` refused by the test'; END $$;
			CREATE TRIGGER `+name+` BEFORE UPDATE OF `+column+` ON unit_status
			FOR EACH ROW WHEN (NEW.source_id = '`+source+`' AND NEW.`+column+` IS NOT NULL)
			EXECUTE FUNCTION `+name+`();`)
		return err
	})
	h.t.Cleanup(func() {
		h.exec(func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DROP TRIGGER `+name+` ON unit_status; DROP FUNCTION `+name+`();`)
			return err
		})
	})
}

func TestACancelledRunReportsWithoutRetiring(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret, asserted("secrets/sub-b", record.StatusComplete)))
	s := fanoutScan(everySecret)
	s.cancelled = true
	result := h.mustUpload(s)
	if result.Outcome != record.OutcomeCancelled || result.Problem != "" {
		t.Fatalf("result = %+v, want a cancelled run with no problem", result)
	}
	if !slices.Equal(result.Unseen, []record.Unit{"secrets/sub-b"}) {
		t.Errorf("unseen = %v, want secrets/sub-b", result.Unseen)
	}
	if _, ok := h.areaInstances()["secrets/sub-b"]; !ok {
		t.Error("a cancelled run retired secrets/sub-b")
	}
}

func TestAPartialRunRetires(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusComplete)))
	s := fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete))
	s.coverage = map[record.Unit]record.Status{
		unitApps: record.StatusFailed, unitActivity: record.StatusComplete,
	}
	if result := h.mustUpload(s); result.Outcome != record.OutcomePartial {
		t.Fatalf("outcome = %q, want partial", result.Outcome)
	}
	got := h.areaInstances()
	if _, ok := got["secrets/sub-b"]; ok {
		t.Errorf("area instances = %v, want secrets/sub-b retired", got)
	}
}
