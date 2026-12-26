package ingest_test

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// cutOff is a scan whose upload broke off before the trailer.
func cutOff(s scan) scan {
	s.noTrailer = true
	return s
}

// signInFailed is the scan of a source whose sign-in failed: every unit failed,
// so the run fails although its stream is valid.
func signInFailed(units ...record.Unit) scan {
	s := scan{scope: units}
	for _, unit := range units {
		s.extra = append(s.extra, record.Assertion{
			Unit: unit, Status: record.StatusFailed, Reason: "sign_in_failed",
		})
	}
	return s
}

// wantArea checks a unit's status, the reason it was not read and the run that
// last read it completely.
func (h *harness) wantArea(unit, status, reason string, read ingest.Result) {
	h.t.Helper()
	for _, row := range h.areaRows() {
		if row.Unit != unit {
			continue
		}
		got := uuid.UUID(row.CompleteRun.Bytes)
		if row.LastStatus != status || row.Reason != reason || got != read.Run {
			h.t.Errorf("%s = %s, reason %q, read by %s; want %s, reason %q, read by %s",
				unit, row.LastStatus, row.Reason, got, status, reason, read.Run)
		}
		return
	}
	h.t.Errorf("%s has no status, want %s", unit, status)
}

func TestAFailedRunDoesNotMakeAnIncompleteUnitComplete(t *testing.T) {
	h := newHarness(t)
	first := h.mustUpload(scan{records: apps(1), coverage: complete()})
	h.mustUpload(scan{coverage: map[record.Unit]record.Status{
		unitApps: record.StatusFailed, unitActivity: record.StatusComplete,
	}})
	h.mustUpload(cutOff(scan{records: apps(1), coverage: complete()}))
	h.wantArea("apps/tenant", "failed", "test", first)
}

func TestABrokenUploadChangesNoUnit(t *testing.T) {
	for name, coverage := range map[string]map[record.Unit]record.Status{
		"claims complete": complete(),
		"claims failed":   {unitApps: record.StatusFailed, unitActivity: record.StatusFailed},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			first := h.mustUpload(scan{records: apps(1), coverage: complete()})
			h.mustUpload(cutOff(scan{coverage: coverage}))
			h.wantArea("apps/tenant", "complete", "", first)
			if got := h.unitLastRun(unitApps); got != first.Run {
				t.Errorf("last run = %s, want the complete run %s", got, first.Run)
			}
		})
	}
}

// A broken upload also marks no instance as not listed.
func TestABrokenUploadMarksNothingNotListed(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete)))
	broken := cutOff(fanoutScan(everySecret))
	broken.extra[0] = asserted("subscriptions/tenant", record.StatusFailed)
	h.mustUpload(broken)
	if got := h.areaInstances()["secrets/sub-a"]; got != "complete" {
		t.Errorf("secrets/sub-a = %q, want complete", got)
	}
}

func TestAFailedSignInLeavesUnitsNotRead(t *testing.T) {
	h := newHarness(t)
	first := h.mustUpload(scan{records: apps(1), coverage: complete()})
	failed := h.mustUpload(signInFailed(unitApps))
	if failed.Outcome != record.OutcomeFailed || failed.Problem != "" {
		t.Fatalf("result = %+v, want a valid stream that failed", failed)
	}
	h.wantArea("apps/tenant", "failed", "sign_in_failed", first)
}

func TestACancelledRunOnlyLowersAStatus(t *testing.T) {
	h := newHarness(t)
	first := h.mustUpload(scan{records: apps(1), coverage: complete()})
	cancelled := h.mustUpload(scan{
		records: apps(1), cancelled: true,
		coverage: map[record.Unit]record.Status{
			unitApps: record.StatusComplete, unitActivity: record.StatusFailed,
		},
	})
	if cancelled.Outcome != record.OutcomeCancelled {
		t.Fatalf("outcome = %q, want cancelled", cancelled.Outcome)
	}
	h.wantArea("apps/tenant", "complete", "", first)
	h.wantArea("activity/tenant", "failed", "test", first)
}

// A cut-off upload stores no record, so only the area shows it.
func TestAFirstRunThatIsCutOffIsNotComplete(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(cutOff(scan{records: apps(1), coverage: complete()}))
	h.wantArea("apps/tenant", "failed", "run_not_reconcilable", ingest.Result{})
}

// A cancelled scan stores its records. Those of a unit that was never applied
// are unverified.
func TestAFirstRunThatIsCancelledLeavesIdentitiesUnverified(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(1), coverage: complete(), cancelled: true})
	h.wantArea("apps/tenant", "failed", "run_not_reconcilable", ingest.Result{})
	var unverified bool
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT unverified FROM inventory WHERE key = 'fake:0'
			AND source_id = $1`, h.sourceID(h.source)).Scan(&unverified)
	})
	if !unverified {
		t.Error("the identity is verified, want unverified")
	}
}

func TestAFailedRunKeepsAHeldReconciliation(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(2), coverage: complete()})
	h.mustUpload(scan{coverage: complete()})
	h.mustUpload(cutOff(scan{coverage: complete()}))
	h.mustUpload(signInFailed(unitApps))
	var held []string
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		rows, err := q.OutstandingHolds(context.Background())
		for _, row := range rows {
			held = append(held, row.Unit)
		}
		return err
	})
	if err != nil {
		t.Fatalf("read the outstanding holds: %v", err)
	}
	if !slices.Contains(held, "apps/tenant") {
		t.Errorf("outstanding holds = %v, want apps/tenant", held)
	}
}

func TestAFailedRunKeepsARetirementAndAHeldRetirement(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusComplete)))
	h.mustUpload(fanoutScan(everySecret))
	held := h.heldRun("secrets/sub-a")
	h.mustUpload(cutOff(fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete))))
	h.mustUpload(signInFailed("secrets/sub-a"))
	if got := h.heldRun("secrets/sub-a"); held == "" || got != held {
		t.Errorf("held by %q, want still %q", got, held)
	}
	overridden, err := h.upload(fanoutScan(everySecret), true)
	if err != nil {
		t.Fatalf("upload with the override: %v", err)
	}
	h.mustUpload(cutOff(fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete))))
	h.mustUpload(signInFailed("secrets/sub-b"))
	for _, unit := range []string{"secrets/sub-a", "secrets/sub-b"} {
		if got := h.retiredRun(unit); got != overridden.Run.String() {
			t.Errorf("%s retired by %q, want %s", unit, got, overridden.Run)
		}
	}
}

// Only a run that could not be applied stands in for a missing reason. Here the
// latest run's entry has none, and was applied.
func TestAnAreaShowsNoOtherReconciliationAsItsReason(t *testing.T) {
	h := newHarness(t)
	first := h.mustUpload(scan{records: apps(1), coverage: complete()})
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE unit_status SET last_status = 'failed'
			WHERE source_id = $1 AND unit = 'apps/tenant'`, h.sourceID(h.source))
		return err
	})
	h.wantArea("apps/tenant", "failed", "", first)
}
