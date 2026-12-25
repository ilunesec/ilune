package ingest_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/record"
)

func (h *harness) heldRun(unit string) string {
	h.t.Helper()
	var run string
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT coalesce(us.held_run::text, '') FROM unit_status us
			JOIN sources s ON s.id = us.source_id
			WHERE s.name = $1 AND us.unit = $2`, h.source, unit).Scan(&run)
	})
	return run
}

// A held retirement keeps the first run that held it. An override retires the
// instance and removes the hold.
func TestAHeldRetirementIsStoredUntilRetired(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete)))
	first := h.mustUpload(fanoutScan(everySecret))
	h.mustUpload(fanoutScan(everySecret))
	if got := h.heldRun("secrets/sub-a"); got != first.Run.String() {
		t.Errorf("held by %q, want %s, the first run that held it", got, first.Run)
	}
	overridden, err := h.upload(fanoutScan(everySecret), true)
	if err != nil {
		t.Fatalf("upload with the override: %v", err)
	}
	if got := h.heldRun("secrets/sub-a"); got != "" {
		t.Errorf("held by %q after the override retired it, want none", got)
	}
	if got := h.retiredRun("secrets/sub-a"); got != overridden.Run.String() {
		t.Errorf("retired by %q, want the override's run %s", got, overridden.Run)
	}
}

// A hold is removed if the instance is listed again, or if a later run retires it
// without an override.
func TestAHeldRetirementClearsWhenListedOrRetired(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusComplete)))
	h.mustUpload(fanoutScan(everySecret))
	for _, unit := range []string{"secrets/sub-a", "secrets/sub-b"} {
		if h.heldRun(unit) == "" {
			t.Fatalf("%s is not held after an empty discovery", unit)
		}
	}
	again := h.mustUpload(fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusPartial)))
	if got := h.heldRun("secrets/sub-a"); got != "" {
		t.Errorf("sub-a held by %q after it was listed again, want none", got)
	}
	if got := h.heldRun("secrets/sub-b"); got != "" {
		t.Errorf("sub-b held by %q after it was retired, want none", got)
	}
	if got := h.retiredRun("secrets/sub-b"); got != again.Run.String() {
		t.Errorf("sub-b retired by %q, want %s", got, again.Run)
	}
}

// If the hold cannot be stored, the run fails. Otherwise coverage would not show
// the held instance.
func TestFailedHoldFailsTheRun(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(fanoutScan(everySecret, asserted("secrets/sub-a", record.StatusComplete)))
	h.refuseSetting("held_run", "holding")
	result, err := h.upload(fanoutScan(everySecret), false)
	if err == nil || !strings.Contains(err.Error(), "record the held retirements") {
		t.Errorf("error = %v, want the hold's failure", err)
	}
	if result.Outcome != record.OutcomeFailed || !strings.Contains(result.Problem, "held") {
		t.Errorf("result = %+v, want a failed run naming the hold", result)
	}
	if got := h.runState(result.Run); got != string(record.OutcomeFailed) {
		t.Errorf("run state = %q, want failed", got)
	}
}
