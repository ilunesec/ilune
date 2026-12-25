package ingest_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// areaReasons returns the reason that GET /health gives for each area instance.
// It is empty for an instance that was read.
func (h *harness) areaReasons() map[string]string {
	h.t.Helper()
	reasons := map[string]string{}
	for _, row := range h.areaRows() {
		reasons[row.Unit] = row.Reason
	}
	return reasons
}

func vaultACoverage(result ingest.Result) (ingest.UnitResult, bool) {
	for _, got := range result.Coverage {
		if got.Unit == "entries/vault-a" {
			return got, true
		}
	}
	return ingest.UnitResult{}, false
}

// If one subscription's vault list cannot be read, its vaults are shown as not
// read. Their entries and findings stay.
func TestAVaultAPartialDiscoveryDidNotListIsNotRead(t *testing.T) {
	h := newHarness(t)
	h.seedVaults()
	result := h.mustUpload(vaultScan(everyVault, record.StatusPartial, "vault-b"))
	unread, ok := vaultACoverage(result)
	if !ok || unread.Status != record.StatusSkipped || unread.Reason != ingest.ReasonNotListed {
		t.Errorf("vault-a coverage = %+v (reported %v), want skipped as not listed", unread, ok)
	}
	statuses, reasons := h.areaInstances(), h.areaReasons()
	if statuses["entries/vault-a"] != "skipped" || reasons["entries/vault-a"] != "not_listed" {
		t.Errorf("vault-a area is %q (%q), want skipped as not_listed",
			statuses["entries/vault-a"], reasons["entries/vault-a"])
	}
	if statuses["entries/vault-b"] != "complete" {
		t.Errorf("vault-b area is %q, want complete", statuses["entries/vault-b"])
	}
	if got := h.retiredRun("entries/vault-a"); got != "" {
		t.Errorf("vault-a retired by %q, want not retired", got)
	}
	h.wantEntry("present", "open")
	again := h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-a", "vault-b"))
	if got := h.areaInstances()["entries/vault-a"]; got != "complete" {
		t.Errorf("vault-a area is %q after a complete scan %s, want complete", got, again.Run)
	}
}

// If the discovery is complete, or the scan did not ask for the whole kind, no
// instance is shown as not read.
func TestOnlyAPartialDiscoveryOfAWholeKindLeavesInstancesNotRead(t *testing.T) {
	for name, s := range map[string]scan{
		"discovery complete": vaultScan(everyVault, record.StatusComplete, "vault-b"),
		"kind not requested whole": vaultScan(
			[]record.Unit{"secrets/*", "keys/*", "subscriptions/tenant"}, record.StatusPartial),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.seedVaults()
			result := h.mustUpload(s)
			if got, ok := vaultACoverage(result); ok {
				t.Errorf("vault-a coverage = %+v, want none", got)
			}
		})
	}
}

// A later partial discovery does not change retired or held instances.
func TestNotListedLeavesRetiredAndHeldInstances(t *testing.T) {
	t.Run("retired", func(t *testing.T) {
		h := newHarness(t)
		h.seedVaults()
		h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-b"))
		result := h.mustUpload(vaultScan(everyVault, record.StatusPartial, "vault-b"))
		if got, ok := vaultACoverage(result); ok {
			t.Errorf("retired vault-a coverage = %+v, want none", got)
		}
		if _, ok := h.areaInstances()["entries/vault-a"]; ok {
			t.Error("retired vault-a is back in area coverage")
		}
	})
	t.Run("held", func(t *testing.T) {
		h := newHarness(t)
		h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-a"))
		held := h.mustUpload(vaultScan(everyVault, record.StatusComplete))
		h.mustUpload(vaultScan(everyVault, record.StatusPartial))
		if got := h.heldRun("entries/vault-a"); got != held.Run.String() {
			t.Errorf("vault-a held by %q, want %s", got, held.Run)
		}
		if got := h.areaInstances()["entries/vault-a"]; got != "skipped" {
			t.Errorf("held vault-a area is %q, want skipped", got)
		}
	})
}

// If instances cannot be read or marked, the run fails. Otherwise they would
// still look read.
func TestFailedNotListedFailsTheRun(t *testing.T) {
	t.Run("reading", func(t *testing.T) {
		h := newHarness(t)
		h.seedVaults()
		h.refuseReading("entries/vault-a")
		result, err := h.upload(vaultScan(everyVault, record.StatusPartial, "vault-b"), false)
		wantFailed(t, result, err, "did not list: list the source's units")
	})
	t.Run("recording", func(t *testing.T) {
		h := newHarness(t)
		h.seedVaults()
		h.refuseSkipping()
		result, err := h.upload(vaultScan(everyVault, record.StatusPartial, "vault-b"), false)
		wantFailed(t, result, err, "did not list")
	})
}

func wantFailed(t *testing.T, result ingest.Result, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want one saying %q", err, want)
	}
	if result.Outcome != record.OutcomeFailed {
		t.Errorf("outcome = %q, want failed", result.Outcome)
	}
}

// refuseSkipping makes the database fail when vault-a is marked as skipped.
func (h *harness) refuseSkipping() {
	h.t.Helper()
	source := h.sourceID(h.source).String()
	name := "refuse_skipping_" + strings.ReplaceAll(source, "-", "_")
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE FUNCTION `+name+`() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'skipping refused by the test'; END $$;
			CREATE TRIGGER `+name+` BEFORE UPDATE ON unit_status
			FOR EACH ROW WHEN (NEW.source_id = '`+source+`' AND NEW.unit = 'entries/vault-a'
			                   AND NEW.last_status = 'skipped')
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

// A run that only marked a vault as not listed did not list it. So a subscription
// that left after the last real listing still keeps the vault's entries.
func TestANotListedRunDoesNotCountAsListingTheVault(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(withSubB(vaultScan(everyVault, record.StatusComplete, "vault-a", "vault-b")))
	perSubscription := []record.Unit{"secrets/*", "keys/*", "subscriptions/tenant"}
	h.mustUpload(vaultScan(perSubscription, record.StatusComplete))
	h.mustUpload(vaultScan(everyVault, record.StatusPartial, "vault-b"))
	result := h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-b"))
	if !slices.Contains(result.Unseen, "entries/vault-a") || len(result.UnseenAbsent) != 0 {
		t.Errorf("unseen = %v, absent = %v, want vault-a unseen and none absent",
			result.Unseen, result.UnseenAbsent)
	}
	h.wantEntry("present", "open")
}

// A run that only marked a vault as not listed applied nothing, so an earlier
// hold stays.
func TestANotListedRunKeepsAHeldReconciliationOutstanding(t *testing.T) {
	h := newHarness(t)
	h.seedVaults()
	emptied := vaultScan(everyVault, record.StatusComplete, "vault-a", "vault-b")
	emptied.records = nil
	held := h.mustUpload(emptied)
	got, _ := vaultACoverage(held)
	if got.Reconciliation != ingest.ReconciliationHeldByThreshold {
		t.Fatalf("vault-a reconciliation = %q, want held", got.Reconciliation)
	}
	h.mustUpload(vaultScan(everyVault, record.StatusPartial, "vault-b"))
	var outstanding []string
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		rows, err := q.OutstandingHolds(context.Background())
		for _, row := range rows {
			outstanding = append(outstanding, row.Unit)
		}
		return err
	})
	if err != nil {
		t.Fatalf("read the outstanding holds: %v", err)
	}
	if !slices.Contains(outstanding, "entries/vault-a") {
		t.Errorf("outstanding holds = %v, want entries/vault-a", outstanding)
	}
}
