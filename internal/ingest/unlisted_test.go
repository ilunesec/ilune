package ingest_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
)

// everyVault requests every entries, secrets and keys instance, and the discovery
// unit. Only entries says that an unlisted instance is gone.
var everyVault = []record.Unit{"entries/*", "secrets/*", "keys/*", "subscriptions/tenant"}

const vaultEntry = "fake:entry-a"

// vaultScan lists one subscription and the given vaults. vaultEntry is in
// vault-a.
func vaultScan(scope []record.Unit, discovery record.Status, vaults ...string) scan {
	s := fanoutScan(scope, asserted("secrets/sub-a", record.StatusComplete))
	s.extra[0] = asserted("subscriptions/tenant", discovery)
	for _, name := range vaults {
		unit := record.Unit("entries/" + name)
		s.extra = append(s.extra, asserted(unit, record.StatusComplete))
		if name == "vault-a" {
			s.records = append(s.records, fanoutEntry(unit, vaultEntry))
		}
	}
	return s
}

// entryFinding returns "open", the reason it was resolved, or "missing".
func (h *harness) entryFinding() string {
	h.t.Helper()
	state := "missing"
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT coalesce(f.resolved_reason, 'open') FROM findings f
			JOIN objects o ON o.workspace_id = f.workspace_id AND o.id = f.object_id
			WHERE o.workspace_id = $1 AND o.key = $2 AND f.check_id = 'secret_no_expiry'`,
			h.workspace, vaultEntry).Scan(&state)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return state
}

// seedVaults reads two vaults, so that losing one is under the deletion
// threshold.
func (h *harness) seedVaults() {
	h.t.Helper()
	h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-a", "vault-b"))
	if presence, _ := h.stored(record.TypeSecretEntry, vaultEntry); presence != "present" {
		h.t.Fatalf("entry is %s after the first scan, want present", presence)
	}
	if got := h.entryFinding(); got != "open" {
		h.t.Fatalf("finding is %s after the first scan, want open", got)
	}
}

func (h *harness) wantEntry(presence, finding string) {
	h.t.Helper()
	if got, _ := h.stored(record.TypeSecretEntry, vaultEntry); got != presence {
		h.t.Errorf("entry is %s, want %s", got, presence)
	}
	if got := h.entryFinding(); got != finding {
		h.t.Errorf("finding is %s, want %s", got, finding)
	}
}

// If a vault is gone from a complete listing, its entries are marked absent and
// their findings resolve.
func TestAnUnlistedVaultsEntriesAreMarkedAbsent(t *testing.T) {
	h := newHarness(t)
	h.seedVaults()
	result := h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-b"))
	gone := []record.Unit{"entries/vault-a"}
	if !slices.Equal(result.UnseenAbsent, gone) || !slices.Equal(result.Unseen, gone) {
		t.Errorf("unseen = %v, absent = %v, want vault-a in both", result.Unseen, result.UnseenAbsent)
	}
	if got := h.retiredRun("entries/vault-a"); got != result.Run.String() {
		t.Errorf("vault-a retired by %q, want %s", got, result.Run)
	}
	if got := result.Events[ingest.EventAbsent]; got != 1 {
		t.Errorf("absent events = %d, want 1", got)
	}
	h.wantEntry("absent", "object_absent")
}

// A partial listing may have left the vault out, so nothing changes.
func TestAVaultMissingFromAPartialListingKeepsItsEntries(t *testing.T) {
	h := newHarness(t)
	h.seedVaults()
	result := h.mustUpload(vaultScan(everyVault, record.StatusPartial, "vault-b"))
	if len(result.Unseen) != 0 || len(result.UnseenAbsent) != 0 {
		t.Errorf("unseen = %v, absent = %v, want none", result.Unseen, result.UnseenAbsent)
	}
	h.wantEntry("present", "open")
}

// A kind without AbsentWhenUnlisted keeps the records of a retired instance.
func TestAKindWithoutTheFieldKeepsARetiredInstancesRecords(t *testing.T) {
	h := newHarness(t)
	first := fanoutScan(everyVault,
		asserted("secrets/sub-a", record.StatusComplete),
		asserted("secrets/sub-b", record.StatusComplete))
	first.records = append(first.records, fanoutEntry("secrets/sub-a", vaultEntry))
	h.mustUpload(first)
	result := h.mustUpload(fanoutScan(everyVault, asserted("secrets/sub-b", record.StatusComplete)))
	if !slices.Equal(result.Unseen, []record.Unit{"secrets/sub-a"}) || len(result.UnseenAbsent) != 0 {
		t.Errorf("unseen = %v, absent = %v, want sub-a unseen and none absent",
			result.Unseen, result.UnseenAbsent)
	}
	h.wantEntry("present", "open")
}

// A vault that disappears with its subscription may only be invisible, so its
// entries are kept. The same applies if a kind per subscription was not read.
func TestAVaultThatLeavesWithItsSubscriptionKeepsItsEntries(t *testing.T) {
	t.Run("subscription gone", func(t *testing.T) {
		h := newHarness(t)
		seed := vaultScan(everyVault, record.StatusComplete, "vault-a", "vault-b")
		seed.extra = append(seed.extra, asserted("secrets/sub-b", record.StatusComplete))
		h.mustUpload(seed)
		result := h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-b"))
		if !slices.Contains(result.Unseen, "secrets/sub-b") || len(result.UnseenAbsent) != 0 {
			t.Errorf("unseen = %v, absent = %v, want sub-b unseen and none absent",
				result.Unseen, result.UnseenAbsent)
		}
		h.wantEntry("present", "open")
	})
	for name, scope := range map[string][]record.Unit{
		"one kind not requested": {"entries/*", "secrets/*", "subscriptions/tenant"},
		"only vault entries":     {"entries/*", "subscriptions/tenant"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.seedVaults()
			s := vaultScan(scope, record.StatusComplete, "vault-b")
			if !slices.Contains(scope, "secrets/*") {
				s.extra = slices.DeleteFunc(s.extra, func(a record.Assertion) bool {
					return a.Unit == "secrets/sub-a"
				})
			}
			result := h.mustUpload(s)
			if !slices.Equal(result.Unseen, []record.Unit{"entries/vault-a"}) ||
				len(result.UnseenAbsent) != 0 {
				t.Errorf("unseen = %v, absent = %v, want vault-a unseen and none absent",
					result.Unseen, result.UnseenAbsent)
			}
			h.wantEntry("present", "open")
		})
	}
}

// withSubB adds a second subscription, so that losing one is under the threshold.
func withSubB(s scan) scan {
	s.extra = append(s.extra, asserted("secrets/sub-b", record.StatusComplete))
	return s
}

// The same applies if the subscription left in an earlier run, after the vault
// was last listed.
func TestAVaultUnlistedSinceItsSubscriptionLeftKeepsItsEntries(t *testing.T) {
	t.Run("vault kinds not read when the subscription left", func(t *testing.T) {
		h := newHarness(t)
		h.mustUpload(withSubB(vaultScan(everyVault, record.StatusComplete, "vault-a", "vault-b")))
		perSubscription := []record.Unit{"secrets/*", "keys/*", "subscriptions/tenant"}
		h.mustUpload(vaultScan(perSubscription, record.StatusComplete))
		result := h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-b"))
		if !slices.Contains(result.Unseen, "entries/vault-a") || len(result.UnseenAbsent) != 0 {
			t.Errorf("unseen = %v, absent = %v, want vault-a unseen and none absent",
				result.Unseen, result.UnseenAbsent)
		}
		h.wantEntry("present", "open")
	})
	t.Run("vault held when the subscription left", func(t *testing.T) {
		h := newHarness(t)
		h.mustUpload(withSubB(vaultScan(everyVault, record.StatusComplete, "vault-a")))
		held := h.mustUpload(vaultScan(everyVault, record.StatusComplete))
		if !slices.Equal(held.UnseenHeld, []record.Unit{"entries/vault-a"}) {
			t.Fatalf("held = %v, want vault-a", held.UnseenHeld)
		}
		overridden, err := h.upload(vaultScan(everyVault, record.StatusComplete), true)
		if err != nil {
			t.Fatalf("upload with the override: %v", err)
		}
		if len(overridden.UnseenAbsent) != 0 {
			t.Errorf("absent with the override = %v, want none", overridden.UnseenAbsent)
		}
		h.wantEntry("present", "open")
	})
}

// A subscription that left before the vault was last listed does not keep the
// vault's entries.
func TestASubscriptionThatLeftEarlierDoesNotKeepALaterDeletedVault(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(withSubB(vaultScan(everyVault, record.StatusComplete, "vault-a", "vault-b")))
	h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-a", "vault-b"))
	result := h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-b"))
	if !slices.Equal(result.UnseenAbsent, []record.Unit{"entries/vault-a"}) {
		t.Errorf("absent = %v, want vault-a", result.UnseenAbsent)
	}
	h.wantEntry("absent", "object_absent")
}

// A subscription that came back no longer keeps the vault's entries.
func TestASubscriptionListedAgainDoesNotKeepADeletedVault(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(withSubB(vaultScan(everyVault, record.StatusComplete, "vault-a", "vault-b")))
	perSubscription := []record.Unit{"secrets/*", "keys/*", "subscriptions/tenant"}
	h.mustUpload(vaultScan(perSubscription, record.StatusComplete))
	h.mustUpload(withSubB(vaultScan(perSubscription, record.StatusComplete)))
	result := h.mustUpload(withSubB(vaultScan(everyVault, record.StatusComplete, "vault-b")))
	if !slices.Equal(result.UnseenAbsent, []record.Unit{"entries/vault-a"}) {
		t.Errorf("absent = %v, want vault-a", result.UnseenAbsent)
	}
	h.wantEntry("absent", "object_absent")
}

// The deletion threshold also holds marking entries absent.
func TestTheThresholdHoldsMarkingAnUnlistedVaultAbsent(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(vaultScan(everyVault, record.StatusComplete, "vault-a"))
	held := h.mustUpload(vaultScan(everyVault, record.StatusComplete))
	if !slices.Equal(held.UnseenHeld, []record.Unit{"entries/vault-a"}) ||
		len(held.UnseenAbsent) != 0 {
		t.Errorf("held = %v, absent = %v, want vault-a held and none absent",
			held.UnseenHeld, held.UnseenAbsent)
	}
	h.wantEntry("present", "open")
	overridden, err := h.upload(vaultScan(everyVault, record.StatusComplete), true)
	if err != nil {
		t.Fatalf("upload with the override: %v", err)
	}
	if !slices.Equal(overridden.UnseenAbsent, []record.Unit{"entries/vault-a"}) {
		t.Errorf("absent with the override = %v, want vault-a", overridden.UnseenAbsent)
	}
	h.wantEntry("absent", "object_absent")
}

// If the entries cannot be marked absent, the vault must not be retired. A later
// run would never mark them.
func TestFailedAbsentMarkingFailsTheRun(t *testing.T) {
	h := newHarness(t)
	h.seedVaults()
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			CREATE FUNCTION refuse_absent_entry() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'absent refused by the test'; END $$;
			CREATE TRIGGER refuse_absent_entry BEFORE UPDATE OF presence ON records
			FOR EACH ROW WHEN (NEW.key = '`+vaultEntry+`' AND NEW.presence = 'absent')
			EXECUTE FUNCTION refuse_absent_entry();`)
		return err
	})
	t.Cleanup(func() {
		h.exec(func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DROP TRIGGER refuse_absent_entry ON records;
				DROP FUNCTION refuse_absent_entry();`)
			return err
		})
	})
	result, err := h.upload(vaultScan(everyVault, record.StatusComplete, "vault-b"), false)
	if err == nil || !strings.Contains(err.Error(), "entries/vault-a absent") {
		t.Errorf("error = %v, want the absent marking's failure", err)
	}
	if result.Outcome != record.OutcomeFailed {
		t.Errorf("outcome = %q, want failed", result.Outcome)
	}
	if got := h.retiredRun("entries/vault-a"); got != "" {
		t.Errorf("vault-a retired by %q after the failure, want not retired", got)
	}
	h.wantEntry("present", "open")
}
