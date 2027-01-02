package ingest_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/record"
)

// everyVault requests every entries, secrets and keys instance, and the discovery
// unit.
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
func (h *harness) entryFinding(key string) string {
	h.t.Helper()
	state := "missing"
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT coalesce(f.resolved_reason, 'open') FROM findings f
			JOIN objects o ON o.workspace_id = f.workspace_id AND o.id = f.object_id
			WHERE o.workspace_id = $1 AND o.key = $2 AND f.check_id = 'secret_no_expiry'`,
			h.workspace, key).Scan(&state)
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
	if got := h.entryFinding(vaultEntry); got != "open" {
		h.t.Fatalf("finding is %s after the first scan, want open", got)
	}
}

func (h *harness) wantEntry(presence, finding string) {
	h.t.Helper()
	h.wantEntryOf(vaultEntry, presence, finding)
}

func (h *harness) wantEntryOf(key, presence, finding string) {
	h.t.Helper()
	if got, _ := h.stored(record.TypeSecretEntry, key); got != presence {
		h.t.Errorf("entry %s is %s, want %s", key, got, presence)
	}
	if got := h.entryFinding(key); got != finding {
		h.t.Errorf("finding of %s is %s, want %s", key, got, finding)
	}
}

// This is the rule for every connector. A missing record is gone only if its own
// area was read completely. An area that is no longer listed, here one of two
// projects, says nothing about its records. An upload days later changes nothing.
func TestOnlyACompleteAreaShowsThatARecordIsGone(t *testing.T) {
	const kept, removed, remaining = "fake:in-project-a", "fake:removed", "fake:remaining"
	scope := []record.Unit{"secrets/*", "subscriptions/tenant"}
	projectA := asserted("secrets/project-a", record.StatusComplete)
	projectB := asserted("secrets/project-b", record.StatusComplete)
	for name, delay := range map[string]time.Duration{
		"uploaded at once": 0, "uploaded days later": 72 * time.Hour,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			first := fanoutScan(scope, projectA, projectB)
			first.records = append(first.records, fanoutEntry(projectA.Unit, kept),
				fanoutEntry(projectB.Unit, removed), fanoutEntry(projectB.Unit, remaining))
			h.mustUpload(first)

			second := fanoutScan(scope, projectB)
			second.records = append(second.records, fanoutEntry(projectB.Unit, remaining))
			second.started = h.clock
			h.clock = h.clock.Add(delay)
			result := h.mustUpload(second)

			if !slices.Equal(result.Unseen, []record.Unit{projectA.Unit}) {
				t.Errorf("unseen = %v, want only %s", result.Unseen, projectA.Unit)
			}
			h.wantEntryOf(kept, "present", "open")
			h.wantEntryOf(removed, "absent", "object_absent")
			h.wantEntryOf(remaining, "present", "open")
		})
	}
}
