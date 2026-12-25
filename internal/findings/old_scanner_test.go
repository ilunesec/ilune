package findings_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// Scanners before version 0.4.0 use one secrets unit per subscription.
const subscriptionSecrets record.Unit = "secrets/11111111-1111-1111-1111-111111111111"

func oldShaped(entry record.SecretEntry) record.SecretEntry {
	entry.Unit = subscriptionSecrets
	return entry
}

// uploadShaped uploads an azure scan as a scanner of the given version would.
func (h *harness) uploadShaped(
	version string, scope, complete []record.Unit, lines []record.Line,
) ingest.Result {
	h.t.Helper()
	var out bytes.Buffer
	encoder := record.NewEncoder(&out)
	encode := func(line record.Line) {
		if err := encoder.Encode(line); err != nil {
			h.t.Fatalf("encode %s: %v", line.LineType(), err)
		}
	}
	encode(record.Header{
		Type: record.TypeHeader, Schema: record.SchemaVersion,
		Connector: record.ConnectorInfo{ID: "azure", Version: version}, Runtime: "test",
		Source: map[string]string{"tenant_id": "t"}, Scope: scope, StartedAt: h.clock,
	})
	counts := map[record.Type]int{}
	for _, line := range lines {
		encode(line)
		counts[line.LineType()]++
	}
	var assertions []record.Assertion
	for _, unit := range complete {
		assertion := record.Assertion{Unit: unit, Status: record.StatusComplete}
		assertions = append(assertions, assertion)
		encode(record.Coverage{Type: record.TypeCoverage, Assertion: assertion})
	}
	encode(record.Trailer{
		Type: record.TypeTrailer, Records: counts, Coverage: assertions,
		FinishedAt: h.clock.Add(time.Minute), Outcome: record.OutcomeComplete,
	})
	result, err := h.service.Upload(context.Background(), ingest.Upload{
		Workspace: h.workspace, Source: "tenant", Actor: "test", Stream: &out,
	})
	if err != nil {
		h.t.Fatalf("upload: %v", err)
	}
	h.clock = h.clock.Add(24 * time.Hour)
	return result
}

func (h *harness) entryStates() []string {
	h.t.Helper()
	var states []string
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		rows, err := q.ListRecords(context.Background(), db.ListRecordsParams{
			RecordType: pgtype.Text{String: string(record.TypeSecretEntry), Valid: true},
			PageSize:   100,
		})
		for _, row := range rows {
			states = append(states, row.Key+" "+row.Unit+" "+row.Presence)
		}
		return err
	})
	if err != nil {
		h.t.Fatalf("list entries: %v", err)
	}
	slices.Sort(states)
	return states
}

// A retired unit is listed as "unit retired".
func (h *harness) sourceUnits(source uuid.UUID) []string {
	h.t.Helper()
	var units []string
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		rows, err := q.ListSourceUnits(context.Background(), source)
		for _, row := range rows {
			if record.Unit(row.Unit).Kind() != "secrets" {
				continue
			}
			unit := row.Unit
			if row.Retired {
				unit += " retired"
			}
			units = append(units, unit)
		}
		return err
	})
	if err != nil {
		h.t.Fatalf("list units: %v", err)
	}
	slices.Sort(units)
	return units
}

// An old scanner can upload after the migration. Its complete read of the
// subscription covers every vault, so entries move back to its unit. Nothing
// that it did not read is marked absent or resolved. A finding is resolved only
// by a complete read of the unit in its evidence. So api-token's finding stays
// open. The next 0.4.0 scan moves the entries back to their vaults.
func TestOldScannerUploadAfterTheMigration(t *testing.T) {
	h := azureHarness(t)
	wholeKind := []record.Unit{azureDiscovery, "secrets/*"}
	perVault := []record.Unit{azureDiscovery, readableVault, lockedVault}
	h.uploadShaped("0.4.0", wholeKind, perVault, []record.Line{
		vaultSecret("db-password", readableVault, true),
		vaultSecret("old-token", readableVault, true),
		vaultSecret("api-token", lockedVault, true),
	})

	old := h.uploadShaped("0.3.0", wholeKind, []record.Unit{azureDiscovery, subscriptionSecrets},
		[]record.Line{
			oldShaped(vaultSecret("db-password", readableVault, true)),
			oldShaped(vaultSecret("api-token", lockedVault, false)),
		})
	prefix := "azure-kv-secret:"
	wantEntries := []string{
		prefix + "locked-kv.vault.azure.net/api-token " + string(subscriptionSecrets) + " present",
		prefix + "readable-kv.vault.azure.net/db-password " + string(subscriptionSecrets) + " present",
		prefix + "readable-kv.vault.azure.net/old-token " + string(readableVault) + " present",
	}
	if got := h.entryStates(); !slices.Equal(got, wantEntries) {
		t.Errorf("after the old scan, entries = %v, want %v", got, wantEntries)
	}
	wantOpen := []string{
		"credential_expired " + prefix + "locked-kv.vault.azure.net/api-token",
		"credential_expired " + prefix + "readable-kv.vault.azure.net/db-password",
		"credential_expired " + prefix + "readable-kv.vault.azure.net/old-token",
	}
	if got := h.open(); !slices.Equal(got, wantOpen) {
		t.Errorf("after the old scan, open findings = %v, want %v", got, wantOpen)
	}
	// The old scan does not list the vault units, so they are retired and keep
	// their entries.
	all := h.findings(pgtype.Bool{})
	if len(all) == 0 {
		t.Fatal("no findings after the old scan, want the three from the first scan")
	}
	source := all[0].SourceID
	wantUnits := []string{
		string(subscriptionSecrets), string(lockedVault) + " retired",
		string(readableVault) + " retired",
	}
	if got := h.sourceUnits(source); !slices.Equal(got, wantUnits) || len(old.UnseenHeld) != 0 {
		t.Errorf("after the old scan, units = %v (held %v), want %v", got, old.UnseenHeld,
			wantUnits)
	}

	next := h.uploadShaped("0.4.0", wholeKind, perVault, []record.Line{
		vaultSecret("db-password", readableVault, true),
		vaultSecret("api-token", lockedVault, false),
	})
	wantEntries = []string{
		prefix + "locked-kv.vault.azure.net/api-token " + string(lockedVault) + " present",
		prefix + "readable-kv.vault.azure.net/db-password " + string(readableVault) + " present",
		prefix + "readable-kv.vault.azure.net/old-token " + string(readableVault) + " absent",
	}
	if got := h.entryStates(); !slices.Equal(got, wantEntries) {
		t.Errorf("after the next scan, entries = %v, want %v", got, wantEntries)
	}
	wantOpen = []string{"credential_expired " + prefix + "readable-kv.vault.azure.net/db-password"}
	if got := h.open(); !slices.Equal(got, wantOpen) {
		t.Errorf("after the next scan, open findings = %v, want %v", got, wantOpen)
	}
	wantUnits = []string{
		string(subscriptionSecrets) + " retired", string(lockedVault), string(readableVault),
	}
	if got := h.sourceUnits(source); !slices.Equal(got, wantUnits) || len(next.UnseenHeld) != 0 {
		t.Errorf("after the next scan, units = %v (held %v), want %v", got, next.UnseenHeld,
			wantUnits)
	}
}
