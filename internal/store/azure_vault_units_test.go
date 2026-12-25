package store

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const azureVaultUnits = 36

const (
	vaultSubscription = "11111111-1111-1111-1111-111111111111"
	otherSubscription = "33333333-3333-3333-3333-333333333333"
)

// The migration moves each azure entry to the unit of its vault, taken from the
// entry or else from its key. Each vault unit gets the status of its
// subscription, and findings and evidence move too. The old subscription units
// are dropped. A vault unit that already has a status keeps it. Other
// integrations are not changed. The Down section moves the entries back.
func TestAzureVaultUnitsMigration(t *testing.T) {
	ctx := context.Background()
	s, provider := storeBefore(t, azureVaultUnits)
	workspace := newWorkspace(t, s)
	runs := seedSubscriptionUnits(t, s, workspace)
	before := vaultUnitSnapshot(t, s, workspace, runs)

	if _, err := provider.UpTo(ctx, azureVaultUnits); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	want := strings.Join([]string{
		"azure-kv-key:shared-kv.vault.azure.net/signing=keys/shared-kv," +
			"azure-kv-secret:billing-kv.vault.azure.net/db-password=secrets/billing-kv," +
			"azure-kv-secret:shared-kv.vault.azure.net/legacy=secrets/shared-kv," +
			"gcp-secret:a=secrets/" + vaultSubscription,
		"azure:keys/shared-kv=partial/R2/R1/R1," +
			"azure:secrets/billing-kv=complete/R2/R1/R2," +
			"azure:secrets/shared-kv=partial/R2/R1/R1," +
			"azure:vaults/" + vaultSubscription + "=complete/R2/R1/R2," +
			"gcp:secrets/" + vaultSubscription + "=complete/R2/R1/R2",
		"finding=secrets/billing-kv evidence=secrets/billing-kv",
	}, "\n")
	if got := vaultUnitSnapshot(t, s, workspace, runs); got != want {
		t.Errorf("after the move:\n%s\nwant:\n%s", got, want)
	}

	if _, err := provider.DownTo(ctx, azureVaultUnits-1); err != nil {
		t.Fatalf("migrate down: %v", err)
	}
	// The dropped empty unit cannot be restored. The subscription's secrets unit
	// keeps only what both vaults agree on, so it is partial and has no complete
	// run.
	wantBack := strings.Replace(before,
		"azure:certificates/"+otherSubscription+"=complete/R2/R1/R2,", "", 1)
	wantBack = strings.Replace(wantBack, "azure:secrets/shared-kv=partial/R2/R1/R1,", "", 1)
	wantBack = strings.Replace(wantBack,
		"azure:secrets/"+vaultSubscription+"=complete/R2/R1/R2",
		"azure:secrets/"+vaultSubscription+"=partial/R2/R1/-", 1)
	if got := vaultUnitSnapshot(t, s, workspace, runs); got != wantBack {
		t.Errorf("after the Down section:\n%s\nwant:\n%s", got, wantBack)
	}
}

// seedSubscriptionUnits stores azure entries under subscription units, one of
// them without a vault attribute, and a finding on one entry. A gcp source has a
// unit of the same shape. It returns the names of the two runs.
func seedSubscriptionUnits(t *testing.T, s *Store, workspace uuid.UUID) map[uuid.UUID]string {
	t.Helper()
	runs := map[uuid.UUID]string{uuid.New(): "R1", uuid.New(): "R2"}
	var first, latest uuid.UUID
	for id, name := range runs {
		if name == "R1" {
			first = id
		} else {
			latest = id
		}
	}
	azure := addSource(t, s, workspace, "tenant", "azure")
	gcp := addSource(t, s, workspace, "project", "gcp")
	for _, e := range []storedEntry{
		{
			azure, "azure-kv-secret:billing-kv.vault.azure.net/db-password",
			"secrets/" + vaultSubscription, `{"vault": "billing-kv"}`, "billing-kv",
		},
		{
			azure, "azure-kv-secret:shared-kv.vault.azure.net/legacy",
			"secrets/" + vaultSubscription, `{"vault": "Shared-KV"}`, "shared-kv",
		},
		{
			azure, "azure-kv-key:shared-kv.vault.azure.net/signing",
			"keys/" + vaultSubscription, `{}`, "shared-kv",
		},
		{gcp, "gcp-secret:a", "secrets/" + vaultSubscription, `{}`, "a"},
	} {
		addEntry(t, s, workspace, e)
	}
	for _, unit := range []struct {
		source       uuid.UUID
		unit, status string
		lastComplete uuid.UUID
	}{
		{azure, "secrets/" + vaultSubscription, "complete", latest},
		{azure, "keys/" + vaultSubscription, "partial", first},
		{azure, "certificates/" + otherSubscription, "complete", latest},
		// A newer scanner already read part of shared-kv's secrets.
		{azure, "secrets/shared-kv", "partial", first},
		{azure, "vaults/" + vaultSubscription, "complete", latest},
		{gcp, "secrets/" + vaultSubscription, "complete", latest},
	} {
		idInWorkspace(t, s, workspace, `INSERT INTO unit_status (workspace_id, source_id, unit,
				last_run, last_status, first_complete_run, last_complete_run)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING source_id`,
			workspace, unit.source, unit.unit, latest, unit.status, first, unit.lastComplete)
	}
	finding := idInWorkspace(t, s, workspace, `INSERT INTO findings (workspace_id, check_id,
			severity, object_id, source_id, unit, last_run, evaluation, records)
		SELECT $1, 'credential_expired', 'high', o.id, $2, $3, $4, gen_random_uuid(), '[]'
		FROM objects o WHERE o.key = $5 RETURNING id`, workspace, azure,
		"secrets/"+vaultSubscription, latest,
		"azure-kv-secret:billing-kv.vault.azure.net/db-password")
	idInWorkspace(t, s, workspace, `INSERT INTO finding_sources (workspace_id, finding_id,
			source_id, evaluation, unit) VALUES ($1, $2, $3, gen_random_uuid(), $4)
		RETURNING finding_id`, workspace, finding, azure, "secrets/"+vaultSubscription)
	return runs
}

func addSource(t *testing.T, s *Store, workspace uuid.UUID, name, integration string) uuid.UUID {
	t.Helper()
	return idInWorkspace(t, s, workspace, `INSERT INTO sources
		(workspace_id, name, integration, config) VALUES ($1, $2, $3, '{}') RETURNING id`,
		workspace, name, integration)
}

type storedEntry struct {
	source                       uuid.UUID
	key, unit, attributes, vault string
}

func addEntry(t *testing.T, s *Store, workspace uuid.UUID, e storedEntry) {
	t.Helper()
	source, key, unit := e.source, e.key, e.unit
	content := `{"type": "secret_entry", "key": "` + key + `", "attributes": ` + e.attributes +
		`, "store": {"key": "azure-resource:/subscriptions/` + vaultSubscription +
		`/resourcegroups/g/providers/microsoft.keyvault/vaults/` + e.vault + `"}}`
	idInWorkspace(t, s, workspace, `WITH object AS (
			INSERT INTO objects (workspace_id, key) VALUES ($1, $3)),
		record AS (
			INSERT INTO records (workspace_id, source_id, record_type, key, unit, kind,
				presence, content, content_hash, version, first_seen_run, last_seen_run,
				last_seen_sequence, last_seen_at)
			VALUES ($1, $2, 'secret_entry', $3, $4, 'azure.key_vault_secret', 'present', $5,
				'\x00', 1, gen_random_uuid(), gen_random_uuid(), 1, now()))
		SELECT $2::uuid`, workspace, source, key, unit, content)
}

// vaultUnitSnapshot lists the units of the records, findings and evidence. It
// also lists each unit status as integration:unit=status/last run/first
// complete/last complete.
func vaultUnitSnapshot(
	t *testing.T, s *Store, workspace uuid.UUID, runs map[uuid.UUID]string,
) string {
	t.Helper()
	got := make([]string, 3)
	err := s.inTx(context.Background(), workspace, pgx.TxOptions{}, true, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT
			(SELECT string_agg(key || '=' || unit, ',' ORDER BY key) FROM records),
			(SELECT string_agg(s.integration || ':' || u.unit || '=' || u.last_status || '/' ||
				u.last_run || '/' || coalesce(u.first_complete_run::text, '-') || '/' ||
				coalesce(u.last_complete_run::text, '-'), ',' ORDER BY s.integration, u.unit)
			 FROM unit_status u JOIN sources s ON s.id = u.source_id),
			(SELECT 'finding=' || f.unit || ' evidence=' || fs.unit
			 FROM findings f JOIN finding_sources fs ON fs.finding_id = f.id)`,
		).Scan(&got[0], &got[1], &got[2])
	})
	if err != nil {
		t.Fatalf("read the stored units: %v", err)
	}
	snapshot := strings.Join(got, "\n")
	for id, name := range runs {
		snapshot = strings.ReplaceAll(snapshot, id.String(), name)
	}
	return snapshot
}
