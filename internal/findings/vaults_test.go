package findings_test

import (
	"slices"
	"testing"

	"github.com/ilunesec/ilune/connectors/azure"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// An azure subscription with two vaults.
const (
	azureDiscovery record.Unit = "subscriptions/tenant"
	readableVault  record.Unit = "secrets/readable-kv"
	lockedVault    record.Unit = "secrets/locked-kv"
)

func azureHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.connector = "azure"
	h.service.Metadata = func(id string) (sdk.Metadata, bool) {
		return azure.New().Metadata(), id == "azure"
	}
	h.units = []record.Unit{azureDiscovery, readableVault, lockedVault}
	return h
}

// vaultSecret returns a secret that expired before the scans, or one that is
// valid long after them.
func vaultSecret(name string, unit record.Unit, expired bool) record.SecretEntry {
	vault := string(unit)[len("secrets/"):]
	expiry := "2030-01-01T00:00:00Z"
	if expired {
		expiry = "2026-01-01T00:00:00Z"
	}
	return record.SecretEntry{
		Type: record.TypeSecretEntry, Key: "azure-kv-secret:" + vault + ".vault.azure.net/" + name,
		Unit: unit, Kind: "azure.key_vault_secret", Class: record.ClassSecret,
		Store: record.Ref{
			Key:     "azure-resource:/subscriptions/s/providers/microsoft.keyvault/vaults/" + vault,
			RefKind: record.RefResource,
		},
		DisplayName: name, Expiry: expiry, State: record.CredentialActive,
		Attributes: map[string]any{"vault": vault},
	}
}

func TestUnreadableVaultLeavesTheOtherVaultJudged(t *testing.T) {
	h := azureHarness(t)
	h.scan([]record.Line{
		vaultSecret("db-password", readableVault, true),
	}, map[record.Unit]record.Status{lockedVault: record.StatusSkipped})
	want := []string{"credential_expired azure-kv-secret:readable-kv.vault.azure.net/db-password"}
	if got := h.open(); !slices.Equal(got, want) {
		t.Errorf("open findings = %v, want %v", got, want)
	}
}

func TestFindingIsNotResolvedFromAnIncompleteVault(t *testing.T) {
	h := azureHarness(t)
	h.scan([]record.Line{
		vaultSecret("db-password", readableVault, true),
		vaultSecret("api-token", lockedVault, true),
	}, nil)
	h.scan([]record.Line{
		vaultSecret("db-password", readableVault, false),
		vaultSecret("api-token", lockedVault, false),
	}, map[record.Unit]record.Status{lockedVault: record.StatusPartial})
	want := []string{"credential_expired azure-kv-secret:locked-kv.vault.azure.net/api-token"}
	if got := h.open(); !slices.Equal(got, want) {
		t.Errorf("open findings = %v, want only the partly read vault's %v", got, want)
	}
}
