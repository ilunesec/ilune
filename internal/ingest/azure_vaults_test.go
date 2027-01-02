package ingest_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/ilunesec/ilune/connectors/azure"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// newAzureHarness judges scans by what the Azure connector declares.
func newAzureHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.service.Metadata = func(id string) (sdk.Metadata, bool) {
		meta := (&azure.Connector{}).Metadata()
		meta.ID = "fake"
		meta.Namespaces = append(meta.Namespaces, "fake")
		return meta, id == meta.ID
	}
	return h
}

// azureScan is a complete scan of one subscription with the given vaults. Each has
// its secrets area in the given state, and its keys and certificates read.
func azureScan(vaults map[string]record.Status) scan {
	s := scan{}
	for _, kind := range (&azure.Connector{}).Metadata().Units {
		s.scope = append(s.scope, kind.Instance())
		switch kind.ID {
		case azure.UnitSecrets, azure.UnitKeys, azure.UnitCertificates:
			for vault, secrets := range vaults {
				status := record.StatusComplete
				if kind.ID == azure.UnitSecrets {
					status = secrets
				}
				s.extra = append(s.extra, asserted(kind.InstanceOf(vault), status))
			}
		default:
			unit := kind.Instance()
			if kind.Fanout {
				unit = kind.InstanceOf("sub-a")
			}
			s.extra = append(s.extra, asserted(unit, record.StatusComplete))
		}
	}
	return s
}

func (s scan) withSecrets(keys ...string) scan {
	for _, key := range keys {
		s.records = append(s.records, fanoutEntry("secrets/vault-a", key))
	}
	return s
}

// Azure leaves out a vault that was deleted and one that Ilune lost access to,
// without an error for either. So a missing vault proves nothing.
func TestAnAzureVaultThatIsNoLongerListedKeepsItsSecrets(t *testing.T) {
	read, refused := record.StatusComplete, record.StatusSkipped
	both := azureScan(map[string]record.Status{"vault-a": read, "vault-b": read}).
		withSecrets(vaultEntry)
	onlyB := azureScan(map[string]record.Status{"vault-b": read})
	for name, back := range map[string]struct {
		scan    scan
		secrets record.Status
	}{
		"listed again and read": {both, read},
		"listed again but refused": {
			azureScan(map[string]record.Status{"vault-a": refused, "vault-b": read}), refused,
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAzureHarness(t)
			h.mustUpload(both)
			h.wantEntry("present", "open")

			result := h.mustUpload(onlyB)
			if !slices.Contains(result.Unseen, "secrets/vault-a") || len(result.UnseenAbsent) != 0 {
				t.Errorf("unseen = %v, absent = %v, want vault-a unseen and none absent",
					result.Unseen, result.UnseenAbsent)
			}
			h.wantEntry("present", "open")

			h.mustUpload(back.scan)
			h.wantEntry("present", "open")
			if got := h.areaInstances()["secrets/vault-a"]; got != string(back.secrets) {
				t.Errorf("secrets/vault-a is %q after it is listed again, want %s", got, back.secrets)
			}
		})
	}
}

// A vault whose secrets were all read shows which of them are gone.
func TestASecretMissingFromAnAzureVaultIsMarkedAbsent(t *testing.T) {
	h := newAzureHarness(t)
	others := make([]string, 9)
	for i := range others {
		others[i] = fmt.Sprintf("fake:other-%d", i)
	}
	vault := map[string]record.Status{"vault-a": record.StatusComplete}
	h.mustUpload(azureScan(vault).withSecrets(vaultEntry).withSecrets(others...))
	h.mustUpload(azureScan(vault).withSecrets(others...))
	h.wantEntry("absent", "object_absent")
}

// The deletion threshold holds the removal of everything in an area.
func TestTheOnlySecretMissingFromAnAzureVaultIsHeld(t *testing.T) {
	h := newAzureHarness(t)
	vault := map[string]record.Status{"vault-a": record.StatusComplete}
	h.mustUpload(azureScan(vault).withSecrets(vaultEntry))
	h.mustUpload(azureScan(vault))
	h.wantEntry("present", "open")
}
