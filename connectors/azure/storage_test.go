package azure

import (
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

const storageAccountPrefix = "azure-resource:/subscriptions/" + testSubscription +
	"/resourcegroups/storage/providers/microsoft.storage/storageaccounts/"

// Every account is recorded. Its keys are recorded only if shared keys are
// allowed, because otherwise they cannot be used even if they leak.
func TestStorageAccountsHoldTheirSharedKeys(t *testing.T) {
	res := scanSubscription(t, newFakeAzure(t))
	if got := res.coverage(t, UnitStorageAccounts); got.Status != record.StatusComplete {
		t.Fatalf("storage_accounts = %+v, want complete", got)
	}
	accounts := map[string]record.Identity{}
	keys := map[string]record.Credential{}
	for _, line := range res.lines {
		switch line := line.(type) {
		case record.Identity:
			if line.Kind == kindStorageAccount {
				accounts[line.DisplayName] = line
			}
		case record.Credential:
			keys[line.Holder.DisplayName+"/"+line.Identifiers["key_name"]] = line
		}
	}
	checkStorageAccounts(t, accounts)

	if len(keys) != 4 {
		t.Errorf("keys = %d, want two for each account that allows shared keys", len(keys))
	}
	first := keys["tbbkeys/key1"]
	account := storageAccountPrefix + "tbbkeys"
	if first.Key != namespaceStorageKey+":"+strings.TrimPrefix(account, "azure-resource:")+"/key1" ||
		first.Kind != record.CredentialKey || first.Holder.Key != account ||
		first.Holder.RefKind != record.RefResource || first.Expiry != record.ExpiryNone ||
		first.State != record.CredentialActive || first.Attributes != nil ||
		first.CreatedAt == nil || !first.CreatedAt.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("tbbkeys key1 = %+v", first)
	}
	if unset := keys["tbbnosas/key2"]; unset.CreatedAt != nil {
		t.Errorf("tbbnosas key2 = %+v, want no creation time", unset)
	}
	if _, ok := keys["tbbnokey/key1"]; ok {
		t.Error("an account that refuses shared keys was recorded as holding one")
	}
	if strings.Contains(res.raw, "SECRET-VALUE-MUST-NEVER-APPEAR") {
		t.Error("a tag from the source reached the output")
	}
}

func checkStorageAccounts(t *testing.T, accounts map[string]record.Identity) {
	t.Helper()
	if len(accounts) != 3 {
		t.Fatalf("storage accounts = %v, want all three, shared keys or not", accounts)
	}
	keys := accounts["tbbkeys"]
	if keys.Key != storageAccountPrefix+"tbbkeys" || keys.Category != record.CategoryWorkload ||
		keys.SourceState != record.SourceStateUnknown || keys.Origin != record.OriginInternal ||
		keys.CreatedAt == nil || !keys.CreatedAt.Equal(time.Date(2025, 12, 1, 10, 0, 0, 0, time.UTC)) ||
		keys.Attributes["allow_shared_key_access"] != true ||
		keys.Attributes["sas_expiration_period"] != "1.00:00:00" {
		t.Errorf("tbbkeys = %+v", keys)
	}
	nosas := accounts["tbbnosas"]
	if nosas.Attributes["allow_shared_key_access"] != true ||
		nosas.Attributes["sas_expiration_period"] != nil || nosas.CreatedAt != nil {
		t.Errorf("tbbnosas = %+v, want shared keys allowed and no SAS policy", nosas)
	}
	if nokey := accounts["tbbnokey"]; nokey.Attributes["allow_shared_key_access"] != false {
		t.Errorf("tbbnokey = %+v, want shared keys refused", nokey)
	}
}

// Check only needs to know whether the list is readable, so it reads no further
// than the first page.
func TestCheckReadsOnePageOfStorageAccounts(t *testing.T) {
	f := newFakeAzure(t)
	got := checkUnit(t, f, instanceOf(UnitStorageAccounts, testSubscription))
	if got.Access != sdk.AccessSufficient {
		t.Fatalf("storage_accounts = %+v, want sufficient", got)
	}
	var pages []string
	for page := range f.served {
		if strings.Contains(page, testSubscription+"/providers/Microsoft.Storage/") {
			pages = append(pages, page)
		}
	}
	if len(pages) != 1 {
		t.Errorf("Check read %d pages of storage accounts, want 1: %v", len(pages), pages)
	}
}
