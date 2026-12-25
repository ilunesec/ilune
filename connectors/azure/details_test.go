package azure

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

const (
	billingVault = "azure-resource:/subscriptions/" + testSubscription +
		"/resourcegroups/billing/providers/microsoft.keyvault/vaults/billing-kv"
	sharedGroup = "azure-resource:/subscriptions/" + testSubscription + "/resourcegroups/shared"
	sharedVault = sharedGroup + "/providers/microsoft.keyvault/vaults/shared-kv"
)

func TestKeysAndCertificatesAreDescribed(t *testing.T) {
	res := scanSubscription(t, newFakeAzure(t))
	entries := res.entries()

	key := entries["signing-key/azure.key_vault_key"]
	if key.Class != record.ClassKey || key.KeyInfo == nil ||
		key.KeyInfo.Algorithm != record.KeyRSA || key.KeyInfo.Size != 2048 ||
		!isTrue(key.KeyInfo.HardwareBacked) || !isFalse(key.KeyInfo.Exportable) {
		t.Errorf("signing-key = %+v %+v, want a 2048-bit RSA key kept in an HSM", key, key.KeyInfo)
	}
	if !slices.Equal(toStrings(key.Attributes["key_ops"]), []string{"sign", "verify"}) ||
		key.Attributes["recovery_level"] != "Recoverable" {
		t.Errorf("signing-key attributes = %v", key.Attributes)
	}

	cert := entries["tls-cert/azure.key_vault_certificate"]
	details := cert.Certificate
	if cert.Class != record.ClassCertificate || details == nil {
		t.Fatalf("tls-cert = %+v, want a certificate with details", cert)
	}
	if details.Subject != "CN=api.billing.example,O=Billing" || details.Issuer != details.Subject ||
		details.SignatureAlgorithm != "ECDSA-SHA256" || !isTrue(details.AutoRenew) ||
		!isTrue(details.Renewable) ||
		!slices.Equal(details.AltNames, []string{"api.billing.example", "www.billing.example"}) {
		t.Errorf("tls-cert certificate = %+v", details)
	}
	if info := cert.KeyInfo; info == nil || info.Algorithm != record.KeyEC ||
		info.Curve != "P-256" || !isTrue(info.HardwareBacked) || !isFalse(info.Exportable) {
		t.Errorf("tls-cert key = %+v, want a P-256 key kept in an HSM", info)
	}

	if secret := entries["db-password/azure.key_vault_secret"]; secret.Class != record.ClassSecret ||
		secret.KeyInfo != nil || secret.Certificate != nil {
		t.Errorf("db-password = %+v, want a secret with no key or certificate", secret)
	}
}

func isTrue(flag *bool) bool  { return flag != nil && *flag }
func isFalse(flag *bool) bool { return flag != nil && !*flag }

func TestEntriesListTheScopesThatReachThem(t *testing.T) {
	entries := scanSubscription(t, newFakeAzure(t)).entries()
	if got := entries["db-password/azure.key_vault_secret"].AccessScopes; !slices.Equal(
		got, []string{billingVault}) {
		t.Errorf("db-password scopes = %v, want only its access-policy vault", got)
	}
	want := []string{
		sharedVault + "/secrets/legacy-secret", sharedVault, sharedGroup,
		"azure-resource:/subscriptions/" + testSubscription,
		"azure-resource:/providers/microsoft.management/managementgroups/root",
	}
	if got := entries["legacy-secret/azure.key_vault_secret"].AccessScopes; !slices.Equal(got, want) {
		t.Errorf("legacy-secret scopes = %v, want %v", got, want)
	}
}

func TestGrantsSayWhichEntriesTheyAccess(t *testing.T) {
	res := scanSubscription(t, newFakeAzure(t))
	policies := res.relationships(UnitVaults)
	if got := policies[0].Access; !slices.Equal(got,
		[]record.EntryClass{record.ClassSecret, record.ClassCertificate}) {
		t.Errorf("secrets get policy access = %v, want secrets and certificates", got)
	}
	if got := policies[1].Access; got != nil {
		t.Errorf("list-only policy access = %v, want nothing", got)
	}
	access := map[string][]record.EntryClass{}
	for _, grant := range res.relationships(UnitRoleAssignments) {
		access[grant.Key[strings.LastIndex(grant.Key, "/")+1:]] = grant.Access
	}
	if got := access["ra-vault-admin"]; got != nil {
		t.Errorf("Key Vault Administrator on an access-policy vault gives access to %v, "+
			"want nothing", got)
	}
	if got := access["ra-secrets-user-rg"]; !slices.Equal(got,
		[]record.EntryClass{record.ClassSecret, record.ClassCertificate}) {
		t.Errorf("Key Vault Secrets User on a group gives access to %v, "+
			"want secrets and certificates", got)
	}
	if got := access["ra-owner-rg"]; got != nil {
		t.Errorf("Owner gives access to %v, want nothing: it has no data actions", got)
	}
}

func TestEntryWithoutGetIsRecordedAndWarned(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("billing-kv/keys/signing-key", http.StatusForbidden)
	res := scanSubscription(t, f)
	key, ok := res.entries()["signing-key/azure.key_vault_key"]
	if !ok || key.KeyInfo != nil {
		t.Errorf("signing-key = %+v, %v; want it recorded without details", key, ok)
	}
	if got := res.coverageOf(t, inVault(UnitKeys, "billing-kv")).Status; got != record.StatusComplete {
		t.Errorf("keys = %s, want complete: only optional details are missing", got)
	}
	warned := slices.ContainsFunc(res.warnings(), func(w record.Warning) bool {
		return w.Code == "entry_details_unreadable" && w.Unit == inVault(UnitKeys, "billing-kv") &&
			w.Count == 1 &&
			strings.Contains(w.Message, "billing-kv")
	})
	if !warned {
		t.Errorf("warnings = %+v, want one naming billing-kv's keys", res.warnings())
	}
}

func TestEntryDetailsServerErrorLeavesTheUnitPartial(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("billing-kv/certificates/tls-cert", http.StatusInternalServerError)
	res := scanSubscription(t, f)
	if _, ok := res.entries()["tls-cert/azure.key_vault_certificate"]; !ok {
		t.Error("tls-cert is missing; a failed detail read must not drop the entry")
	}
	got := res.coverageOf(t, inVault(UnitCertificates, "billing-kv")).Status
	if got != record.StatusPartial {
		t.Errorf("certificates = %s, want partial", got)
	}
}

func (r scanResult) warnings() []record.Warning {
	var warnings []record.Warning
	for _, line := range r.lines {
		if w, ok := line.(record.Warning); ok {
			warnings = append(warnings, w)
		}
	}
	return warnings
}

func TestRolesOnVaultsGiveNoAccessWhenVaultsAreUnknown(t *testing.T) {
	f := newFakeAzure(t)
	f.fail("arm-vaults", http.StatusForbidden)
	access := map[string][]record.EntryClass{}
	for _, grant := range scanSubscription(t, f).relationships(UnitRoleAssignments) {
		access[grant.Key[strings.LastIndex(grant.Key, "/")+1:]] = grant.Access
	}
	if got, ok := access["ra-vault-admin"]; !ok {
		t.Error("the Key Vault Administrator assignment is missing")
	} else if got != nil {
		t.Errorf("Key Vault Administrator on an unknown vault gives access to %v, "+
			"want nothing", got)
	}
	if got := access["ra-secrets-user-rg"]; !slices.Equal(got,
		[]record.EntryClass{record.ClassSecret, record.ClassCertificate}) {
		t.Errorf("Key Vault Secrets User on a group gives access to %v, "+
			"want secrets and certificates", got)
	}
}
