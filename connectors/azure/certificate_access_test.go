package azure

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

const (
	// webCertKey is the entry of the certificate that addSharedCertificate
	// adds.
	webCertKey = "web-cert/azure.key_vault_certificate"
	// valueReaderRole is Key Vault Secrets User. It reads secrets, and so also
	// the private keys of certificates.
	valueReaderRole = "4633458b-17de-408a-b874-0445c86b69e6"
	// administratorRole is Key Vault Administrator, which gives access to every
	// class of entry.
	administratorRole = "00482a5a-887f-4fb3-b363-3b7fe8e74483"
)

// addSharedCertificate adds the certificate web-cert to shared-kv, with a
// secret and a key of the same name.
func addSharedCertificate(f *fakeAzure) {
	base := f.vaults["shared-kv"].URL
	data := f.fixture.Data["shared-kv"]
	data["certificates"] = [][]json.RawMessage{{json.RawMessage(
		`{"id": "` + base + `/certificates/web-cert", "attributes": {"enabled": true}}`,
	)}}
	data["secrets"][0] = append(data["secrets"][0], json.RawMessage(
		`{"id": "`+base+`/secrets/web-cert", "managed": true, "attributes": {}}`))
	data["keys"] = [][]json.RawMessage{{json.RawMessage(
		`{"kid": "` + base + `/keys/web-cert", "managed": true, "attributes": {}}`,
	)}}
	if f.fixture.Items["shared-kv"] == nil {
		f.fixture.Items["shared-kv"] = map[string]json.RawMessage{}
	}
	described := f.fixture.Items["billing-kv"]["certificates/tls-cert"]
	f.fixture.Items["shared-kv"]["certificates/web-cert"] = described
}

// A certificate's private key is read through the secret of the same name, so a
// certificate in an RBAC vault is reached through that secret too. The key of
// the same name is not one of its scopes.
func TestCertificateListsItsBackingSecret(t *testing.T) {
	f := newFakeAzure(t)
	addSharedCertificate(f)
	scopes := scanSubscription(t, f).entries()[webCertKey].AccessScopes
	want := []string{
		sharedVault + "/certificates/web-cert", sharedVault + "/secrets/web-cert",
		sharedVault, sharedGroup, "azure-resource:/subscriptions/" + testSubscription,
		"azure-resource:/providers/microsoft.management/managementgroups/root",
	}
	if !slices.Equal(scopes, want) {
		t.Errorf("web-cert scopes = %v, want %v", scopes, want)
	}
}

// A grant gives access only if it points at one of the entry's scopes and
// covers its class. A secret-reading role on a certificate's backing secret
// does both.
func TestRoleOnBackingSecretReachesCertificate(t *testing.T) {
	tests := []struct {
		name, role, scope string
		reaches           bool
	}{
		{"secret reader on the backing secret", valueReaderRole, "/secrets/web-cert", true},
		{"secret reader on another secret", valueReaderRole, "/secrets/web-cert-old", false},
		{"crypto user on the backing key", cryptoUserRole, "/keys/web-cert", false},
		// The role gives access to certificates, but on the key it cannot read
		// the secret that holds the private key.
		{"administrator on the backing key", administratorRole, "/keys/web-cert", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAzure(t)
			addSharedCertificate(f)
			addRoleAssignment(t, f, "ra-test", tt.role, sharedVaultScope+tt.scope)
			res := scanSubscription(t, f)
			cert := res.entries()[webCertKey]
			grant, ok := grantByID(res, "ra-test")
			if !ok {
				t.Fatal("the role assignment was not recorded")
			}
			reaches := slices.Contains(cert.AccessScopes, grant.To.Key) &&
				slices.Contains(grant.Access, cert.Class)
			if reaches != tt.reaches {
				t.Errorf("grant on %s, access %v, reaches web-cert with scopes %v: %v, want %v",
					grant.To.Key, grant.Access, cert.AccessScopes, reaches, tt.reaches)
			}
		})
	}
}

func grantByID(res scanResult, id string) (record.Relationship, bool) {
	for _, grant := range res.relationships(UnitRoleAssignments) {
		if strings.HasSuffix(grant.Key, "/"+id) {
			return grant, true
		}
	}
	return record.Relationship{}, false
}

// A role whose definition Ilune could not read, on the certificate's secret, may
// read the private key, so access is not worked out. Such a role on the key
// cannot read the secret, so it changes nothing.
func TestUnjudgedRoleOnBackingSecretLeavesCertificateNotWorkedOut(t *testing.T) {
	tests := []struct {
		name, scope  string
		notWorkedOut bool
	}{
		{"on the backing secret", "/secrets/web-cert", true},
		{"on the backing key", "/keys/web-cert", false},
		{"on another secret", "/secrets/web-cert-old", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAzure(t)
			addSharedCertificate(f)
			addRoleAssignment(t, f, "ra-test", unreadableRole, sharedVaultScope+tt.scope)
			res := scanSubscription(t, f)
			cert := res.entries()[webCertKey]
			if got := cert.AccessScopes == nil; got != tt.notWorkedOut {
				t.Errorf("web-cert scopes = %v, want none: %v", cert.AccessScopes, tt.notWorkedOut)
			}
			got := res.coverageOf(t, inVault(UnitCertificates, "shared-kv"))
			if got.Status != record.StatusComplete {
				t.Errorf("certificates = %+v, want complete", got)
			}
			checkCertificateWarning(t, res, tt.notWorkedOut)
		})
	}
}

func checkCertificateWarning(t *testing.T, res scanResult, notWorkedOut bool) {
	t.Helper()
	var warned []record.Warning
	for _, w := range res.warnings() {
		if w.Code == "entry_access_unknown" {
			warned = append(warned, w)
		}
	}
	want := 0
	if notWorkedOut {
		want = 1
	}
	if len(warned) != want {
		t.Fatalf("entry_access_unknown warnings = %+v, want %d", warned, want)
	}
	if notWorkedOut && (warned[0].Unit != inVault(UnitCertificates, "shared-kv") ||
		!strings.Contains(warned[0].Message, "web-cert")) {
		t.Errorf("warning = %+v, want one on certificates naming web-cert", warned[0])
	}
}
