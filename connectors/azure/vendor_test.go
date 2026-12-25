package azure

import (
	"encoding/json"
	"io/fs"
	"os"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// testdata/vendor holds Microsoft's sample responses from the Key Vault REST
// reference on Microsoft Learn (API versions 2024-11-01 and 2025-07-01). Unlike
// our own fixtures, they do not depend on our reading of the docs.

func decodeVendor(t *testing.T, name string, out any) {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS("testdata/vendor"), name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
}

func TestVendorVaultList(t *testing.T) {
	var page struct {
		Value    []vault `json:"value"`
		NextLink string  `json:"nextLink"`
	}
	decodeVendor(t, "list-vaults.json", &page)
	if len(page.Value) != 1 {
		t.Fatalf("vaults = %d, want 1", len(page.Value))
	}
	v := page.Value[0]
	s := &scan{vaultSuffix: vaultSuffix}
	if host, err := s.vaultHost(v); err != nil || host != "sample-vault.vault.azure.net" {
		t.Errorf("vaultHost = %q, %v", host, err)
	}
	if _, err := sameHost(page.NextLink, managementHost); err != nil {
		t.Errorf("Resource Manager next link refused: %v", err)
	}
	grant := policyGrant(v, v.Properties.AccessPolicies[0], unit(UnitVaults))
	if grant.Attributes["privileged"] != true {
		t.Errorf("the sample's full-permission policy is not privileged: %+v", grant)
	}
}

func TestVendorDataPlaneLists(t *testing.T) {
	v := vault{ID: "/subscriptions/s/resourceGroups/g/providers/Microsoft.KeyVault/vaults/myvault"}
	const host = "myvault.vault.azure.net"
	tests := []struct {
		file   string
		c      collection
		names  []string
		paging bool
	}{
		{"get-secrets.json", secretCollection, []string{"listsecrettest0"}, true},
		{"get-keys.json", keyCollection, []string{"sdktestkey"}, true},
		{"get-certificates.json", certificateCollection, []string{"listCert01", "listCert02"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			var page itemPage
			decodeVendor(t, tt.file, &page)
			if len(page.Value) != len(tt.names) {
				t.Fatalf("items = %d, want %d", len(page.Value), len(tt.names))
			}
			for i, it := range page.Value {
				entry, ok := entryOf(v, host, it, tt.c, unit(tt.c.unitID))
				if !ok || entry.DisplayName != tt.names[i] || entry.State != record.CredentialActive ||
					entry.CreatedAt == nil {
					t.Errorf("entry %d = %+v, want %s, active, with a creation time", i, entry, tt.names[i])
				}
			}
			next, err := sameHost(page.NextLink, host)
			if err != nil || (next != "") != tt.paging {
				t.Errorf("next link = %q, %v; want a link %v", next, err, tt.paging)
			}
		})
	}
}

// Microsoft's Get Key sample: a 2048-bit software RSA key.
func TestVendorKeyDetails(t *testing.T) {
	var bundle keyBundle
	decodeVendor(t, "get-key.json", &bundle)
	info := keyInfo(bundle.Key.Type, bundle.Key.Modulus, bundle.Key.Curve)
	if info == nil || info.Algorithm != record.KeyRSA || info.Size != 2048 ||
		info.HardwareBacked == nil || *info.HardwareBacked {
		t.Errorf("key = %+v, want a 2048-bit RSA key kept in software", info)
	}
	if len(bundle.Key.Ops) != 6 {
		t.Errorf("key_ops = %v, want the sample's six", bundle.Key.Ops)
	}
}

// Microsoft's Get Certificate sample. It is signed with SHA-1 under the old OIW
// identifier, and emails contacts instead of renewing itself.
func TestVendorCertificateDetails(t *testing.T) {
	var bundle certificateBundle
	decodeVendor(t, "get-certificate.json", &bundle)
	entry := record.SecretEntry{DisplayName: "selfSignedCert01", Attributes: map[string]any{}}
	if err := describeCertificate(bundle, &entry); err != nil {
		t.Fatalf("describe: %v", err)
	}
	certificate := entry.Certificate
	if certificate.Subject != "CN=KeyVaultTest" || certificate.Issuer != "CN=Root Agency" {
		t.Errorf("subject, issuer = %q, %q", certificate.Subject, certificate.Issuer)
	}
	if certificate.SignatureAlgorithm != "SHA1-RSA" {
		t.Errorf("signature algorithm = %q, want SHA1-RSA", certificate.SignatureAlgorithm)
	}
	if certificate.AutoRenew == nil || *certificate.AutoRenew {
		t.Errorf("auto_renew = %v, want false: the policy only emails contacts", certificate.AutoRenew)
	}
	if certificate.Renewable == nil || *certificate.Renewable {
		t.Errorf("renewable = %v, want false: its issuer is Unknown", certificate.Renewable)
	}
	key := entry.KeyInfo
	if key == nil || key.Algorithm != record.KeyRSA || key.Size != 2048 ||
		key.Exportable == nil || !*key.Exportable {
		t.Errorf("key = %+v, want an exportable 2048-bit RSA key", key)
	}
}
