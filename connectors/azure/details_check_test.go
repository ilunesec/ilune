package azure

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ilunesec/ilune/sdk"
)

// In the fixture, billing-kv uses access policies and has a key and a
// certificate. shared-kv has neither.
func TestCheckTriesTheDetailsOfKeysAndCertificates(t *testing.T) {
	const cannot = "the names can be read, but not the details"
	for unitID, item := range map[string]struct{ object, name string }{
		UnitKeys:         {"keys", "signing-key"},
		UnitCertificates: {"certificates", "tls-cert"},
	} {
		tests := map[string]struct {
			status int
			code   string
			want   vaultExpect
		}{
			"read": {want: vaultExpect{access: sdk.AccessSufficient}},
			"refused": {
				status: http.StatusForbidden, code: codeAccessDenied,
				want: vaultExpect{
					access: sdk.AccessSufficient,
					detail: []string{cannot, "Add " + item.object + "/get"},
				},
			},
			"firewall": {
				status: http.StatusForbidden, code: codeFirewall,
				want: vaultExpect{access: sdk.AccessInsufficient, detail: []string{"firewall refused"}},
			},
			"server error": {
				status: http.StatusInternalServerError,
				want: vaultExpect{
					access: sdk.AccessUndetermined, detail: []string{"HTTP 500"},
					notInIt: []string{item.name},
				},
			},
		}
		for name, tt := range tests {
			t.Run(unitID+" "+name, func(t *testing.T) {
				f := newFakeAzure(t)
				if tt.status != 0 {
					target := "billing-kv/" + item.object + "/" + item.name
					f.refuse(target, tt.code)
					f.fail(target, tt.status)
				}
				predictions := checkAll(t, f)
				checkVault(t, predictions, inVault(unitID, "billing-kv"), tt.want)
				checkVault(t, predictions, inVault(unitID, "shared-kv"), vaultExpect{
					access: sdk.AccessSufficient,
					detail: []string{"reading the details was not tried"},
				})
			})
		}
	}
}

// A certificate's key is in the key list, but a scan reads no details of it.
// The first key that a scan records may be on a later page.
func TestCheckSkipsTheKeysOfCertificates(t *testing.T) {
	f := newFakeAzure(t)
	pages := f.fixture.Data["billing-kv"]["keys"]
	managed, own := pages[0][1], pages[0][0]
	f.fixture.Data["billing-kv"]["keys"] = [][]json.RawMessage{{managed}, {}, {own}}
	f.refuse("billing-kv/keys/signing-key", codeAccessDenied)
	checkVault(t, checkAll(t, f), inVault(UnitKeys, "billing-kv"), vaultExpect{
		access: sdk.AccessSufficient, detail: []string{"not the details"},
	})
}

func TestCheckNeverAsksForASecret(t *testing.T) {
	f := newFakeAzure(t)
	var paths []string
	client := *f.client()
	client.Transport = pathRecorder{next: client.Transport, mu: &sync.Mutex{}, paths: &paths}
	if _, err := testConnector(f).Check(t.Context(), sdk.Request{
		Config: testConfig(), HTTP: &client,
	}); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, path := range paths {
		if strings.HasPrefix(path, "/secrets/") {
			t.Errorf("Check asked for %s", path)
		}
	}
}

// A name comes from the source. It must stay one part of the address, and out
// of what Check says.
func TestCheckKeepsAnItemsNameOutOfTheAddressAndTheOutput(t *testing.T) {
	const name = "x%3Fa=1%23b%0Ainsufficient"
	const decoded = "x?a=1#b\ninsufficient"
	f := newFakeAzure(t)
	f.fixture.Data["billing-kv"]["keys"] = [][]json.RawMessage{{json.RawMessage(
		`{"kid": "https://billing-kv/keys/` + name + `"}`)}}
	f.fail("billing-kv/keys/"+decoded, http.StatusInternalServerError)
	var paths []string
	client := *f.client()
	client.Transport = pathRecorder{next: client.Transport, mu: &sync.Mutex{}, paths: &paths}
	predictions, err := testConnector(f).Check(t.Context(), sdk.Request{
		Config: testConfig(), HTTP: &client,
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	asked := false
	for _, path := range paths {
		asked = asked || path == "/keys/"+decoded
	}
	if !asked {
		t.Errorf("paths = %q, want the whole name as one part of the address", paths)
	}
	for _, p := range predictions {
		if p.Unit == inVault(UnitKeys, "billing-kv") && (p.Access != sdk.AccessUndetermined ||
			strings.Contains(p.Detail, "x?a") || strings.Contains(p.Detail, "\n")) {
			t.Errorf("keys = %+v, want undetermined without the item's name", p)
		}
	}
}
