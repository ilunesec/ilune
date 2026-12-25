package server_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/access"
)

// An Operator gets a source's ilune.yaml entry, with the recommended credential
// type unless another is asked for.
func TestScannerEntry(t *testing.T) {
	f := newInventoryFixture(t)
	f.expect(http.StatusOK, http.MethodPut, f.sourcePath(), aliceToken,
		map[string]any{"enabled": true, "environment": "staging"})
	got := f.expect(http.StatusOK, http.MethodGet, f.sourcePath()+"/scanner-entry", aliceToken, nil)
	want := "tenant-one:\n  integration: \"fake\"\n  credential:\n    type: \"azure_cli\"\n" +
		"  hosts: [\"api.fake.example\"]\n  settings:\n    tenant_id: \"tenant-1\"\n" +
		"  env: \"staging\"\n"
	if got.body["entry"] != want || got.body["credential_type"] != "azure_cli" ||
		!strings.Contains(got.raw, `"workload_identity"`) {
		t.Errorf("entry = %s, want the azure_cli entry\n%s\nand every azure type", got.raw, want)
	}

	asked := f.expect(http.StatusOK, http.MethodGet,
		f.sourcePath()+"/scanner-entry?credential_type=client_secret", aliceToken, nil)
	entry, _ := asked.body["entry"].(string)
	if asked.body["credential_type"] != "client_secret" ||
		!strings.Contains(entry, `secret_env: "ILUNE_TENANT_ONE_`) {
		t.Errorf("client_secret entry = %s, want the secret named by its variable", asked.raw)
	}
}

// The entry is refused for a credential type the integration does not take,
// for settings that give no host, for a missing source and for a Viewer.
func TestScannerEntryIsRefusedWhenWrong(t *testing.T) {
	f := newInventoryFixture(t)
	path := f.sourcePath() + "/scanner-entry"
	f.expect(http.StatusBadRequest, http.MethodGet, path+"?credential_type=vault_token",
		aliceToken, nil)
	f.expect(http.StatusBadRequest, http.MethodGet, path+"?credential_type=Not-A-Type",
		aliceToken, nil)
	f.expect(http.StatusNotFound, http.MethodGet,
		"/api/v1/sources/00000000-0000-0000-0000-000000000001/scanner-entry", aliceToken, nil)

	hostless := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "hostless", "integration": "fake",
			"config": map[string]string{"tenant_id": "hostless"},
		})
	id, _ := hostless.body["id"].(string)
	f.expect(http.StatusConflict, http.MethodGet, "/api/v1/sources/"+id+"/scanner-entry",
		aliceToken, nil)

	f.setRole(bob, access.RoleViewer)
	f.expect(http.StatusForbidden, http.MethodGet, path, bobToken, nil)
	f.expect(http.StatusNoContent, http.MethodDelete, f.sourcePath(), aliceToken, nil)
	f.expect(http.StatusNotFound, http.MethodGet, path, aliceToken, nil)
}
