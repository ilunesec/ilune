package server_test

import (
	"net/http"
	"net/url"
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

// The values that a setup page knows replace the placeholders, and the answer
// names the variable that the entry reads its secret from.
func TestScannerEntryTakesTheValuesTheCallerKnows(t *testing.T) {
	const clientID = "0f8fad5b-d9cb-469f-a165-70867728950e"
	f := newInventoryFixture(t)
	path := f.sourcePath() + "/scanner-entry?credential_type="

	secret := f.expect(http.StatusOK, http.MethodGet,
		path+"client_secret&client_id="+clientID, aliceToken, nil)
	entry, _ := secret.body["entry"].(string)
	name, _ := secret.body["secret_env"].(string)
	if name == "" || !strings.Contains(entry, `secret_env: "`+name+`"`) ||
		!strings.Contains(entry, `client_id: "`+clientID+`"`) {
		t.Errorf("client_secret entry = %s, want the client ID and secret_env named", secret.raw)
	}

	certificate := f.expect(http.StatusOK, http.MethodGet, path+"client_certificate&client_id="+
		clientID+"&certificate_file=/etc/ilune/secrets/tenant-one.pem", aliceToken, nil)
	entry, _ = certificate.body["entry"].(string)
	if _, named := certificate.body["secret_env"]; named || strings.Contains(entry, "<") ||
		!strings.Contains(entry, `client_id: "`+clientID+`"`) ||
		!strings.Contains(entry, `certificate_file: "/etc/ilune/secrets/tenant-one.pem"`) {
		t.Errorf("certificate entry = %s, want no placeholder and no secret_env", certificate.raw)
	}

	federated := f.expect(http.StatusOK, http.MethodGet,
		path+"workload_identity&client_id="+clientID+"&token_env=ENTRA_TOKEN", aliceToken, nil)
	entry, _ = federated.body["entry"].(string)
	if strings.Contains(entry, "token_file") ||
		!strings.Contains(entry, `token_env: "ENTRA_TOKEN"`) ||
		!strings.Contains(entry, `client_id: "`+clientID+`"`) {
		t.Errorf("workload_identity entry = %s, want the client ID, token_env and no token_file",
			federated.raw)
	}
}

// A value that the type does not take, or that could change the file, is
// refused, and the answer does not repeat it.
func TestScannerEntryRefusesUnusableValues(t *testing.T) {
	f := newInventoryFixture(t)
	path := f.sourcePath() + "/scanner-entry?credential_type="
	for _, query := range []string{
		"client_secret&client_id=secret-marker",
		"client_certificate&certificate_file=a.pem%0A%20%20hosts%3A%20x",
		"client_certificate&certificate_file=%24%7BILUNE_TOKEN%7D",
		"client_certificate&certificate_file=%3Csecret-marker%3E",
		"client_certificate&certificate_file=" + strings.Repeat("a", 256),
		"workload_identity&token_env=A%0Aclient_id%3A%20x",
		"workload_identity&token_env=secret-marker",
		"workload_identity&token_env=" + strings.Repeat("A", 129),
		"client_secret&certificate_file=a.pem",
		"client_secret&token_env=ENTRA_TOKEN",
		"azure_cli&client_id=0f8fad5b-d9cb-469f-a165-70867728950e",
	} {
		got := f.expect(http.StatusBadRequest, http.MethodGet, path+query, aliceToken, nil)
		detail, _ := got.body["detail"].(string)
		_, given, _ := strings.Cut(query, "&")
		_, escaped, _ := strings.Cut(given, "=")
		value, err := url.QueryUnescape(escaped)
		if err != nil {
			t.Fatal(err)
		}
		if detail == "" || strings.Contains(detail, value) {
			t.Errorf("%s: answer repeats the value: %s", query, got.raw)
		}
	}
}
