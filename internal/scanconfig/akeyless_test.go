package scanconfig_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ilunesec/ilune/sdk"
)

var akeylessSignIn = sdk.SignIn{AuthMethods: []string{"akeyless"}}

type fakeAkeylessAuth struct {
	server *httptest.Server
	mu     sync.Mutex
	logins []map[string]string
}

func newFakeAkeylessAuth(t *testing.T) *fakeAkeylessAuth {
	t.Helper()
	f := &fakeAkeylessAuth{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var fields map[string]string
		_ = json.NewDecoder(r.Body).Decode(&fields)
		f.mu.Lock()
		f.logins = append(f.logins, fields)
		f.mu.Unlock()
		if r.URL.Path != "/auth" || fields["access-key"] == "wrong" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"token":"t-fake-akeyless"}`))
	}))
	t.Cleanup(f.server.Close)
	return f
}

func akeylessSource(f *fakeAkeylessAuth) string {
	return "sources:\n  a:\n    integration: akeyless\n    hosts: [127.0.0.1]\n" +
		"    credential: {type: akeyless_api_key, access_id: p-123, secret_env: ILUNE_TEST_AKEYLESS}\n" +
		"    settings: {api_url: \"" + f.server.URL + "\"}\n"
}

func TestAkeylessAddsTheTokenToTheBody(t *testing.T) {
	f := newFakeAkeylessAuth(t)
	t.Setenv("ILUNE_TEST_AKEYLESS", "access-key-value")
	signer, err := load(t, akeylessSource(f)).Sources["a"].Signer(akeylessSignIn,
		f.server.Client().Transport)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	for range 2 {
		request, err := http.NewRequest(http.MethodPost, //nolint:noctx // A test request.
			f.server.URL+"/list-items", strings.NewReader(`{"path":"/prod"}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := signer.Sign(request); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		data, _ := io.ReadAll(request.Body)
		var body map[string]string
		if err := json.Unmarshal(data, &body); err != nil || body["token"] != "t-fake-akeyless" ||
			body["path"] != "/prod" {
			t.Errorf("body = %s, want the path and the token", data)
		}
	}
	if len(f.logins) != 1 || f.logins[0]["access-type"] != "api_key" ||
		f.logins[0]["access-id"] != "p-123" || f.logins[0]["access-key"] != "access-key-value" {
		t.Errorf("logins = %v, want one api_key sign-in", f.logins)
	}
}

func TestAkeylessRefusesOtherHostsAndBadSignIns(t *testing.T) {
	f := newFakeAkeylessAuth(t)
	t.Setenv("ILUNE_TEST_AKEYLESS", "wrong")
	signer, err := load(t, akeylessSource(f)).Sources["a"].Signer(akeylessSignIn,
		f.server.Client().Transport)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	if err := signer.Sign(httptestRequest(t, "https://attacker.example/list-items")); err == nil ||
		!strings.Contains(err.Error(), "refused") {
		t.Errorf("error = %v, want a refusal", err)
	}
	err = signer.Sign(httptestRequest(t, f.server.URL+"/list-items"))
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") ||
		strings.Contains(err.Error(), "wrong") {
		t.Errorf("error = %v, want HTTP 401 without the key", err)
	}
}
