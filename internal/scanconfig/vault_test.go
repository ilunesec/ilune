package scanconfig_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ilunesec/ilune/internal/scanconfig"
)

// fakeVaultLogin is a Vault that accepts one login and records the requests it
// gets.
type fakeVaultLogin struct {
	mu        sync.Mutex
	logins    []map[string]string
	tokens    []string
	loginPath string
	status    int
	redirect  bool
	// brokenRedirect makes the login answer with a Location that is not a URL.
	brokenRedirect bool
}

func (f *fakeVaultLogin) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodPost {
		f.loginPath = r.URL.Path
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.logins = append(f.logins, body)
		switch {
		case f.brokenRedirect:
			w.Header().Set("Location", "https://vault.example/%zz?secret_id=LOGIN-SECRET")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case f.redirect:
			http.Redirect(w, r, "https://attacker.example/login", http.StatusTemporaryRedirect)
		case f.status != 0:
			w.WriteHeader(f.status)
			_, _ = w.Write([]byte(`{"errors":["invalid role ID"]}`))
		default:
			_, _ = w.Write([]byte(`{"auth":{"client_token":"vault-token","lease_duration":3600}}`))
		}
		return
	}
	f.tokens = append(f.tokens, r.Header.Get("X-Vault-Token"))
}

func vaultClient(
	t *testing.T, credential string,
) (*fakeVaultLogin, *httptest.Server, *http.Client) {
	t.Helper()
	fake := &fakeVaultLogin{}
	server := httptest.NewTLSServer(http.HandlerFunc(fake.serve))
	t.Cleanup(server.Close)
	p := loadSource(t, "x", credential)
	signer, err := p.Signer(vaultSignIn, server.Client().Transport)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	return fake, server, p.Client(signer, server.Client().Transport)
}

func TestVaultAppRoleLogsInOnce(t *testing.T) {
	t.Setenv("ILUNE_TEST_SECRET_ID", "secret-id-value")
	fake, server, client := vaultClient(t,
		"{type: vault_approle, role_id: role-1, secret_env: ILUNE_TEST_SECRET_ID}")
	for range 3 {
		if err := get(t, client, server.URL+"/v1/sys/auth"); err != nil {
			t.Fatalf("request: %v", err)
		}
	}
	if len(fake.logins) != 1 || fake.loginPath != "/v1/auth/approle/login" {
		t.Fatalf("logins = %v at %s, want one at /v1/auth/approle/login", fake.logins,
			fake.loginPath)
	}
	if fake.logins[0]["role_id"] != "role-1" || fake.logins[0]["secret_id"] != "secret-id-value" {
		t.Errorf("login body = %v", fake.logins[0])
	}
	for _, token := range fake.tokens {
		if token != "vault-token" {
			t.Errorf("request carried token %q, want the login's", token)
		}
	}
}

// Platforms replace these tokens regularly, so Ilune must read the file at each
// login.
func TestVaultJWTReadsTheTokenFileAtLogin(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	credential := "{type: vault_jwt, mount: ci/jwt, role: ilune, token_file: " + file + "}"
	fake, server, client := vaultClient(t, credential)
	if err := os.WriteFile(file, []byte("header.payload.signature\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := get(t, client, server.URL+"/v1/sys/auth"); err != nil {
		t.Fatalf("request: %v", err)
	}
	if fake.loginPath != "/v1/auth/ci/jwt/login" ||
		fake.logins[0]["jwt"] != "header.payload.signature" || fake.logins[0]["role"] != "ilune" {
		t.Errorf("login %v at %s", fake.logins, fake.loginPath)
	}
}

func TestVaultJWTReadsTheTokenFromTheEnvironment(t *testing.T) {
	t.Setenv("ILUNE_TEST_ID_TOKEN", " header.payload.signature\n")
	fake, server, client := vaultClient(t,
		"{type: vault_jwt, role: ilune, token_env: ILUNE_TEST_ID_TOKEN}")
	if err := get(t, client, server.URL+"/v1/sys/auth"); err != nil {
		t.Fatalf("request: %v", err)
	}
	if fake.loginPath != "/v1/auth/jwt/login" || fake.logins[0]["jwt"] != "header.payload.signature" {
		t.Errorf("login %v at %s, want the trimmed token at /v1/auth/jwt/login", fake.logins,
			fake.loginPath)
	}
	_, server, client = vaultClient(t,
		"{type: vault_jwt, role: ilune, token_env: ILUNE_TEST_UNSET_ID_TOKEN}")
	err := get(t, client, server.URL+"/v1/sys/auth")
	want := "environment variable ILUNE_TEST_UNSET_ID_TOKEN is not set"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want the unset variable named", err)
	}
}

func TestVaultLoginFailures(t *testing.T) {
	t.Setenv("ILUNE_TEST_SECRET_ID", "secret-id-value")
	approle := "{type: vault_approle, role_id: r, secret_env: ILUNE_TEST_SECRET_ID}"

	t.Run("refused login", func(t *testing.T) {
		fake, server, client := vaultClient(t, approle)
		fake.status = http.StatusBadRequest
		err := get(t, client, server.URL+"/v1/sys/auth")
		if err == nil || !strings.Contains(err.Error(), "HTTP 400 invalid role ID") {
			t.Errorf("error = %v, want Vault's reason", err)
		}
		if strings.Contains(err.Error(), "secret-id-value") {
			t.Error("the error contains the secret ID")
		}
		if len(fake.tokens) != 0 {
			t.Error("a request was sent without a token")
		}
	})

	// A redirect would carry the secret ID to another host.
	t.Run("redirected login", func(t *testing.T) {
		fake, server, client := vaultClient(t, approle)
		fake.redirect = true
		err := get(t, client, server.URL+"/v1/sys/auth")
		if err == nil || !strings.HasSuffix(err.Error(), "HTTP 307") {
			t.Errorf("error = %v, want the redirect reported, not followed", err)
		}
	})

	// If net/http cannot parse a Location, it puts the Location in its error,
	// even when it does not follow redirects. Ilune's error must leave it out.
	t.Run("login redirect that is not a URL", func(t *testing.T) {
		fake, server, client := vaultClient(t, approle)
		fake.brokenRedirect = true
		err := get(t, client, server.URL+"/v1/sys/auth")
		if err == nil || strings.Contains(err.Error(), "LOGIN-SECRET") ||
			!strings.Contains(err.Error(), "HTTP 307 redirect") {
			t.Errorf("error = %v, want the status without the Location", err)
		}
	})

	t.Run("missing token file", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent")
		_, server, client := vaultClient(t,
			"{type: vault_kubernetes, role: ilune, token_file: "+missing+"}")
		err := get(t, client, server.URL+"/v1/sys/auth")
		if err == nil || !strings.Contains(err.Error(), "read token file") {
			t.Errorf("error = %v, want the unreadable file", err)
		}
	})
}

// Without token_file, Ilune reads the file that Kubernetes mounts in the pod.
func TestVaultKubernetesDefaults(t *testing.T) {
	p := loadSource(t, "x", "{type: vault_kubernetes, role: ilune}")
	if _, err := p.Signer(vaultSignIn, nil); err != nil {
		t.Errorf("Signer: %v", err)
	}
	if p.Credential.Type != scanconfig.TypeVaultKubernetes {
		t.Errorf("type = %q", p.Credential.Type)
	}
}
