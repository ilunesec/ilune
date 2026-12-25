package scanconfig_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ilunesec/ilune/sdk"
)

var conjurSignIn = sdk.SignIn{AuthMethods: []string{"conjur"}}

type fakeConjurAuthn struct {
	server *httptest.Server
	mu     sync.Mutex
	logins []string
}

func newFakeConjurAuthn(t *testing.T) *fakeConjurAuthn {
	t.Helper()
	f := &fakeConjurAuthn{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.logins = append(f.logins, r.Method+" "+r.URL.EscapedPath()+" "+string(body)+" "+
			r.Header.Get("Accept-Encoding"))
		f.mu.Unlock()
		if strings.Contains(string(body), "wrong") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("ZmFrZS10b2tlbg==\n"))
	}))
	t.Cleanup(f.server.Close)
	return f
}

func conjurSource(t *testing.T, address, credential string) string {
	t.Helper()
	return "sources:\n  c:\n    integration: conjur\n    hosts: [127.0.0.1]\n" +
		"    credential: " + credential + "\n" +
		"    settings: {url: \"" + address + "/api\", account: myorg}\n"
}

func TestConjurAPIKeyAuthenticatesOnceAndSendsTheToken(t *testing.T) {
	f := newFakeConjurAuthn(t)
	t.Setenv("ILUNE_TEST_CONJUR_KEY", "api-key-value")
	credential := "{type: conjur_api_key, login: host/ilune/scanner, " +
		"secret_env: ILUNE_TEST_CONJUR_KEY}"
	p := load(t, conjurSource(t, f.server.URL, credential)).Sources["c"]
	signer, err := p.Signer(conjurSignIn, f.server.Client().Transport)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	for range 2 {
		request := httptestRequest(t, f.server.URL+"/api/resources/myorg")
		if err := signer.Sign(request); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if got := request.Header.Get("Authorization"); got != `Token token="ZmFrZS10b2tlbg=="` {
			t.Errorf("Authorization = %q", got)
		}
	}
	want := "POST /api/authn/myorg/host%2Filune%2Fscanner/authenticate api-key-value base64"
	if len(f.logins) != 1 || f.logins[0] != want {
		t.Errorf("logins = %q, want one: %q", f.logins, want)
	}
	if err := signer.Sign(httptestRequest(t, "https://attacker.example/x")); err == nil {
		t.Error("the token was sent to another host")
	}
}

func TestConjurJWTSendsTheTokenFile(t *testing.T) {
	f := newFakeConjurAuthn(t)
	file := filepath.Join(t.TempDir(), "jwt")
	if err := os.WriteFile(file, []byte("header.claims.signature\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := load(t, conjurSource(t, f.server.URL,
		"{type: conjur_jwt, service_id: github, token_file: "+file+"}")).Sources["c"]
	signer, err := p.Signer(conjurSignIn, f.server.Client().Transport)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	if err := signer.Sign(httptestRequest(t, f.server.URL+"/api/resources/myorg")); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	want := "POST /api/authn-jwt/github/myorg/authenticate jwt=header.claims.signature base64"
	if len(f.logins) != 1 || f.logins[0] != want {
		t.Errorf("logins = %q, want %q", f.logins, want)
	}
}

func TestConjurAuthenticationFailures(t *testing.T) {
	f := newFakeConjurAuthn(t)
	t.Setenv("ILUNE_TEST_CONJUR_KEY", "wrong")
	p := load(t, conjurSource(t, f.server.URL,
		"{type: conjur_api_key, login: host/x, secret_env: ILUNE_TEST_CONJUR_KEY}")).Sources["c"]
	signer, err := p.Signer(conjurSignIn, f.server.Client().Transport)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	err = signer.Sign(httptestRequest(t, f.server.URL+"/api/resources/myorg"))
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") ||
		strings.Contains(err.Error(), "wrong") {
		t.Errorf("error = %v, want HTTP 401 without the key", err)
	}
	noScope := load(t, "sources:\n  c:\n    integration: conjur\n    hosts: [127.0.0.1]\n"+
		"    credential: {type: conjur_api_key, login: host/x, secret_env: ILUNE_TEST_CONJUR_KEY}\n")
	if _, err := noScope.Sources["c"].Signer(conjurSignIn, nil); err == nil ||
		!strings.Contains(err.Error(), "url") {
		t.Errorf("error = %v, want the missing url named", err)
	}
}
