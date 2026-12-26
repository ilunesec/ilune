package scanconfig_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

var githubSignIn = sdk.SignIn{AuthMethods: []string{"github"}}

// fakeGitHubApp issues an installation token only for a correctly signed JWT.
type fakeGitHubApp struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	issued int
}

func newFakeGitHubApp(t *testing.T) (*fakeGitHubApp, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeGitHubApp{key: key}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve(t)))
	t.Cleanup(f.server.Close)
	keyFile := filepath.Join(t.TempDir(), "app.pem")
	block := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	if err := os.WriteFile(keyFile, block, 0o600); err != nil {
		t.Fatal(err)
	}
	return f, keyFile
}

func (f *fakeGitHubApp) serve(t *testing.T) func(http.ResponseWriter, *http.Request) {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/app/installations/456/access_tokens" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
		signature, _ := base64.RawURLEncoding.DecodeString(parts[len(parts)-1])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if len(parts) != 3 ||
			rsa.VerifyPKCS1v15(&f.key.PublicKey, crypto.SHA256, digest[:], signature) != nil {
			t.Error("the App JWT is not signed with the App's key")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var claims struct {
			Iss string `json:"iss"`
			Iat int64  `json:"iat"`
			Exp int64  `json:"exp"`
		}
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(payload, &claims)
		if claims.Iss != "123" || claims.Exp-claims.Iat > 600 {
			t.Errorf("claims = %+v, want iss 123 and at most ten minutes", claims)
		}
		f.mu.Lock()
		f.issued++
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"token":"ghs_installation","expires_at":%q}`,
			time.Now().Add(time.Hour).Format(time.RFC3339))
	}
}

func githubSource(t *testing.T, apiURL, keyFile string) scanconfig.Source {
	t.Helper()
	return load(t, "sources:\n  g:\n    integration: github\n    hosts: [127.0.0.1]\n"+
		"    credential: {type: github_app, app_id: \"123\", installation_id: \"456\", "+
		"private_key_file: "+keyFile+", api_url: \""+apiURL+"\"}\n").Sources["g"]
}

func TestGitHubAppSignsInOnceAndSendsTheInstallationToken(t *testing.T) {
	f, keyFile := newFakeGitHubApp(t)
	p := githubSource(t, f.server.URL, keyFile)
	signer, err := p.Signer(githubSignIn, f.server.Client().Transport)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	for range 3 {
		request := httptestRequest(t, f.server.URL+"/orgs/acme/installations")
		if err := signer.Sign(request); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if got := request.Header.Get("Authorization"); got != "Bearer ghs_installation" {
			t.Errorf("Authorization = %q", got)
		}
	}
	if f.issued != 1 {
		t.Errorf("installation tokens issued = %d, want 1 (cached)", f.issued)
	}
}

func TestGitHubAppRefusesOtherHosts(t *testing.T) {
	f, keyFile := newFakeGitHubApp(t)
	p := githubSource(t, f.server.URL, keyFile)
	signer, err := p.Signer(githubSignIn, f.server.Client().Transport)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	err = signer.Sign(httptestRequest(t, "https://attacker.example/x"))
	if err == nil || !strings.Contains(err.Error(), "refused") || f.issued != 0 {
		t.Errorf("error = %v after %d sign-ins, want a refusal before any sign-in", err, f.issued)
	}
}

func TestGitHubAppSettingsAndKeyAreChecked(t *testing.T) {
	notKey := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(notKey, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := githubSource(t, "https://api.github.com", notKey)
	if _, err := p.Signer(githubSignIn, nil); err == nil ||
		!strings.Contains(err.Error(), "no PEM key") {
		t.Errorf("error = %v, want the bad key named", err)
	}
	for credential, want := range map[string]string{
		"{type: github_app, installation_id: \"1\", private_key_file: k}":            "app_id",
		"{type: github_app, app_id: x, installation_id: \"1\", private_key_file: k}": "not a number",
		"{type: github_app, app_id: \"1\", installation_id: \"1\", private_key_file: k, " +
			"api_url: \"http://api.github.com\"}": "https",
	} {
		path := writeFile(t, "sources:\n  g:\n    integration: github\n    hosts: [api.github.com]\n"+
			"    credential: "+credential+"\n")
		_, _, err := scanconfig.Load(path, options())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("credential %s: error = %v, want %q", credential, err, want)
		}
	}
}

func TestGitHubAppNamesAppIDWhenBothIDsAreInvalid(t *testing.T) {
	path := writeFile(t, "sources:\n  g:\n    integration: github\n    hosts: [api.github.com]\n"+
		"    credential: {type: github_app, app_id: x, installation_id: y, private_key_file: k}\n")
	// Go changes a map's order between loops, but 20 loads can still pass by
	// luck. 200 loads are enough to catch a wrong order.
	for range 200 {
		_, _, err := scanconfig.Load(path, options())
		if err == nil || !strings.Contains(err.Error(), `app_id "x"`) ||
			strings.Contains(err.Error(), "installation_id") {
			t.Fatalf("error = %v, want only app_id named", err)
		}
	}
}

func httptestRequest(t *testing.T, url string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, url, nil) //nolint:noctx // A test request.
	if err != nil {
		t.Fatal(err)
	}
	return request
}
