package scanconfig_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

var googleSignIn = sdk.SignIn{AuthMethods: []string{"google"}}

type fakeGoogleToken struct {
	server *httptest.Server
	mu     sync.Mutex
	issued int
}

func newFakeGoogleToken(t *testing.T) *fakeGoogleToken {
	t.Helper()
	f := &fakeGoogleToken{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("assertion") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.issued++
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"fake-google-access-token","expires_in":3600,`+
			`"token_type":"Bearer"}`)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func writeCredentials(t *testing.T, content map[string]any) string {
	t.Helper()
	data, err := json.Marshal(content)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// serviceAccountFile writes a service account key that signs in at tokenURI.
func serviceAccountFile(t *testing.T, tokenURI string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return writeCredentials(t, map[string]any{
		"type": "service_account", "client_email": "ilune@project.iam.gserviceaccount.com",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})),
		"private_key_id": "key-1", "token_uri": tokenURI, "project_id": "project",
	})
}

func googleSourceFor(t *testing.T, file string) string {
	t.Helper()
	return "sources:\n  g:\n    integration: gcp\n" +
		"    hosts: [secretmanager.googleapis.com]\n" +
		"    credential: {type: google_default, credentials_file: " + file + "}\n"
}

func TestGoogleServiceAccountKeySignsWithACachedToken(t *testing.T) {
	f := newFakeGoogleToken(t)
	file := serviceAccountFile(t, f.server.URL+"/token")
	p := load(t, googleSourceFor(t, file)).Sources["g"]
	signer, err := p.Signer(googleSignIn, f.server.Client().Transport)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	for range 2 {
		request := httptestRequest(t, "https://secretmanager.googleapis.com/v1/projects/p/secrets")
		if err := signer.Sign(request); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if got := request.Header.Get("Authorization"); got != "Bearer fake-google-access-token" {
			t.Errorf("Authorization = %q", got)
		}
	}
	if f.issued != 1 {
		t.Errorf("tokens issued = %d, want 1 (reused)", f.issued)
	}
}

func TestGoogleRefusesOtherCredentialFiles(t *testing.T) {
	notJSON := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(notJSON, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, file := range map[string]string{
		"a person's login": writeCredentials(t, map[string]any{"type": "authorized_user"}),
		"not JSON":         notJSON,
	} {
		p := load(t, googleSourceFor(t, file)).Sources["g"]
		if _, err := p.Signer(googleSignIn, nil); err == nil ||
			!strings.Contains(err.Error(), "is not a service_account") {
			t.Errorf("%s: error = %v, want the file refused", name, err)
		}
	}
}
