package scanconfig_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

var oauth2SignIn = sdk.SignIn{AuthMethods: []string{"oauth2"}}

type fakeTokenEndpoint struct {
	server *httptest.Server
	mu     sync.Mutex
	grants []string
}

func newFakeTokenEndpoint(t *testing.T) *fakeTokenEndpoint {
	t.Helper()
	f := &fakeTokenEndpoint{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		user, _, _ := r.BasicAuth()
		f.mu.Lock()
		f.grants = append(f.grants, r.PostForm.Get("grant_type")+" "+r.PostForm.Get("username")+
			r.PostForm.Get("client_id")+user)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		//nolint:gosec // G101: a fake token answer in a test, not a credential.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fake-oauth2-token", "token_type": "bearer", "expires_in": 1200,
		})
	}))
	t.Cleanup(f.server.Close)
	return f
}

func oauth2Source(credential string) string {
	return "sources:\n  o:\n    integration: delinea_secret_server\n" +
		"    hosts: [ss.example, 127.0.0.1]\n" +
		"    credential: " + credential + "\n"
}

func TestOAuth2GrantsSignAndReuseTheToken(t *testing.T) {
	f := newFakeTokenEndpoint(t)
	t.Setenv("ILUNE_TEST_OAUTH2", "secret-value")
	for credential, want := range map[string]string{
		"{type: oauth2_password, token_url: \"" + f.server.URL + "/oauth2/token\", " +
			"username: ilune-app, secret_env: ILUNE_TEST_OAUTH2}": "password ilune-app",
		"{type: oauth2_client_credentials, token_url: \"" + f.server.URL + "/token\", " +
			"client_id: ilune, secret_env: ILUNE_TEST_OAUTH2}": "client_credentials ilune",
	} {
		f.grants = nil
		p := load(t, oauth2Source(credential)).Sources["o"]
		signer, err := p.Signer(oauth2SignIn, f.server.Client().Transport)
		if err != nil {
			t.Fatalf("Signer: %v", err)
		}
		for range 2 {
			request := httptestRequest(t, "https://ss.example/SecretServer/api/v1/secrets")
			if err := signer.Sign(request); err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if got := request.Header.Get("Authorization"); got != "Bearer fake-oauth2-token" {
				t.Errorf("Authorization = %q", got)
			}
		}
		if len(f.grants) != 1 || f.grants[0] != want {
			t.Errorf("grants = %q, want one %q", f.grants, want)
		}
	}
}

// If the token endpoint is on another host, its failure says nothing about the
// source. If they share a host, the source itself is failing.
func TestOAuth2TokenEndpointDownIsMarkedOnlyElsewhere(t *testing.T) {
	stopped := httptest.NewTLSServer(http.NotFoundHandler())
	stopped.Close()
	t.Setenv("ILUNE_TEST_OAUTH2", "secret-value")
	credential := "{type: oauth2_client_credentials, token_url: \"" + stopped.URL + "/token\", " +
		"client_id: ilune, secret_env: ILUNE_TEST_OAUTH2}"
	p := load(t, oauth2Source(credential)).Sources["o"]
	for target, marked := range map[string]bool{
		"https://ss.example/SecretServer/api/v1/secrets": true,
		"https://127.0.0.1/SecretServer/api/v1/secrets":  false,
	} {
		signer, err := p.Signer(oauth2SignIn, nil)
		if err != nil {
			t.Fatalf("Signer: %v", err)
		}
		err = signer.Sign(httptestRequest(t, target))
		if err == nil || errors.As(err, new(*fetch.SignInError)) != marked {
			t.Errorf("%s: Sign error = %v, want marked as a sign-in failure: %v", target, err, marked)
		}
	}
}

func TestOAuth2SettingsAreChecked(t *testing.T) {
	for credential, want := range map[string]string{
		"{type: oauth2_password, token_url: \"https://ss.example/t\", secret_env: X}": "username",
		"{type: oauth2_client_credentials, token_url: \"http://ss.example/t\", client_id: c, " +
			"secret_env: X}": "https",
	} {
		err := loadError(t, oauth2Source(credential))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("credential %s: error = %v, want %q", credential, err, want)
		}
	}
}
