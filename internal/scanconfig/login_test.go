package scanconfig_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

// loginCase builds a signer that gets its token from the given server.
type loginCase struct {
	name   string
	signIn sdk.SignIn
	signer func(t *testing.T, server *httptest.Server) scanconfig.Signer
}

func loginCases() []loginCase {
	return []loginCase{
		{"oauth2", oauth2SignIn, func(t *testing.T, server *httptest.Server) scanconfig.Signer {
			t.Helper()
			t.Setenv("ILUNE_TEST_OAUTH2", "secret-value")
			p := load(t, oauth2Source("{type: oauth2_password, token_url: \""+server.URL+
				"/token\", username: ilune-app, secret_env: ILUNE_TEST_OAUTH2}")).Sources["o"]
			signer, err := p.Signer(oauth2SignIn, server.Client().Transport)
			if err != nil {
				t.Fatalf("Signer: %v", err)
			}
			return signer
		}},
		{"google", googleSignIn, func(t *testing.T, server *httptest.Server) scanconfig.Signer {
			t.Helper()
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			file := writeCredentials(t, map[string]any{
				"type": "service_account", "client_email": "ilune@project.iam.gserviceaccount.com",
				"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})),
				"private_key_id": "key-1", "token_uri": server.URL + "/token", "project_id": "project",
			})
			p := load(t, googleSourceFor(t, file)).Sources["g"]
			signer, err := p.Signer(googleSignIn, server.Client().Transport)
			if err != nil {
				t.Fatalf("Signer: %v", err)
			}
			return signer
		}},
	}
}

func TestLoginRedirectsAreNotFollowed(t *testing.T) {
	for _, c := range loginCases() {
		t.Run(c.name, func(t *testing.T) {
			var followed atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/elsewhere" {
					followed.Add(1)
					return
				}
				http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			}))
			t.Cleanup(server.Close)
			err := c.signer(t, server).Sign(httptestRequest(t, "https://ss.example/api"))
			if err == nil {
				t.Error("Sign succeeded after a redirected login")
			}
			if followed.Load() != 0 {
				t.Error("the redirect was followed, resending the login secret")
			}
		})
	}
}

func TestLoginStopsWhenTheRequestIsCancelled(t *testing.T) {
	for _, c := range loginCases() {
		t.Run(c.name, func(t *testing.T) {
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				<-release
			}))
			t.Cleanup(func() { close(release); server.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			request := httptestRequest(t, "https://ss.example/api").WithContext(ctx)
			start := time.Now()
			err := c.signer(t, server).Sign(request)
			if err == nil || time.Since(start) > 5*time.Second {
				t.Errorf("Sign = %v after %v, want an error soon after cancellation", err,
					time.Since(start))
			}
		})
	}
}
