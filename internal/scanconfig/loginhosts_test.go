package scanconfig_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

func TestTokenURLMustBeOnAListedHost(t *testing.T) {
	entry := func(hosts, tokenURL string) string {
		return "sources:\n  o:\n    integration: delinea_secret_server\n    hosts: " + hosts +
			"\n    credential: {type: oauth2_client_credentials, token_url: \"" + tokenURL +
			"\", client_id: ilune, secret_env: X}\n"
	}
	for _, tt := range []struct{ hosts, tokenURL string }{
		{"[ss.example]", "https://ss.example/oauth2/token"},
		{"[ss.example]", "https://SS.example:8443/oauth2/token"},
		{"[\"*.ss.example\"]", "https://eu.ss.example/oauth2/token"},
	} {
		if err := loadError(t, entry(tt.hosts, tt.tokenURL)); err != nil {
			t.Errorf("hosts %s, token_url %s: %v", tt.hosts, tt.tokenURL, err)
		}
	}
	for _, tt := range []struct{ hosts, tokenURL string }{
		{"[ss.example]", "https://idp.example/oauth2/token"},
		{"[\"*.ss.example\"]", "https://a.eu.ss.example/oauth2/token"},
	} {
		err := loadError(t, entry(tt.hosts, tt.tokenURL))
		if err == nil || !strings.Contains(err.Error(), "credential.token_url is on host") ||
			!strings.Contains(err.Error(), "sources.o.hosts does not list") {
			t.Errorf("hosts %s, token_url %s: error = %v, want token_url refused",
				tt.hosts, tt.tokenURL, err)
		}
	}
}

// loginSource is an entry that allows 127.0.0.1 and logs in to server. The test
// then changes hosts, so that the server is no longer allowed.
type loginSource struct {
	name   string
	signIn sdk.SignIn
	entry  func(t *testing.T, server string) string
}

func loginSources() []loginSource {
	return []loginSource{
		{"oauth2", oauth2SignIn, func(_ *testing.T, server string) string {
			return oauth2Source("{type: oauth2_password, token_url: \"" + server +
				"/token\", username: ilune-app, secret_env: ILUNE_TEST_LOGIN_SECRET}")
		}},
		{"github", githubSignIn, func(t *testing.T, server string) string {
			t.Helper()
			_, keyFile := newFakeGitHubApp(t)
			return "sources:\n  s:\n    integration: github\n    hosts: [127.0.0.1]\n" +
				"    credential: {type: github_app, app_id: \"1\", installation_id: \"2\", " +
				"private_key_file: " + keyFile + ", api_url: \"" + server + "\"}\n"
		}},
		{"vault", vaultSignIn, func(_ *testing.T, _ string) string {
			return "sources:\n  s:\n    integration: x\n    hosts: [127.0.0.1]\n" +
				"    credential: {type: vault_approle, role_id: r, " +
				"secret_env: ILUNE_TEST_LOGIN_SECRET}\n"
		}},
		{"akeyless", akeylessSignIn, func(_ *testing.T, server string) string {
			return "sources:\n  s:\n    integration: akeyless\n    hosts: [127.0.0.1]\n" +
				"    credential: {type: akeyless_api_key, access_id: p-1, " +
				"secret_env: ILUNE_TEST_LOGIN_SECRET}\n" +
				"    settings: {api_url: \"" + server + "\"}\n"
		}},
		{"conjur", conjurSignIn, func(t *testing.T, server string) string {
			t.Helper()
			return conjurSource(t, server, "{type: conjur_api_key, login: host/ilune, "+
				"secret_env: ILUNE_TEST_LOGIN_SECRET}")
		}},
	}
}

// A login carries the secret, so it must go only to a host that the entry
// lists. Signing a request to the login's own host is no exception.
func TestLoginIsRefusedOutsideHosts(t *testing.T) {
	t.Setenv("ILUNE_TEST_LOGIN_SECRET", "SECRET-VALUE-MUST-NEVER-APPEAR")
	for _, c := range loginSources() {
		t.Run(c.name, func(t *testing.T) {
			var reached atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter,
				*http.Request,
			) {
				reached.Add(1)
			}))
			t.Cleanup(server.Close)
			file := load(t, c.entry(t, server.URL))
			var p scanconfig.Source
			for _, source := range file.Sources {
				p = source
			}
			p.Hosts = []string{"ss.example"}
			signer, err := p.Signer(c.signIn, server.Client().Transport)
			if err != nil {
				t.Fatalf("Signer: %v", err)
			}
			err = signer.Sign(httptestRequest(t, server.URL+"/api/items"))
			if err == nil || !strings.Contains(err.Error(), `refused request to "127.0.0.1"`) {
				t.Errorf("Sign error = %v, want the login refused", err)
			}
			if reached.Load() != 0 {
				t.Errorf("%d requests reached a host the entry does not list", reached.Load())
			}
		})
	}
}

// authorityEntra acts as Microsoft Entra ID and records the hosts that it is
// asked for. It sends MSAL on to the authority that MSAL asked about, so a
// changed authority host shows up in the record.
func authorityEntra(hosts *[]string) http.RoundTripper {
	answer := func(request *http.Request, body string) *http.Response {
		return &http.Response{
			StatusCode: http.StatusOK, Request: request, Body: io.NopCloser(strings.NewReader(body)),
			Header: http.Header{"Content-Type": {"application/json"}},
		}
	}
	return roundTripFunc(func(request *http.Request) (*http.Response, error) {
		*hosts = append(*hosts, request.URL.Host)
		tenant := "https://" + request.URL.Host + "/11111111-1111-1111-1111-111111111111"
		switch {
		case strings.HasSuffix(request.URL.Path, "/discovery/instance"):
			authority, err := url.Parse(request.URL.Query().Get("authorization_endpoint"))
			if err != nil {
				return nil, err
			}
			return answer(request, `{"tenant_discovery_endpoint":"https://`+authority.Host+
				"/"+testGUID+`/v2.0/.well-known/openid-configuration","metadata":[]}`), nil
		case strings.HasSuffix(request.URL.Path, "/openid-configuration"):
			return answer(request, `{"token_endpoint":"`+tenant+`/oauth2/v2.0/token",`+
				`"authorization_endpoint":"`+tenant+`/oauth2/v2.0/authorize",`+
				`"issuer":"`+tenant+`/v2.0"}`), nil
		case strings.HasSuffix(request.URL.Path, "/token"):
			return answer(request, `{"access_token":"entra-token","expires_in":3600,`+
				`"token_type":"Bearer"}`), nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: request}, nil
	})
}

// entraCredentials returns the azure credentials that sign in with a secret or
// an assertion.
func entraCredentials(t *testing.T) []string {
	t.Helper()
	t.Setenv("ILUNE_TEST_SECRET", "SECRET-VALUE-MUST-NEVER-APPEAR")
	return []string{
		"{type: client_secret, client_id: c, secret_env: ILUNE_TEST_SECRET}",
		"{type: client_certificate, client_id: c, certificate_file: " + certificateFile(t) + "}",
		"{type: workload_identity, client_id: c, token_file: " +
			writeFile(t, "file.federated.token") + "}",
		"{type: workload_identity, client_id: c, token_env: ILUNE_TEST_SECRET}",
	}
}

// certificateFile writes a self-signed certificate and its key to one file, as
// client_certificate needs.
func certificateFile(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ilune-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))+
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})))
}

// An AKS workload can have these variables set to the values that keep the
// sign-in at this host. Ilune must accept them.
func TestAzureSignInStaysAtTheGlobalHost(t *testing.T) {
	t.Setenv("AZURE_AUTHORITY_HOST", "https://login.microsoftonline.com/")
	t.Setenv("MSAL_FORCE_REGION", "DisableMsalForceRegion")
	for _, credential := range entraCredentials(t) {
		var hosts []string
		base := authorityEntra(&hosts)
		p := loadSource(t, "entra", credential)
		signer, err := p.Signer(azureSignIn, base)
		if err != nil {
			t.Fatalf("Signer for %s: %v", credential, err)
		}
		if err := get(t, p.Client(signer, base), "https://127.0.0.1/items"); err != nil {
			t.Fatalf("request with %s: %v", credential, err)
		}
		if len(hosts) < 2 || hosts[len(hosts)-1] != "127.0.0.1" {
			t.Fatalf("%s: requests went to %q, want sign-in, then 127.0.0.1", credential, hosts)
		}
		for _, host := range hosts[:len(hosts)-1] {
			if host != "login.microsoftonline.com" {
				t.Errorf("%s: sign-in went to %q, want only login.microsoftonline.com",
					credential, hosts)
				break
			}
		}
	}
}

func TestAzureSignInRefusesVariablesThatMoveIt(t *testing.T) {
	for variable, value := range map[string]string{
		"AZURE_AUTHORITY_HOST":          "https://login.example/",
		"AZURE_REGIONAL_AUTHORITY_NAME": "westus",
		"MSAL_FORCE_REGION":             "westus",
	} {
		t.Run(variable, func(t *testing.T) {
			t.Setenv(variable, value)
			for _, credential := range entraCredentials(t) {
				p := loadSource(t, "entra", credential)
				_, err := p.Signer(azureSignIn, authorityEntra(new([]string)))
				if err == nil || !strings.Contains(err.Error(), variable+" is set") {
					t.Errorf("%s: Signer error = %v, want %s refused", credential, err, variable)
				}
			}
		})
	}
}
