package scanconfig_test

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

// If a redirect has a broken Location, the error must not show it. Azure
// sign-in gets this protection from the source's transport.
func TestAzureSignInUsesTheSourceTransport(t *testing.T) {
	t.Setenv("ILUNE_TEST_SECRET", "not-a-real-secret")
	var calls atomic.Int32
	base := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{
			StatusCode: http.StatusFound, Body: http.NoBody, Request: request,
			Header: http.Header{"Location": {"https://login.example/%zz?code=AZURE-CODE"}},
		}, nil
	})
	p := loadSource(t, "entra", "{type: client_secret, client_id: c, secret_env: ILUNE_TEST_SECRET}")
	signer, err := p.Signer(azureSignIn, base)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	err = get(t, p.Client(signer, base), "https://127.0.0.1/items")
	if calls.Load() == 0 {
		t.Fatalf("error = %v; the sign-in never used the source's transport", err)
	}
	if err == nil || strings.Contains(err.Error(), "AZURE-CODE") ||
		!strings.Contains(err.Error(), "HTTP 302 redirect") {
		t.Errorf("error = %v, want the status without the Location", err)
	}
	// The SDK makes two different requests here. More than two means that it
	// retried one, only to get the same redirect again.
	if calls.Load() > 2 {
		t.Errorf("calls = %d, want at most 2: the SDK retried a redirect that would "+
			"come back", calls.Load())
	}
}

// fakeEntra acts as Microsoft Entra ID and records the client_assertion of each
// token request.
func fakeEntra(t *testing.T, assertions *[]string) http.RoundTripper {
	t.Helper()
	const tenant = "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111"
	answer := func(request *http.Request, body string) *http.Response {
		return &http.Response{
			StatusCode: http.StatusOK, Request: request, Body: io.NopCloser(strings.NewReader(body)),
			Header: http.Header{"Content-Type": {"application/json"}},
		}
	}
	return roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(request.URL.Path, "/discovery/instance"):
			return answer(request, `{"tenant_discovery_endpoint":"`+tenant+
				`/v2.0/.well-known/openid-configuration","metadata":[]}`), nil
		case strings.HasSuffix(request.URL.Path, "/openid-configuration"):
			return answer(request, `{"token_endpoint":"`+tenant+`/oauth2/v2.0/token",`+
				`"authorization_endpoint":"`+tenant+`/oauth2/v2.0/authorize",`+
				`"issuer":"`+tenant+`/v2.0"}`), nil
		case strings.HasSuffix(request.URL.Path, "/token"):
			if err := request.ParseForm(); err != nil {
				return nil, err
			}
			*assertions = append(*assertions, request.PostForm.Get("client_assertion"))
			return answer(request, `{"access_token":"entra-token","expires_in":3600,`+
				`"token_type":"Bearer"}`), nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: request}, nil
	})
}

// The token comes from a file in Kubernetes, and from an environment variable
// in CI.
func TestWorkloadIdentitySendsTheFederatedToken(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("file.federated.token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ILUNE_TEST_ID_TOKEN", "env.federated.token\n")
	for credential, want := range map[string]string{
		"{type: workload_identity, client_id: c, token_file: " + file + "}":       "file.federated.token",
		"{type: workload_identity, client_id: c, token_env: ILUNE_TEST_ID_TOKEN}": "env.federated.token",
	} {
		var assertions []string
		base := fakeEntra(t, &assertions)
		p := loadSource(t, "entra", credential)
		signer, err := p.Signer(azureSignIn, base)
		if err != nil {
			t.Fatalf("Signer for %s: %v", credential, err)
		}
		if err := get(t, p.Client(signer, base), "https://127.0.0.1/items"); err != nil {
			t.Fatalf("request with %s: %v", credential, err)
		}
		if len(assertions) != 1 || assertions[0] != want {
			t.Errorf("%s: client assertions %q, want [%q]", credential, assertions, want)
		}
	}
}
