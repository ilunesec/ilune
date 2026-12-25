package scanconfig

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"sync"
	"testing"
)

// proxyChild marks the copy of this test binary that runs with HTTPS_PROXY set.
// The test needs a second process, because Go reads the proxy variables only
// once.
const proxyChild = "ILUNE_TEST_PROXY_CHILD"

type noSigner struct{}

func (noSigner) Sign(*http.Request) error { return nil }

// Some networks can reach the outside only through a proxy. Setting ca_file
// must not turn the proxy off.
func TestClientUsesTheEnvironmentProxy(t *testing.T) {
	if os.Getenv(proxyChild) == "1" {
		for _, p := range []Source{
			{Name: "plain", Hosts: []string{"plain.example.test"}},
			{Name: "ca-file", Hosts: []string{"ca-file.example.test"}, roots: x509.NewCertPool()},
		} {
			request, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
				"https://"+p.Hosts[0]+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if response, err := p.Client(noSigner{}, nil).Do(request); err == nil {
				_ = response.Body.Close()
			}
		}
		return
	}
	var mu sync.Mutex
	var tunnels []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tunnels = append(tunnels, r.Method+" "+r.Host)
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)

	//nolint:gosec // G204: reruns this test binary, a path the test runner chose.
	child := exec.CommandContext(t.Context(), os.Args[0],
		"-test.run=^TestClientUsesTheEnvironmentProxy$")
	child.Env = append(os.Environ(), proxyChild+"=1", "HTTPS_PROXY="+proxy.URL, "NO_PROXY=")
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, host := range []string{"plain.example.test", "ca-file.example.test"} {
		want := "CONNECT " + host + ":443"
		if !slices.Contains(tunnels, want) {
			t.Errorf("the proxy saw %v, want %q", tunnels, want)
		}
	}
}
