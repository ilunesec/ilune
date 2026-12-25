package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

// proxyChild marks the copy of this test binary that uploads while
// HTTPS_PROXY is set. Go reads the proxy variables once per process, so a
// test cannot change them for itself.
const proxyChild = "ILUNE_TEST_PROXY_CHILD"

func TestUploadUsesTheEnvironmentProxy(t *testing.T) {
	if os.Getenv(proxyChild) == "1" {
		path := filepath.Join(t.TempDir(), "scan.ndjson")
		if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runCommand(t, t.Context(), "upload", "--server", "https://ilune.example.test", path)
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
		"-test.run=^TestUploadUsesTheEnvironmentProxy$")
	child.Env = append(os.Environ(), proxyChild+"=1", "HTTPS_PROXY="+proxy.URL, "NO_PROXY=",
		tokenVariable+"=t")
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(tunnels, "CONNECT ilune.example.test:443") {
		t.Errorf("the proxy saw %v, want a tunnel to ilune.example.test:443", tunnels)
	}
}
