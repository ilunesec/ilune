package vault

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// fakeVault serves a Vault cluster from testdata/cluster.json. It answers reads
// and lists like Vault. The only POST it accepts is the secret ID accessor
// lookup.
type fakeVault struct {
	t       *testing.T
	server  *httptest.Server
	fixture struct {
		Health  json.RawMessage            `json:"health"`
		Reads   map[string]json.RawMessage `json:"reads"`
		Lists   map[string][]string        `json:"lists"`
		Lookups map[string]json.RawMessage `json:"lookups"`
	}

	mu       sync.Mutex
	failures map[string]int
	// remaining counts the failures left for a path that fails only at first.
	remaining map[string]int
}

func newFakeVault(t *testing.T) *fakeVault {
	t.Helper()
	f := &fakeVault{t: t, failures: map[string]int{}, remaining: map[string]int{}}
	data, err := os.ReadFile("testdata/cluster.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if err := json.Unmarshal(data, &f.fixture); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	return f
}

// fail makes every request to path fail with status. path has no /v1/ prefix.
func (f *fakeVault) fail(path string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
}

func (f *fakeVault) failFirst(path string, status, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
	f.remaining[path] = n
}

func (f *fakeVault) serve(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	f.mu.Lock()
	status, failing := f.failures[path]
	if n, counted := f.remaining[path]; failing && counted {
		f.remaining[path] = n - 1
		if n <= 1 {
			delete(f.failures, path)
			delete(f.remaining, path)
		}
	}
	f.mu.Unlock()
	if failing {
		writeJSON(w, status, map[string]any{"errors": []string{"injected"}})
		return
	}
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/secret-id-accessor/lookup"):
		f.serveLookup(w, r, path)
	case r.Method != http.MethodGet:
		f.t.Errorf("the connector sent %s %s; it must only read", r.Method, path)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errors": []string{}})
	case path == "sys/health":
		writeJSON(w, http.StatusOK, f.fixture.Health)
	case r.URL.Query().Get("list") == "true":
		f.serveList(w, path)
	default:
		f.serveRead(w, path)
	}
}

// serveList answers 404 if nothing is under the path, like Vault.
func (f *fakeVault) serveList(w http.ResponseWriter, path string) {
	keys, ok := f.fixture.Lists[path]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"keys": keys}})
}

func (f *fakeVault) serveRead(w http.ResponseWriter, path string) {
	data, ok := f.fixture.Reads[path]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (f *fakeVault) serveLookup(w http.ResponseWriter, r *http.Request, path string) {
	var body struct {
		Accessor string `json:"secret_id_accessor"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"bad body"}})
		return
	}
	data, ok := f.fixture.Lookups[path+"|"+body.Accessor]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
