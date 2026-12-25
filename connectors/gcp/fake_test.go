package gcp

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

// fakeSecretManager serves one project from testdata/project.json: its secret
// list, in pages, and each secret's IAM policy. It answers only GETs.
type fakeSecretManager struct {
	t       *testing.T
	server  *httptest.Server
	fixture struct {
		Pages    []json.RawMessage          `json:"pages"`
		Policies map[string]json.RawMessage `json:"policies"`
	}

	mu       sync.Mutex
	failures map[string]int
	// loop makes the last page point to itself as the next page. listed counts
	// the requests for each page token.
	loop   bool
	listed map[string]int
}

func newFakeSecretManager(t *testing.T) *fakeSecretManager {
	t.Helper()
	f := &fakeSecretManager{t: t, failures: map[string]int{}, listed: map[string]int{}}
	data, err := os.ReadFile("testdata/project.json")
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

func (f *fakeSecretManager) fail(path string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
}

func (f *fakeSecretManager) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		f.t.Errorf("the connector sent %s %s; it must only read", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	f.mu.Lock()
	status, failing := f.failures[path]
	f.mu.Unlock()
	if failing {
		writeJSON(w, status, map[string]any{"error": map[string]any{"code": status}})
		return
	}
	if name, ok := strings.CutSuffix(path, ":getIamPolicy"); ok {
		policy, found := f.fixture.Policies[name]
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]any{})
			return
		}
		writeJSON(w, http.StatusOK, policy)
		return
	}
	if path != "projects/acme-prod/secrets" {
		writeJSON(w, http.StatusNotFound, map[string]any{})
		return
	}
	token := r.URL.Query().Get("pageToken")
	f.mu.Lock()
	f.listed[token]++
	loop := f.loop
	f.mu.Unlock()
	index := 0
	if token == "page-2" {
		index = 1
	}
	if loop && index == len(f.fixture.Pages)-1 {
		var page map[string]any
		if err := json.Unmarshal(f.fixture.Pages[index], &page); err != nil || page == nil {
			f.t.Errorf("parse fixture page %d: %v", index, err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{})
			return
		}
		page["nextPageToken"] = token
		writeJSON(w, http.StatusOK, page)
		return
	}
	writeJSON(w, http.StatusOK, f.fixture.Pages[index])
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
