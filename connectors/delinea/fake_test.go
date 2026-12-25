package delinea

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeSecretServer serves the secrets and users in testdata/instance.json under
// /SecretServer/api/v1, one page per paging.skip offset. It answers only GETs.
type fakeSecretServer struct {
	t       *testing.T
	server  *httptest.Server
	fixture map[string][]json.RawMessage

	mu       sync.Mutex
	failures map[string]int
}

func newFakeSecretServer(t *testing.T) *fakeSecretServer {
	t.Helper()
	f := &fakeSecretServer{t: t, failures: map[string]int{}}
	data, err := os.ReadFile("testdata/instance.json")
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

func (f *fakeSecretServer) fail(path string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
}

func (f *fakeSecretServer) serve(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.Path, "/SecretServer/api/v1")
	if r.Method != http.MethodGet || !ok {
		f.t.Errorf("the connector sent %s %s; it must only read the API", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if path == "/users" && r.URL.Query().Get("filter.includeInactive") != "true" {
		f.t.Error("users were listed without inactive ones")
	}
	f.mu.Lock()
	status, failing := f.failures[path]
	f.mu.Unlock()
	if failing {
		w.WriteHeader(status)
		return
	}
	pages := f.fixture[path]
	skip, _ := strconv.Atoi(r.URL.Query().Get("paging.skip"))
	w.Header().Set("Content-Type", "application/json")
	if skip >= len(pages) {
		_, _ = w.Write([]byte(`{"records":[],"hasNext":false}`))
		return
	}
	_, _ = w.Write(pages[skip])
}
