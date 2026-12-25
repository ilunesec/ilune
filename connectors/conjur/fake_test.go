package conjur

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"
)

// fakeConjur serves one account's resources from testdata/account.json under
// /api, like Conjur Cloud. It answers only GETs.
type fakeConjur struct {
	t       *testing.T
	server  *httptest.Server
	fixture map[string][]json.RawMessage

	mu       sync.Mutex
	failures map[string]int
	// pageCap is the largest page the server returns. 0 means no limit.
	pageCap int
	// ignoreOffset returns the first page every time, like a broken server.
	ignoreOffset bool
}

func newFakeConjur(t *testing.T) *fakeConjur {
	t.Helper()
	f := &fakeConjur{t: t, failures: map[string]int{}}
	data, err := os.ReadFile("testdata/account.json")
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

func (f *fakeConjur) fail(kind string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[kind] = status
}

func (f *fakeConjur) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/api/resources/myorg" {
		f.t.Errorf("the connector sent %s %s; it may only list resources", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	query := r.URL.Query()
	kind := query.Get("kind")
	f.mu.Lock()
	status, failing := f.failures[kind]
	f.mu.Unlock()
	if failing {
		w.WriteHeader(status)
		return
	}
	limit, _ := strconv.Atoi(query.Get("limit"))
	offset, _ := strconv.Atoi(query.Get("offset"))
	if f.pageCap > 0 {
		limit = min(limit, f.pageCap)
	}
	if f.ignoreOffset {
		offset = 0
	}
	items := f.fixture[kind]
	page := []json.RawMessage{}
	if offset < len(items) {
		page = items[offset:min(offset+limit, len(items))]
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(page)
}
