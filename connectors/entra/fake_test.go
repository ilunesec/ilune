package entra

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

// fakeGraph serves a made-up tenant from testdata/tenant.json. It answers only
// GET requests and pages like Graph does.
type fakeGraph struct {
	t       *testing.T
	server  *httptest.Server
	fixture struct {
		Collections map[string][][]json.RawMessage `json:"collections"`
		Objects     map[string]json.RawMessage     `json:"objects"`
	}

	mu       sync.Mutex
	failures map[string]failure
	nextLink map[string]string
	requests []string
}

// failure makes one page of a path fail. times is how many requests fail before
// the page is served. 0 means all of them.
type failure struct {
	page       int
	status     int
	retryAfter string
	times      int
}

// emptyByDefault are per-object collections that are empty unless the fixture
// lists them.
var emptyByDefault = []string{
	"/owners", "/sponsors", "/federatedIdentityCredentials", "/appRoleAssignments",
}

func newFakeGraph(t *testing.T) *fakeGraph {
	t.Helper()
	f := &fakeGraph{t: t, failures: map[string]failure{}, nextLink: map[string]string{}}
	data, err := os.ReadFile("testdata/tenant.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if err := json.Unmarshal(data, &f.fixture); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	// A scan cancels requests after a failure, so ignore the errors about
	// closed connections.
	f.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeGraph) fail(path string, fault failure) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = fault
}

func (f *fakeGraph) injected(path string, page int) (failure, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fault, ok := f.failures[path]
	if !ok || fault.page != page {
		return failure{}, false
	}
	if fault.times > 0 {
		fault.times--
		if fault.times == 0 {
			delete(f.failures, path)
		} else {
			f.failures[path] = fault
		}
	}
	return fault, true
}

func (f *fakeGraph) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
	if r.Method != http.MethodGet {
		f.t.Errorf("the connector sent a %s request to %s; it must only read", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if fault, ok := f.injected(r.URL.Path, page); ok {
		if fault.retryAfter != "" {
			w.Header().Set("Retry-After", fault.retryAfter)
		}
		writeJSON(w, fault.status, map[string]any{"error": map[string]string{"code": "Injected"}})
		return
	}
	if object, ok := f.fixture.Objects[r.URL.Path]; ok {
		writeJSON(w, http.StatusOK, object)
		return
	}
	f.serveCollection(w, r.URL.Path, page, r.URL.Query().Get("$select"))
}

func (f *fakeGraph) serveCollection(w http.ResponseWriter, path string, page int, sel string) {
	pages, ok := f.fixture.Collections[path]
	if !ok && hasAnySuffix(path, emptyByDefault) {
		pages = [][]json.RawMessage{{}}
		ok = true
	}
	if !ok || page >= len(pages) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]string{"code": "NotFound"}})
		return
	}
	body := map[string]any{"value": selected(f.t, pages[page], sel)}
	if page+1 < len(pages) {
		body["@odata.nextLink"] = f.server.URL + path + "?page=" + strconv.Itoa(page+1)
	}
	f.mu.Lock()
	if link, ok := f.nextLink[path]; ok {
		body["@odata.nextLink"] = link
	}
	f.mu.Unlock()
	writeJSON(w, http.StatusOK, body)
}

// selected keeps only the properties named in $select, plus @odata.type, like
// Graph does. A property that the connector forgets to select is then missing.
func selected(t *testing.T, objects []json.RawMessage, sel string) []json.RawMessage {
	t.Helper()
	if sel == "" {
		return objects
	}
	keep := map[string]bool{"@odata.type": true}
	for _, name := range strings.Split(sel, ",") {
		keep[name] = true
	}
	out := make([]json.RawMessage, 0, len(objects))
	for _, raw := range objects {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			t.Fatalf("fixture object %s: %v", raw, err)
		}
		for name := range object {
			if !keep[name] {
				delete(object, name)
			}
		}
		trimmed, err := json.Marshal(object)
		if err != nil {
			t.Fatalf("encode fixture object: %v", err)
		}
		out = append(out, trimmed)
	}
	return out
}

func hasAnySuffix(path string, suffixes []string) bool {
	for _, suffix := range suffixes {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
