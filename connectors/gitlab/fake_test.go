package gitlab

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

// fakeGitLab serves a GitLab instance from testdata/instance.json, with pages
// linked by Link headers like GitLab's. It answers only GETs.
type fakeGitLab struct {
	t       *testing.T
	server  *httptest.Server
	fixture map[string][][]json.RawMessage

	mu       sync.Mutex
	failures map[string]int
	// remaining is how many more requests failFirst will fail.
	remaining      map[string]int
	foreignNext    bool
	attacker       *httptest.Server
	attackerCalled int
	// loopPaths holds the list paths whose last page links to itself. served
	// counts the requests for each page, by path and query.
	loopPaths map[string]bool
	served    map[string]int
}

func newFakeGitLab(t *testing.T) *fakeGitLab {
	t.Helper()
	f := &fakeGitLab{
		t: t, failures: map[string]int{}, remaining: map[string]int{},
		loopPaths: map[string]bool{}, served: map[string]int{},
	}
	data, err := os.ReadFile("testdata/instance.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if err := json.Unmarshal(data, &f.fixture); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	f.server = f.start(f.serve)
	f.attacker = f.start(func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.attackerCalled++
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, []any{})
	})
	return f
}

func (f *fakeGitLab) start(handler http.HandlerFunc) *httptest.Server {
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	f.t.Cleanup(server.Close)
	return server
}

func (f *fakeGitLab) fail(path string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
}

func (f *fakeGitLab) failFirst(path string, status, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
	f.remaining[path] = n
}

func (f *fakeGitLab) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		f.t.Errorf("the connector sent %s %s; it must only read", r.Method, r.URL.Path)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{})
		return
	}
	f.mu.Lock()
	f.served[r.URL.RequestURI()]++
	loop := f.loopPaths[r.URL.Path]
	status, failing := f.failures[r.URL.Path]
	if left, counted := f.remaining[r.URL.Path]; counted {
		failing = left > 0
		f.remaining[r.URL.Path] = left - 1
	}
	f.mu.Unlock()
	if failing {
		writeJSON(w, status, map[string]any{"message": "injected"})
		return
	}
	query := r.URL.Query()
	if r.URL.Path == "/api/v4/users" &&
		(query.Get("exclude_humans") != "true" || query.Get("exclude_internal") != "true") {
		f.t.Errorf("the connector listed users without excluding people: %s", r.URL.RawQuery)
	}
	pages, ok := f.fixture[r.URL.Path]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "404 Not Found"})
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	page = max(page, 1)
	if page < len(pages) {
		base := f.server.URL
		if f.foreignNext {
			base = f.attacker.URL
		}
		query.Set("page", strconv.Itoa(page+1))
		w.Header().Set("Link", "<"+base+r.URL.Path+"?"+query.Encode()+`>; rel="next"`)
	} else if loop {
		w.Header().Set("Link", "<"+f.server.URL+r.URL.RequestURI()+`>; rel="next"`)
	}
	items := []json.RawMessage{}
	if page <= len(pages) {
		items = pages[page-1]
	}
	writeJSON(w, http.StatusOK, items)
}

func (f *fakeGitLab) servedTwice(path string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var twice []string
	for page, count := range f.served {
		if count > 1 && strings.HasPrefix(page, path+"?") {
			twice = append(twice, page)
		}
	}
	return twice
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
