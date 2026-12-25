package github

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

// fakeGitHub serves an organization from testdata/org.json, which maps each
// list path to its pages, linked by Link headers. It answers only GETs and
// checks the API version header.
type fakeGitHub struct {
	t       *testing.T
	server  *httptest.Server
	fixture map[string][]json.RawMessage

	mu       sync.Mutex
	failures map[string]int
	// remaining counts the failures left for a path that fails only at first.
	remaining map[string]int
	// listings counts how often each path was listed from its first page.
	listings map[string]int
	// rateLimited makes a path answer like GitHub does when the rate limit is
	// used up.
	rateLimited    map[string]bool
	foreignNext    bool
	attacker       *httptest.Server
	attackerCalled int
	// loopPaths holds the list paths whose last page links to itself. served
	// counts the requests for each page, by path and query.
	loopPaths map[string]bool
	served    map[string]int
}

func (f *fakeGitHub) loops(r *http.Request) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loopPaths[r.URL.Path]
}

func (f *fakeGitHub) servedTwice(path string) []string {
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

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{
		t: t, failures: map[string]int{}, remaining: map[string]int{}, listings: map[string]int{},
		rateLimited: map[string]bool{}, loopPaths: map[string]bool{}, served: map[string]int{},
	}
	data, err := os.ReadFile("testdata/org.json")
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
	f.attacker = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.attackerCalled++
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, []any{})
	}))
	t.Cleanup(f.attacker.Close)
	return f
}

func (f *fakeGitHub) fail(path string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
}

func (f *fakeGitHub) failFirst(path string, status, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
	f.remaining[path] = n
}

// listingsOf returns how often path was listed from its first page. Later pages
// do not count.
func (f *fakeGitHub) listingsOf(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listings[path]
}

func (f *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		f.t.Errorf("the connector sent %s %s; it must only read", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-GitHub-Api-Version") != apiVersion {
		f.t.Errorf("request to %s has no API version header", r.URL.Path)
	}
	f.mu.Lock()
	f.served[r.URL.RequestURI()]++
	if page := r.URL.Query().Get("page"); page == "" || page == "1" {
		f.listings[r.URL.Path]++
	}
	status, failing := f.failures[r.URL.Path]
	if n, counted := f.remaining[r.URL.Path]; failing && counted {
		f.remaining[r.URL.Path] = n - 1
		if n <= 1 {
			delete(f.failures, r.URL.Path)
			delete(f.remaining, r.URL.Path)
		}
	}
	limited := f.rateLimited[r.URL.Path]
	f.mu.Unlock()
	if limited {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("Retry-After", "0")
		writeJSON(w, http.StatusForbidden, map[string]any{"message": "API rate limit exceeded"})
		return
	}
	if failing {
		writeJSON(w, status, map[string]any{"message": "injected"})
		return
	}
	pages, ok := f.fixture[r.URL.Path]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	page = max(page, 1)
	if page < len(pages) {
		query := r.URL.Query()
		query.Set("page", strconv.Itoa(page+1))
		base := f.server.URL
		if f.foreignNext {
			base = f.attacker.URL
		}
		w.Header().Set("Link", "<"+base+r.URL.Path+"?"+query.Encode()+`>; rel="next"`)
	} else if f.loops(r) {
		w.Header().Set("Link", "<"+f.server.URL+r.URL.RequestURI()+`>; rel="next"`)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(pages[min(page, len(pages))-1])
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
