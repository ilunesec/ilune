package akeyless

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeAkeyless serves the lists in testdata/account.json like Akeyless does,
// one page per call. The token page-N asks for page N. It accepts only POSTs to
// the list operations with "json": true. After maxFakeRequests to one path it
// fails the test, so that a looping scan still ends.
type fakeAkeyless struct {
	t       *testing.T
	server  *httptest.Server
	fixture map[string][]json.RawMessage

	mu       sync.Mutex
	failures map[string]int
	requests map[string]int
}

const maxFakeRequests = 50

func newFakeAkeyless(t *testing.T) *fakeAkeyless {
	t.Helper()
	f := &fakeAkeyless{t: t, failures: map[string]int{}, requests: map[string]int{}}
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

func (f *fakeAkeyless) fail(path string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
}

func (f *fakeAkeyless) requestsTo(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[path]
}

func (f *fakeAkeyless) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost ||
		!slices.Contains([]string{listItems, listAuthMethods, listRoles}, r.URL.Path) {
		f.t.Errorf("the connector sent %s %s; it may only list", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	status, failing := f.failures[r.URL.Path]
	f.requests[r.URL.Path]++
	count := f.requests[r.URL.Path]
	f.mu.Unlock()
	if count > maxFakeRequests {
		f.t.Errorf("the connector sent more than %d requests to %s", maxFakeRequests, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if failing {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"injected"}`))
		return
	}
	var request struct {
		JSON  bool   `json:"json"`
		Token string `json:"pagination-token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil || !request.JSON {
		f.t.Errorf("the connector sent %s without \"json\": true (decode error %v)", r.URL.Path, err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pages := f.fixture[r.URL.Path]
	index := 0
	if request.Token != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(request.Token, "page-"))
		if err != nil || n < 1 || n > len(pages) {
			f.t.Errorf("the connector sent %s an unknown pagination-token", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		index = n - 1
	}
	w.Header().Set("Content-Type", "application/json")
	if index >= len(pages) {
		_, _ = w.Write([]byte(`{}`))
		return
	}
	_, _ = w.Write(pages[index])
}
