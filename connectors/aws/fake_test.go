package aws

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

// fakeSecretsManager serves ListSecrets from testdata/secrets.json. Each region
// is a path on one server. It accepts no other operation.
type fakeSecretsManager struct {
	t       *testing.T
	server  *httptest.Server
	fixture map[string][][]json.RawMessage

	mu       sync.Mutex
	failures map[string]string
	// loop makes the last page of a region point to itself as the next page.
	// This needs a region with more than one page. listed counts the requests
	// for each page.
	loop   bool
	listed map[string]int
}

func newFakeSecretsManager(t *testing.T) *fakeSecretsManager {
	t.Helper()
	f := &fakeSecretsManager{t: t, failures: map[string]string{}, listed: map[string]int{}}
	data, err := os.ReadFile("testdata/secrets.json")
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

func (f *fakeSecretsManager) endpoint(region string) string {
	return f.server.URL + "/" + region
}

// fail makes a region answer with an AWS error type, as AWS does: HTTP 400 with
// a JSON body.
func (f *fakeSecretsManager) fail(region, errorType string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[region] = errorType
}

func (f *fakeSecretsManager) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("X-Amz-Target") != listSecrets {
		f.t.Errorf("the connector sent %s %s; it may only call ListSecrets",
			r.Method, r.Header.Get("X-Amz-Target"))
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	region := strings.Trim(r.URL.Path, "/")
	f.mu.Lock()
	errorType, failing := f.failures[region]
	f.mu.Unlock()
	if failing {
		writeJSON(w, http.StatusBadRequest, map[string]any{"__type": errorType, "message": "no"})
		return
	}
	var request struct {
		NextToken  string `json:"NextToken"`
		MaxResults int    `json:"MaxResults"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.MaxResults < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"__type": "InvalidParameterException"})
		return
	}
	pages := f.fixture[region]
	index, _ := strconv.Atoi(request.NextToken)
	body := map[string]any{"SecretList": []any{}}
	if index < len(pages) {
		body["SecretList"] = pages[index]
	}
	f.mu.Lock()
	f.listed[region+"/"+request.NextToken]++
	loop := f.loop
	f.mu.Unlock()
	switch {
	case index+1 < len(pages):
		body["NextToken"] = strconv.Itoa(index + 1)
	case loop && index > 0:
		body["NextToken"] = request.NextToken
	}
	writeJSON(w, http.StatusOK, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
