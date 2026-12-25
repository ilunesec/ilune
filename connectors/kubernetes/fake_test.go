package kubernetes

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

// fakeCluster serves a Kubernetes API from testdata/cluster.json. Like the API
// server, it returns only metadata when asked for it. Otherwise it returns
// secret data, so a connector that forgets to ask for metadata leaks it into
// the test output.
type fakeCluster struct {
	t       *testing.T
	server  *httptest.Server
	fixture struct {
		KubeSystemUID       string              `json:"kubeSystemUID"`
		ServiceAccounts     [][]json.RawMessage `json:"serviceAccounts"`
		Secrets             []fakeSecret        `json:"secrets"`
		ClusterRoleBindings []json.RawMessage   `json:"clusterRoleBindings"`
		RoleBindings        []json.RawMessage   `json:"roleBindings"`
	}

	mu       sync.Mutex
	failures map[string]int
	// remaining is how many more requests failFirst will fail.
	remaining map[string]int
	// fullSecretLists counts requests for secrets that did not ask for metadata
	// only.
	fullSecretLists int
	// loop makes the last page of a list point to itself as the next page. This
	// needs a list with more than one page. listed counts the requests for each
	// page.
	loop   bool
	listed map[string]int
}

type fakeSecret struct {
	Type     string          `json:"type"`
	Metadata json.RawMessage `json:"metadata"`
	Data     json.RawMessage `json:"data"`
}

func newFakeCluster(t *testing.T) *fakeCluster {
	t.Helper()
	f := &fakeCluster{
		t: t, failures: map[string]int{}, remaining: map[string]int{}, listed: map[string]int{},
	}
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

func (f *fakeCluster) fail(path string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
}

func (f *fakeCluster) failFirst(path string, status, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[path] = status
	f.remaining[path] = n
}

func (f *fakeCluster) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		f.t.Errorf("the connector sent %s %s; it must only read", r.Method, r.URL.Path)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{})
		return
	}
	f.mu.Lock()
	status, failing := f.failures[r.URL.Path]
	if left, counted := f.remaining[r.URL.Path]; counted {
		failing = left > 0
		f.remaining[r.URL.Path] = left - 1
	}
	f.mu.Unlock()
	if failing {
		writeJSON(w, status, map[string]any{"kind": "Status", "code": status})
		return
	}
	switch r.URL.Path {
	case "/api/v1/namespaces/kube-system":
		writeJSON(w, http.StatusOK, map[string]any{
			"metadata": map[string]any{"name": "kube-system", "uid": f.fixture.KubeSystemUID},
		})
	case "/api/v1/serviceaccounts":
		f.servePages(w, r, f.fixture.ServiceAccounts)
	case "/api/v1/secrets":
		f.serveSecrets(w, r)
	case rbacPath + "/clusterrolebindings":
		writeJSON(w, http.StatusOK, map[string]any{"items": f.fixture.ClusterRoleBindings})
	case rbacPath + "/rolebindings":
		writeJSON(w, http.StatusOK, map[string]any{"items": f.fixture.RoleBindings})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"kind": "Status", "code": 404})
	}
}

func (f *fakeCluster) servePages(
	w http.ResponseWriter, r *http.Request, pages [][]json.RawMessage,
) {
	token := r.URL.Query().Get("continue")
	index, _ := strconv.Atoi(token)
	f.mu.Lock()
	f.listed[r.URL.Path+"/"+token]++
	loop := f.loop
	f.mu.Unlock()
	body := map[string]any{"metadata": map[string]any{}, "items": []any{}}
	if index < len(pages) {
		body["items"] = pages[index]
	}
	switch {
	case index+1 < len(pages):
		body["metadata"] = map[string]any{"continue": strconv.Itoa(index + 1)}
	case loop && index > 0:
		body["metadata"] = map[string]any{"continue": token}
	}
	writeJSON(w, http.StatusOK, body)
}

func (f *fakeCluster) serveSecrets(w http.ResponseWriter, r *http.Request) {
	selector := r.URL.Query().Get("fieldSelector")
	metadataOnly := r.Header.Get("Accept") == metadataOnly
	if !metadataOnly {
		f.mu.Lock()
		f.fullSecretLists++
		f.mu.Unlock()
	}
	var items []map[string]any
	for _, secret := range f.fixture.Secrets {
		if selector != "" && selector != "type="+secret.Type {
			continue
		}
		item := map[string]any{"metadata": secret.Metadata}
		if !metadataOnly {
			item["type"] = secret.Type
			item["data"] = secret.Data
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"metadata": map[string]any{}, "items": items})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
