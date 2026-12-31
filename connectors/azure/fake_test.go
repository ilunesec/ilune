package azure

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

const (
	testSubscription = "11111111-1111-1111-1111-111111111111"
	// emptySubscription is in the test tenant and has no vaults.
	emptySubscription = "33333333-3333-3333-3333-333333333333"
	testTenant        = "22222222-2222-2222-2222-222222222222"
)

// fakeAzure serves Resource Manager and the vaults from
// testdata/subscription.json. Like Azure, each vault has its own host. It
// answers only GETs.
type fakeAzure struct {
	t      *testing.T
	arm    *httptest.Server
	vaults map[string]*httptest.Server

	fixture struct {
		Subscriptions []json.RawMessage                         `json:"subscriptions"`
		Vaults        []json.RawMessage                         `json:"vaults"`
		Data          map[string]map[string][][]json.RawMessage `json:"data"`
		// ARM holds further Resource Manager lists, keyed by path and
		// api-version, as "/subscriptions/...?api-version=...".
		ARM map[string][][]json.RawMessage `json:"arm"`
		// Items holds each vault's single items, keyed by path, such as
		// "keys/signing-key".
		Items map[string]map[string]json.RawMessage `json:"items"`
	}

	mu       sync.Mutex
	failures map[string]int
	// innerCodes is the inner error code of a vault's failure, as Key Vault
	// sends it beside the message.
	innerCodes map[string]string
	// foreignNext makes every data-plane next link point at the attacker
	// server, which counts the requests it receives.
	foreignNext    bool
	foreignARMNext bool
	// foreignSubscriptionNext points the subscription list's next links at the
	// attacker server.
	foreignSubscriptionNext bool
	attacker                *httptest.Server
	attackerCalled          int
	// loopPaths are the lists whose last page links to itself. served counts
	// the requests for each page.
	loopPaths       map[string]bool
	served          map[string]int
	definitionReads map[string]int
}

func newFakeAzure(t *testing.T) *fakeAzure {
	t.Helper()
	f := &fakeAzure{
		t: t, vaults: map[string]*httptest.Server{}, failures: map[string]int{},
		innerCodes: map[string]string{},
		loopPaths:  map[string]bool{}, served: map[string]int{}, definitionReads: map[string]int{},
	}
	f.arm = f.start(f.serveARM)
	f.attacker = f.start(func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.attackerCalled++
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"value": []any{}})
	})
	raw, err := os.ReadFile("testdata/subscription.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	text := string(raw)
	for _, name := range []string{"billing-kv", "shared-kv"} {
		text = strings.ReplaceAll(text, "{"+name+"}", f.startVault(name).URL+"/")
	}
	if err := json.Unmarshal([]byte(text), &f.fixture); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return f
}

// startVault serves one vault on its own host, as Azure does.
func (f *fakeAzure) startVault(name string) *httptest.Server {
	server := f.start(func(w http.ResponseWriter, r *http.Request) { f.serveVault(name, w, r) })
	f.vaults[name] = server
	return server
}

func (f *fakeAzure) start(handler http.HandlerFunc) *httptest.Server {
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	f.t.Cleanup(server.Close)
	return server
}

// client reaches every fake server, because they share a certificate.
func (f *fakeAzure) client() *http.Client {
	return f.arm.Client()
}

// fail makes requests fail with status. target is "arm", or a vault name and an
// object such as "billing-kv/secrets".
func (f *fakeAzure) fail(target string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures[target] = status
}

// refuse makes a vault object fail with 403 and an inner error code, with a
// message that no output may repeat.
func (f *fakeAzure) refuse(target, innerCode string) {
	f.fail(target, http.StatusForbidden)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.innerCodes[target] = innerCode
}

func (f *fakeAzure) recover(target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.failures, target)
}

func (f *fakeAzure) failure(target string) (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	status, ok := f.failures[target]
	return status, ok
}

func (f *fakeAzure) refuseWrites(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet {
		return false
	}
	f.t.Errorf("the connector sent %s %s; it must only read", r.Method, r.URL.Path)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{})
	return true
}

func (f *fakeAzure) serveARM(w http.ResponseWriter, r *http.Request) {
	if f.refuseWrites(w, r) {
		return
	}
	if status, ok := f.failure("arm"); ok {
		writeJSON(w, status, map[string]any{"error": map[string]any{"code": "injected"}})
		return
	}
	if r.URL.Path == "/subscriptions" && r.URL.Query().Get("api-version") == subscriptionAPIVersion {
		// One subscription per page, so paging and next links are exercised.
		pages := make([][]json.RawMessage, 0, len(f.fixture.Subscriptions))
		for _, sub := range f.fixture.Subscriptions {
			pages = append(pages, []json.RawMessage{sub})
		}
		base := f.arm.URL
		if f.foreignSubscriptionNext {
			base = f.attacker.URL
		}
		f.servePage(w, r, pages, base+"/subscriptions?api-version="+subscriptionAPIVersion)
		return
	}
	if f.serveDefinition(w, r) || f.serveListed(w, r) {
		return
	}
	var pages [][]json.RawMessage
	switch {
	case r.URL.Query().Get("api-version") != armAPIVersion:
	case r.URL.Path == "/subscriptions/"+testSubscription+"/providers/Microsoft.KeyVault/vaults":
		if status, ok := f.failure("arm-vaults"); ok {
			writeJSON(w, status, map[string]any{"error": map[string]any{"code": "injected"}})
			return
		}
		for _, v := range f.fixture.Vaults {
			pages = append(pages, []json.RawMessage{v})
		}
	case r.URL.Path == "/subscriptions/"+emptySubscription+"/providers/Microsoft.KeyVault/vaults":
		writeJSON(w, http.StatusOK, map[string]any{"value": []any{}})
		return
	}
	if pages == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{})
		return
	}
	base := f.arm.URL
	if f.foreignARMNext {
		base = f.attacker.URL
	}
	f.servePage(w, r, pages, base+r.URL.Path+"?api-version="+armAPIVersion)
}

// serveDefinition answers a read of one role definition by its ID, from any
// list in the fixture. Failing "definition:" plus its GUID makes the read fail.
func (f *fakeAzure) serveDefinition(w http.ResponseWriter, r *http.Request) bool {
	const marker = "/providers/microsoft.authorization/roledefinitions/"
	lower := strings.ToLower(r.URL.Path)
	if !strings.Contains(lower, marker) || strings.HasSuffix(lower, "/roledefinitions") {
		return false
	}
	name := lower[strings.LastIndex(lower, "/")+1:]
	f.mu.Lock()
	f.definitionReads[name]++
	f.mu.Unlock()
	if status, failed := f.failure("definition:" + name); failed {
		writeJSON(w, status, map[string]any{"error": map[string]any{"code": "injected"}})
		return true
	}
	if r.URL.Query().Get("api-version") == authorizationAPIVersion {
		if definition, ok := f.definition(name); ok {
			writeJSON(w, http.StatusOK, definition)
			return true
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{
		"code": "RoleDefinitionDoesNotExist",
	}})
	return true
}

func (f *fakeAzure) definition(name string) (json.RawMessage, bool) {
	for key, pages := range f.fixture.ARM {
		if !strings.Contains(key, "/roleDefinitions?") {
			continue
		}
		for _, page := range pages {
			for _, raw := range page {
				var definition struct {
					Name string `json:"name"`
				}
				if json.Unmarshal(raw, &definition) == nil &&
					strings.EqualFold(definition.Name, name) {
					return raw, true
				}
			}
		}
	}
	return nil, false
}

// serveListed serves the other Resource Manager lists. "arm:" plus the path
// makes one fail. The empty subscription's lists are empty.
func (f *fakeAzure) serveListed(w http.ResponseWriter, r *http.Request) bool {
	key := r.URL.Path + "?api-version=" + r.URL.Query().Get("api-version")
	pages, ok := f.fixture.ARM[key]
	if !ok {
		if !strings.HasPrefix(r.URL.Path, "/subscriptions/"+emptySubscription+"/") {
			return false
		}
		pages = [][]json.RawMessage{{}}
	}
	definitions := "/providers/Microsoft.Authorization/roleDefinitions"
	if strings.HasSuffix(r.URL.Path, definitions) {
		if filter := r.URL.Query().Get("$filter"); filter != "" &&
			!strings.HasPrefix(filter, "roleName eq ") && !strings.HasPrefix(filter, "type eq ") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{
				"code": "UnsupportedFilter",
				"message": "The filter '" + filter + "' is not supported. Supported filters are " +
					"either roleName eq '{value}' or type eq 'BuiltInRole|CustomRole'.",
			}})
			return true
		}
		pages = assignableAtOrAbove(f.t, pages, strings.TrimSuffix(r.URL.Path, definitions))
	}
	if status, failed := f.failure("arm:" + r.URL.Path); failed {
		writeJSON(w, status, map[string]any{"error": map[string]any{"code": "injected"}})
		return true
	}
	// "arm-page:" plus the path fails every page after the first.
	if status, failed := f.failure("arm-page:" + r.URL.Path); failed &&
		r.URL.Query().Get("$skiptoken") != "" {
		writeJSON(w, status, map[string]any{"error": map[string]any{"code": "injected"}})
		return true
	}
	// Azure's next links keep the list's filter.
	next := f.arm.URL + key
	if filter := r.URL.Query().Get("$filter"); filter != "" {
		next += "&$filter=" + filter
	}
	f.servePage(w, r, pages, next)
	return true
}

// assignableAtOrAbove keeps the roles that Azure lists at scope, which can be
// assigned there or above. A role without assignable scopes is also kept.
func assignableAtOrAbove(
	t *testing.T, pages [][]json.RawMessage, scope string,
) [][]json.RawMessage {
	t.Helper()
	scope = strings.ToLower(scope)
	kept := make([][]json.RawMessage, 0, len(pages))
	for _, page := range pages {
		listed := make([]json.RawMessage, 0, len(page))
		for _, raw := range page {
			var definition struct {
				Properties struct {
					AssignableScopes []string `json:"assignableScopes"`
				} `json:"properties"`
			}
			if err := json.Unmarshal(raw, &definition); err != nil {
				t.Errorf("parse role definition: %v", err)
				continue
			}
			assignable := definition.Properties.AssignableScopes
			if len(assignable) == 0 || slices.ContainsFunc(assignable, func(at string) bool {
				at = strings.TrimRight(strings.ToLower(at), "/")
				return at == "" || scope == at || strings.HasPrefix(scope, at+"/")
			}) {
				listed = append(listed, raw)
			}
		}
		kept = append(kept, listed)
	}
	return kept
}

func (f *fakeAzure) serveVault(name string, w http.ResponseWriter, r *http.Request) {
	if f.refuseWrites(w, r) {
		return
	}
	object := strings.Trim(r.URL.Path, "/")
	if status, ok := f.failure(name + "/" + object); ok {
		f.mu.Lock()
		inner := f.innerCodes[name+"/"+object]
		f.mu.Unlock()
		writeJSON(w, status, map[string]any{"error": map[string]any{
			"code": "Forbidden", "message": "SECRET-VALUE-MUST-NEVER-APPEAR",
			"innererror": map[string]any{"code": inner},
		}})
		return
	}
	if r.URL.Query().Get("api-version") == vaultAPIVersion {
		if item, ok := f.fixture.Items[name][object]; ok {
			writeJSON(w, http.StatusOK, item)
			return
		}
	}
	pages, ok := f.fixture.Data[name][object]
	if !ok || r.URL.Query().Get("api-version") != vaultAPIVersion {
		writeJSON(w, http.StatusNotFound, map[string]any{})
		return
	}
	base := f.vaults[name].URL
	if f.foreignNext {
		base = f.attacker.URL
	}
	f.servePage(w, r, pages, base+"/"+object+"?api-version="+vaultAPIVersion)
}

func (f *fakeAzure) servePage(
	w http.ResponseWriter, r *http.Request, pages [][]json.RawMessage, next string,
) {
	index, _ := strconv.Atoi(r.URL.Query().Get("$skiptoken"))
	if index >= len(pages) {
		writeJSON(w, http.StatusOK, map[string]any{"value": []any{}})
		return
	}
	f.mu.Lock()
	f.served[r.Host+r.URL.String()]++
	loop := f.loopPaths[r.URL.Path]
	f.mu.Unlock()
	body := map[string]any{"value": pages[index]}
	switch {
	case index+1 < len(pages):
		body["nextLink"] = pageLink(next, index+1)
	case loop:
		body["nextLink"] = pageLink(next, index)
	}
	writeJSON(w, http.StatusOK, body)
}

func pageLink(first string, index int) string {
	if index == 0 {
		return first
	}
	return first + "&$skiptoken=" + strconv.Itoa(index)
}

// loop makes the last page of each list at path link back to itself, as a
// broken or hostile server could. For a list of one page that is the first
// page.
func (f *fakeAzure) loop(path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loopPaths[path] = true
}

func (f *fakeAzure) servedTwice(path string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var twice []string
	for page, count := range f.served {
		_, rest, _ := strings.Cut(page, "/")
		if count > 1 && strings.HasPrefix(rest, strings.TrimPrefix(path, "/")+"?") {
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
