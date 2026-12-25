package server_test

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// humanOwner records that identity n is owned by the person key.
func humanOwner(n int, key string, state record.AccountState) record.Line {
	return record.Relationship{
		Type: record.TypeRelationship, Key: fmt.Sprintf("fake:owner-%d-%s", n, key), Unit: unitApps,
		Rel: record.RelOwnedBy, From: record.Ref{Key: fmt.Sprintf("fake:%d", n)},
		To: record.Ref{
			Key: key, RefKind: record.RefHuman, DisplayName: "Alice", Contact: "alice@example.test",
			AccountState: state,
		},
	}
}

// openChecks lists the open findings as "check key" lines, sorted.
func (f *inventoryFixture) openChecks() []string {
	f.t.Helper()
	page := f.get("/api/v1/findings?state=open").body
	findings, _ := page["findings"].([]any)
	var lines []string
	for _, item := range findings {
		finding, _ := item.(map[string]any)
		lines = append(lines, fmt.Sprintf("%v %v", finding["check"], finding["object_key"]))
	}
	slices.Sort(lines)
	return lines
}

func (f *inventoryFixture) objectID(key string) string {
	f.t.Helper()
	records, _ := f.get("/api/v1/records?key=" + url.QueryEscape(key)).body["records"].([]any)
	if len(records) == 0 {
		f.t.Fatalf("no record has key %s", key)
	}
	id, _ := records[0].(map[string]any)["object_id"].(string)
	return id
}

// Findings are listed and counted after a scan, and an expired credential
// shows on its source's health.
func TestFindingsAfterAScan(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "Orphan"), app(2, "Owned"), humanOwner(2, "fake:alice", record.AccountEnabled),
		entry(1, "old", "2026-09-01T00:00:00Z"),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	want := []string{"credential_expired fake:entry-1", "no_owner fake:1"}
	if got := f.openChecks(); !slices.Equal(got, want) {
		t.Errorf("open findings = %v, want %v", got, want)
	}
	counts := f.expect(http.StatusOK, http.MethodGet, "/api/v1/findings/summary", aliceToken, nil)
	if len(counts.list) != 2 {
		t.Errorf("summary = %s, want two checks", counts.raw)
	}
	health, _ := f.get("/api/v1/health").body["sources"].([]any)
	source, _ := health[0].(map[string]any)
	if source["expired_credentials"] != float64(1) ||
		source["expiring_credentials"] != float64(0) {
		t.Errorf("source health = %v, want one expired credential", source)
	}
	f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/findings?check=bogus", aliceToken, nil)
}

// Assigning an owner resolves the no_owner finding, and removing the owner
// brings it back.
func TestAssignedOwnerResolvesNoOwner(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "Orphan"), app(2, "Owned"), humanOwner(2, "fake:alice", record.AccountEnabled),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	people := f.expect(http.StatusOK, http.MethodGet, "/api/v1/people?q=ali", aliceToken, nil)
	if len(people.list) != 1 {
		t.Fatalf("people = %s, want Alice", people.raw)
	}
	orphan := f.objectID("fake:1")
	owners := "/api/v1/objects/" + orphan + "/owners"
	f.expect(http.StatusBadRequest, http.MethodPost, owners, aliceToken,
		map[string]any{"key": "fake:mallory"})
	assigned := f.expect(http.StatusOK, http.MethodPost, owners, aliceToken,
		map[string]any{"key": "fake:alice"})
	if len(assigned.list) != 1 {
		t.Fatalf("owners = %s, want Alice, assigned by hand", assigned.raw)
	}
	owner, _ := assigned.list[0].(map[string]any)
	if owner["method"] != "manual" || owner["display_name"] != "Alice" {
		t.Errorf("owner = %v, want Alice, manual", owner)
	}
	if got := f.openChecks(); len(got) != 0 {
		t.Errorf("open findings after the assignment = %v, want none", got)
	}
	f.expect(http.StatusOK, http.MethodDelete, owners+"?key=fake:alice", aliceToken, nil)
	if got := f.openChecks(); !slices.Equal(got, []string{"no_owner fake:1"}) {
		t.Errorf("open findings after the removal = %v, want no_owner again", got)
	}
	f.expect(http.StatusNotFound, http.MethodDelete, owners+"?key=fake:alice", aliceToken, nil)
	source := f.expect(http.StatusOK, http.MethodGet,
		"/api/v1/objects/"+f.objectID("fake:2")+"/owners", aliceToken, nil)
	if first, _ := source.list[0].(map[string]any); first["method"] != "source" ||
		first["account_state"] != "enabled" {
		t.Errorf("owners of fake:2 = %s, want Alice from the source, enabled", source.raw)
	}
}
