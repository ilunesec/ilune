package server_test

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

// personByKey finds a person in a /people answer.
func personByKey(t *testing.T, res response, key string) map[string]any {
	t.Helper()
	for _, item := range res.list {
		if person, _ := item.(map[string]any); person["key"] == key {
			return person
		}
	}
	t.Fatalf("no person %s in %s", key, res.raw)
	return nil
}

func owns(person map[string]any) map[string]float64 {
	counts := map[string]float64{}
	values, _ := person["owns"].(map[string]any)
	for name, value := range values {
		counts[name], _ = value.(float64)
	}
	return counts
}

// The counts match the identity list. Alice alone owns Billing (medium), Cache
// (high) and Docs (nothing flagged). Bob is disabled and owns archive, which
// has a high owner_disabled issue.
func TestPeopleCountWhatTheyOwn(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	people := f.expect(http.StatusOK, http.MethodGet, "/api/v1/people", aliceToken, nil)
	var order []string
	for _, item := range people.list {
		person, _ := item.(map[string]any)
		order = append(order, person["key"].(string))
	}
	if !slices.Equal(order, []string{"fake:bob", "fake:alice"}) {
		t.Errorf("order = %v, want the disabled owner first", order)
	}
	for key, want := range map[string]map[string]float64{
		"fake:alice": {"identities": 3, "sole": 3, "high": 1, "medium": 1, "privileged": 0},
		"fake:bob":   {"identities": 1, "sole": 1, "high": 1, "medium": 0, "privileged": 0},
	} {
		if got := owns(personByKey(t, people, key)); !maps.Equal(got, want) {
			t.Errorf("%s owns %v, want %v", key, got, want)
		}
	}
}

// A privileged grant makes an identity count as privileged. With two owners it
// is nobody's alone. Assigned owners count too.
func TestPeopleCountPrivilegedSharedAndAssigned(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(2, "payroll"),
		humanOwner(1, "fake:alice", record.AccountEnabled),
		humanOwner(1, "fake:bob", record.AccountEnabled),
		humanOwner(2, "fake:alice", record.AccountEnabled),
		grant(1, true),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	alice := "/api/v1/people?key=fake:alice"
	got := owns(personByKey(t, f.expect(http.StatusOK, http.MethodGet, alice, aliceToken, nil),
		"fake:alice"))
	if got["identities"] != 2 || got["sole"] != 1 || got["privileged"] != 1 {
		t.Errorf("alice owns %v, want 2 identities, 1 alone, 1 privileged", got)
	}
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(2, "payroll"), app(3, "archive"),
		humanOwner(1, "fake:alice", record.AccountEnabled),
		humanOwner(2, "fake:alice", record.AccountEnabled),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.expect(http.StatusOK, http.MethodPost, "/api/v1/objects/"+f.objectID("fake:3")+"/owners",
		aliceToken, map[string]any{"key": "fake:alice"})
	got = owns(personByKey(t, f.expect(http.StatusOK, http.MethodGet, alice, aliceToken, nil),
		"fake:alice"))
	if got["identities"] != 3 || got["sole"] != 3 || got["privileged"] != 0 {
		t.Errorf("after the rescan and assignment alice owns %v, want 3, all alone, none "+
			"privileged", got)
	}
}

func TestPeopleKeyIsBounded(t *testing.T) {
	f := newInventoryFixture(t)
	for _, query := range []string{"key=", "key=" + strings.Repeat("k", 1025)} {
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/people?"+query, aliceToken, nil)
	}
	none := f.expect(http.StatusOK, http.MethodGet, "/api/v1/people?key=fake:nobody", aliceToken, nil)
	if len(none.list) != 0 {
		t.Errorf("an unknown key answered %s", none.raw)
	}
}

// An absent identity does not count, even if an owner assigned by hand remains.
func TestPeopleCountOnlyPresentIdentities(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	f.expect(http.StatusOK, http.MethodPost, "/api/v1/objects/"+f.objectID("fake:2")+"/owners",
		aliceToken, map[string]any{"key": "fake:alice"})
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(3, "archive"), app(4, "Cache"),
		humanOwner(1, "fake:alice", record.AccountEnabled),
		humanOwner(3, "fake:bob", record.AccountDisabled),
		humanOwner(4, "fake:alice", record.AccountEnabled),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	people := f.expect(http.StatusOK, http.MethodGet, "/api/v1/people?key=fake:alice", aliceToken, nil)
	if got := owns(personByKey(t, people, "fake:alice")); got["identities"] != 2 {
		t.Errorf("alice owns %v after payroll and Docs went absent, want 2 identities", got)
	}
}
