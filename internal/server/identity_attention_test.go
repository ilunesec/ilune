package server_test

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
)

// uploadAttention records five identities, one per kind of attention, on
// 1 October 2026:
//   - 1 Billing: owned by Alice, a secret expiring within 30 days, used recently.
//   - 2 payroll: no owner, last used 200 days ago (no_owner and stale).
//   - 3 archive: its only human owner is disabled, no usage record.
//   - 4 Cache: owned by Alice, an expired secret, used recently.
//   - 5 Docs: owned by Alice, nothing flagged, no usage record.
func (f *inventoryFixture) uploadAttention() {
	f.t.Helper()
	// Recent use is judged from the time of the upload, which is now, not from the scan's date.
	recent := time.Now().UTC().Truncate(time.Second).Add(-24 * time.Hour)
	old := f.clock.Add(-200 * 24 * time.Hour)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(2, "payroll"), app(3, "archive"), app(4, "Cache"), app(5, "Docs"),
		humanOwner(1, "fake:alice", record.AccountEnabled),
		humanOwner(3, "fake:bob", record.AccountDisabled),
		humanOwner(4, "fake:alice", record.AccountEnabled),
		humanOwner(5, "fake:alice", record.AccountEnabled),
		secretHeldBy(1, 1, "2026-10-20T00:00:00Z"), secretHeldBy(4, 4, "2026-09-01T00:00:00Z"),
		usedAt(1, &recent), usedAt(2, &old), usedAt(4, &recent),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
}

func TestIdentityAttentionFields(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	page := f.get("/api/v1/identities")
	for key, want := range map[string]struct {
		severity, owner, use string
		checks               []any
	}{
		"fake:1": {"medium", "has", "recent", []any{"credential_expiring"}},
		"fake:2": {"medium", "none", "stale", []any{"no_owner", "stale"}},
		"fake:3": {"high", "disabled", "not_measured", []any{"owner_disabled"}},
		"fake:4": {"high", "has", "recent", []any{"credential_expired"}},
		"fake:5": {"none", "has", "not_measured", []any{}},
	} {
		identity := identityByKey(t, page, key)
		issues, _ := identity["issues"].(map[string]any)
		if issues["severity"] != want.severity || !slices.Equal(issues["checks"].([]any), want.checks) ||
			issues["count"] != float64(len(want.checks)) {
			t.Errorf("%s issues = %v, want %s %v", key, issues, want.severity, want.checks)
		}
		if identity["owner_state"] != want.owner || identity["use"] != want.use {
			t.Errorf("%s owner_state, use = %v, %v, want %s, %s", key, identity["owner_state"],
				identity["use"], want.owner, want.use)
		}
		if _, err := time.Parse(time.RFC3339, fmt.Sprint(identity["first_seen_at"])); err != nil {
			t.Errorf("%s first_seen_at = %v, want the first scan's time", key, identity["first_seen_at"])
		}
	}
}

func TestIdentitySorts(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	for query, want := range map[string][]string{
		"":                         {"fake:4", "fake:3", "fake:2", "fake:1", "fake:5"},
		"sort=attention&order=asc": {"fake:5", "fake:1", "fake:2", "fake:3", "fake:4"},
		"sort=name":                {"fake:3", "fake:1", "fake:4", "fake:5", "fake:2"},
		"sort=name&order=desc":     {"fake:2", "fake:5", "fake:4", "fake:1", "fake:3"},
		"sort=owner":               {"fake:2", "fake:3", "fake:1", "fake:4", "fake:5"},
		"sort=last_used":           {"fake:4", "fake:1", "fake:2", "fake:5", "fake:3"},
		"sort=last_used&order=asc": {"fake:2", "fake:1", "fake:4", "fake:3", "fake:5"},
		"sort=type":                {"fake:3", "fake:1", "fake:4", "fake:5", "fake:2"},
		"sort=source&order=desc":   {"fake:2", "fake:5", "fake:4", "fake:1", "fake:3"},
		"owner=fake:alice":         {"fake:4", "fake:1", "fake:5"},
		// humanOwner names every owner Alice, so Bob's archive matches too.
		"q=ALICE&sort=name":                                {"fake:3", "fake:1", "fake:4", "fake:5"},
		"severity=none&severity=high":                      {"fake:4", "fake:3", "fake:5"},
		"check=stale&check=credential_expired":             {"fake:4", "fake:2"},
		"owner_state=disabled&owner_state=none":            {"fake:3", "fake:2"},
		"use=not_measured":                                 {"fake:3", "fake:5"},
		"presence=absent":                                  nil,
		"presence=present&presence=absent&severity=medium": {"fake:2", "fake:1"},
	} {
		if got := identityKeys(f.get("/api/v1/identities?" + query)); !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", query, got, want)
		}
	}
}

// Paging through any sort, one identity at a time, visits the same identities
// in the same order as a single page.
func TestIdentityPagingFollowsEverySort(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	for _, sort := range []string{"attention", "name", "source", "type", "owner", "last_used"} {
		for _, order := range []string{"asc", "desc"} {
			base := "/api/v1/identities?sort=" + sort + "&order=" + order
			want := identityKeys(f.get(base))
			var seen []string
			path := base + "&limit=1"
			for range 10 {
				page := f.get(path)
				seen = append(seen, identityKeys(page)...)
				next, more := page.body["next_after"].(string)
				if !more {
					break
				}
				path = base + "&limit=1&after=" + next
			}
			if len(want) != 5 || !slices.Equal(seen, want) {
				t.Errorf("%s %s: pages = %v, want %v", sort, order, seen, want)
			}
		}
	}
	first := f.get("/api/v1/identities?sort=name&limit=1").body["next_after"].(string)
	f.expect(http.StatusBadRequest, http.MethodGet,
		"/api/v1/identities?sort=owner&limit=1&after="+first, aliceToken, nil)
	f.expect(http.StatusBadRequest, http.MethodGet,
		"/api/v1/identities?sort=name&order=desc&limit=1&after="+first, aliceToken, nil)
}

func TestIdentityFacets(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	facets := f.get("/api/v1/identities/facets?severity=high").body
	counts := func(group string) map[string]float64 {
		values, _ := facets[group].(map[string]any)
		out := map[string]float64{}
		for value, n := range values {
			out[value], _ = n.(float64)
		}
		return out
	}
	for group, want := range map[string]map[string]float64{
		// A group ignores its own filter, so severity counts every identity.
		"severity":    {"high": 2, "medium": 2, "none": 1},
		"check":       {"owner_disabled": 1, "credential_expired": 1},
		"owner_state": {"disabled": 1, "has": 1},
		"use":         {"not_measured": 1, "recent": 1},
		"presence":    {"present": 2},
		"source_id":   {f.source: 2},
	} {
		if got := counts(group); !maps.Equal(got, want) {
			t.Errorf("%s = %v, want %v", group, got, want)
		}
	}
	if facets["total"] != float64(2) || facets["unverified"] != float64(0) {
		t.Errorf("total, unverified = %v, %v, want 2, 0", facets["total"], facets["unverified"])
	}
	all := f.get("/api/v1/identities/facets").body
	checks, _ := all["check"].(map[string]any)
	if all["total"] != float64(5) || checks["no_owner"] != float64(1) || len(checks) != 5 {
		t.Errorf("unfiltered facets = %v, want 5 identities and 5 checks", all)
	}
}

func TestIdentityFiltersRefuseValuesOutsideTheContract(t *testing.T) {
	f := newInventoryFixture(t)
	for _, query := range []string{
		"severity=critical", "check=bogus", "owner_state=orphaned", "use=sometimes",
		"presence=gone", "owner=", "origin=elsewhere",
	} {
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/identities?"+query, aliceToken, nil)
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/identities/facets?"+query,
			aliceToken, nil)
	}
	for _, query := range []string{"sort=risk", "order=up"} {
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/identities?"+query, aliceToken, nil)
	}
}

// An identity a complete scan no longer finds stays listed as absent, without
// its open issues, and is counted in the presence group.
func TestAbsentIdentitiesStayListed(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(3, "archive"), app(4, "Cache"), app(5, "Docs"),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	absent := f.get("/api/v1/identities?presence=absent")
	if got := identityKeys(absent); !slices.Equal(got, []string{"fake:2"}) {
		t.Fatalf("absent = %v, want payroll", got)
	}
	issues, _ := identityByKey(t, absent, "fake:2")["issues"].(map[string]any)
	if issues["severity"] != "none" || issues["count"] != float64(0) {
		t.Errorf("an absent identity keeps open issues: %v", issues)
	}
	presence, _ := f.get("/api/v1/identities/facets").body["presence"].(map[string]any)
	if presence["absent"] != float64(1) || presence["present"] != float64(4) {
		t.Errorf("presence = %v, want 4 present and 1 absent", presence)
	}
}

// Assigning an owner by hand re-evaluates the findings, and the identity list
// shows the change at once: the owner is listed and the no_owner issue goes.
func TestAssignedOwnerShowsInTheIdentityList(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadAttention()
	owners := "/api/v1/objects/" + f.objectID("fake:2") + "/owners"
	f.expect(http.StatusOK, http.MethodPost, owners, aliceToken, map[string]any{"key": "fake:alice"})
	payroll := identityByKey(t, f.get("/api/v1/identities?owner=fake:alice"), "fake:2")
	issues, _ := payroll["issues"].(map[string]any)
	if payroll["owner_state"] != "has" || !slices.Equal(issues["checks"].([]any), []any{"stale"}) {
		t.Errorf("payroll after the assignment = %v, %v, want an owner and only stale",
			payroll["owner_state"], issues)
	}
}

// Identities from a unit the latest scan did not read completely are
// unverified; the filter finds them and the facet counts them.
func TestUnverifiedIdentities(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEstate(record.StatusPartial)
	unverified := identityKeys(f.get("/api/v1/identities?unverified=true&sort=name"))
	if !slices.Equal(unverified, []string{"fake:3", "fake:1", "fake:9", "fake:2"}) {
		t.Errorf("unverified = %v, want every identity of the partial unit", unverified)
	}
	facets := f.get("/api/v1/identities/facets?unverified=true").body
	if facets["unverified"] != float64(4) || facets["total"] != float64(4) {
		t.Errorf("unverified, total = %v, %v, want 4, 4", facets["unverified"], facets["total"])
	}
	verified := newInventoryFixture(t)
	verified.uploadEstate(record.StatusComplete)
	if got := identityKeys(verified.get("/api/v1/identities?unverified=true")); got != nil {
		t.Errorf("unverified after a complete scan = %v, want none", got)
	}
	complete := verified.get("/api/v1/identities/facets").body
	if complete["unverified"] != float64(0) || complete["total"] != float64(4) {
		t.Errorf("after a complete scan unverified, total = %v, %v, want 0, 4",
			complete["unverified"], complete["total"])
	}
}

func TestIdentityFiltersRefuseOversizedValues(t *testing.T) {
	f := newInventoryFixture(t)
	tooMany := strings.Repeat("source_id="+f.source+"&", 101)
	longOwner := "owner=" + strings.Repeat("k", 1025)
	for _, query := range []string{tooMany, longOwner} {
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/identities?"+query, aliceToken, nil)
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/identities/facets?"+query,
			aliceToken, nil)
	}
	enough := strings.Repeat("source_id="+f.source+"&", 100)
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/identities?"+enough, aliceToken, nil)
}
