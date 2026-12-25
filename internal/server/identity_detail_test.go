package server_test

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/record"
)

// grantOf records that identity n holds the grant definition named role.
func grantOf(n int, role string, privileged bool) record.Line {
	return record.Relationship{
		Type: record.TypeRelationship, Key: fmt.Sprintf("fake:grant-%d-%s", n, role), Unit: unitApps,
		Rel: record.RelHasPermission, From: record.Ref{Key: fmt.Sprintf("fake:%d", n)},
		To: record.Ref{Key: "fake:resource", RefKind: record.RefIdentity},
		Attributes: map[string]any{
			"privileged": privileged,
			"grant":      map[string]any{"key": "fake:role-" + role, "ref_kind": "definition"},
		},
	}
}

func credentialUsedAt(key string, at time.Time) record.Line {
	return record.Usage{
		Type: record.TypeUsage, Key: key, Unit: unitActivity,
		LastUsedAt: &at, Basis: "sign_in", Window: "P30D",
	}
}

// findingFor fails the test unless findings hold check on objectKey.
func findingFor(t *testing.T, findings []any, check, objectKey string) {
	t.Helper()
	for _, item := range findings {
		finding := item.(map[string]any)
		if finding["check"] == check && finding["object_key"] == objectKey {
			return
		}
	}
	t.Fatalf("no %s finding on %s in %v", check, objectKey, findings)
}

// One identity's page holds its summary, the credentials it holds with their
// last use, and the open findings of it and of those credentials.
func TestIdentityDetail(t *testing.T) {
	f := newInventoryFixture(t)
	used := f.clock.Add(-48 * time.Hour)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(9, "Owner app"), ownedBy(9, 1),
		secretHeldBy(1, 1, "2026-10-20T00:00:00Z"), secretHeldBy(2, 1, record.ExpiryUnknown),
		secretHeldBy(3, 1, record.ExpiryUnknown),
		grantOf(1, "admin", true), credentialUsedAt("fake:secret-1", used),
		record.Usage{
			Type: record.TypeUsage, Key: "fake:secret-3", Unit: unitActivity,
			Basis: "sign_in", Window: "P30D",
		},
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)

	detail := f.get("/api/v1/identities/" + f.objectID("fake:1")).body
	if detail["key"] != "fake:1" {
		t.Errorf("key = %v", detail["key"])
	}
	summaries, _ := detail["summaries"].([]any)
	if len(summaries) != 1 {
		t.Fatalf("summaries = %v, want one per source", summaries)
	}
	summary := summaries[0].(map[string]any)
	if summary["display_name"] != "Billing" || summary["source_id"] != f.source {
		t.Errorf("summary = %v", summary)
	}
	if grants := summary["grants"].(map[string]any); grants["privileged"] != float64(1) {
		t.Errorf("summary grants = %v", grants)
	}

	credentials, _ := detail["credentials"].([]any)
	usage := map[string]map[string]any{}
	for _, item := range credentials {
		held := item.(map[string]any)
		usage[held["record"].(map[string]any)["key"].(string)] = held["usage"].(map[string]any)
	}
	if len(usage) != 3 {
		t.Fatalf("credentials = %v, want all three secrets", credentials)
	}
	lastUse := used.Format(time.RFC3339)
	if got := usage["fake:secret-1"]; got["known"] != true || got["last_used_at"] != lastUse {
		t.Errorf("secret-1 usage = %v, want its last use", got)
	}
	if got := usage["fake:secret-2"]; got["known"] != false || got["last_used_at"] != nil {
		t.Errorf("secret-2 usage = %v, want none known", got)
	}
	if got := usage["fake:secret-3"]; got["known"] != true || got["last_used_at"] != nil {
		t.Errorf("secret-3 usage = %v, want known with no use in the window", got)
	}

	findings, _ := detail["findings"].([]any)
	findingFor(t, findings, "credential_expiring", "fake:secret-1")
	for _, item := range findings {
		if key := item.(map[string]any)["object_key"]; key != "fake:1" && key != "fake:secret-1" {
			t.Errorf("finding on %v, which is not the identity or its credential", key)
		}
	}
}

// An object that is not an identity, or no object at all, is not found.
func TestIdentityDetailNotFound(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), secretHeldBy(1, 1, record.ExpiryUnknown),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	for _, id := range []string{f.objectID("fake:secret-1"), uuid.NewString()} {
		f.expect(http.StatusNotFound, http.MethodGet, "/api/v1/identities/"+id, aliceToken, nil)
	}
	f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/identities/not-a-uuid", aliceToken, nil)
}

// An identity no longer in the source keeps its page, marked absent.
func TestIdentityDetailAbsent(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "Billing"), app(2, "Payroll")},
		record.StatusComplete, "tenant-1"), http.StatusCreated)
	id := f.objectID("fake:2")
	f.upload(f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	summaries, _ := f.get("/api/v1/identities/" + id).body["summaries"].([]any)
	if len(summaries) != 1 || summaries[0].(map[string]any)["presence"] != "absent" {
		t.Errorf("summaries = %v, want the absent identity", summaries)
	}
}

// grant= finds the identities holding one grant definition, so a page can
// say how many others hold a permission.
func TestIdentityGrantFilter(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(2, "Payroll"), app(3, "Archive"),
		grantOf(1, "admin", true), grantOf(2, "admin", true), grantOf(3, "reader", false),
		grant(3, true),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)

	for grant, want := range map[string][]string{
		"fake:role-admin":  {"fake:1", "fake:2"},
		"fake:role-reader": {"fake:3"},
		"fake:role-none":   nil,
	} {
		page := f.get("/api/v1/identities?sort=name&include_total=true&grant=" + url.QueryEscape(grant))
		if got := identityKeys(page); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
			t.Errorf("grant=%s = %v, want %v", grant, got, want)
		}
		if page.body["total"] != float64(len(want)) {
			t.Errorf("grant=%s total = %v, want %d", grant, page.body["total"], len(want))
		}
	}
	facets := f.get("/api/v1/identities/facets?grant=fake:role-admin").body
	if facets["total"] != float64(2) {
		t.Errorf("facets total = %v, want 2", facets["total"])
	}
	// The bound counts characters, not bytes: "é" is two bytes.
	f.get("/api/v1/identities?grant=" + url.QueryEscape(strings.Repeat("é", 1024)))
	for _, grant := range []string{"", strings.Repeat("é", 1025)} {
		f.expect(http.StatusBadRequest, http.MethodGet,
			"/api/v1/identities?grant="+url.QueryEscape(grant), aliceToken, nil)
	}
}

// object_id narrows the change events to one object's records.
func TestObjectEvents(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "Billing"), app(2, "Payroll")},
		record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.upload(f.stream([]record.Line{app(1, "Billing EU")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)

	for key, want := range map[string]string{"fake:1": "changed", "fake:2": "absent"} {
		id := f.objectID(key)
		events, _ := f.get("/api/v1/events?object_id=" + id).body["events"].([]any)
		if len(events) == 0 {
			t.Fatalf("%s has no events", key)
		}
		for _, item := range events {
			event := item.(map[string]any)
			if event["key"] != key || event["object_id"] != id {
				t.Errorf("events of %s include %v", key, event)
			}
		}
		if got := events[0].(map[string]any)["event"]; got != want {
			t.Errorf("%s newest event = %v, want %s", key, got, want)
		}
		filtered, _ := f.get("/api/v1/events?event=appeared&object_id=" + id).body["events"].([]any)
		for _, item := range filtered {
			if item.(map[string]any)["event"] != "appeared" {
				t.Errorf("event=appeared returned %v", item)
			}
		}
	}
	f.expect(http.StatusNotFound, http.MethodGet, "/api/v1/events?object_id="+uuid.NewString(),
		aliceToken, nil)
}
