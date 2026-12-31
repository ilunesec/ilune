package server_test

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
)

func secretHeldBy(n, holder int, expiry string) record.Line {
	return record.Credential{
		Type: record.TypeCredential, Key: fmt.Sprintf("fake:secret-%d", n), Unit: unitApps,
		Kind: record.CredentialSecret, Expiry: expiry, State: record.CredentialActive,
		Holder: record.Ref{Key: fmt.Sprintf("fake:%d", holder), RefKind: record.RefIdentity},
	}
}

func usedAt(n int, at *time.Time) record.Line {
	return record.Usage{
		Type: record.TypeUsage, Key: fmt.Sprintf("fake:%d", n), Unit: unitActivity,
		LastUsedAt: at, Basis: "sign_in", Window: "P30D",
	}
}

func thirdParty(n int, name string) record.Line {
	identity, _ := app(n, name).(record.Identity)
	identity.Origin = record.OriginThirdParty
	return identity
}

// identityKeys lists the keys of a page of identities, in order.
func identityKeys(res response) []string {
	var keys []string
	identities, _ := res.body["identities"].([]any)
	for _, identity := range identities {
		keys = append(keys, identity.(map[string]any)["key"].(string))
	}
	return keys
}

func identityByKey(t *testing.T, res response, key string) map[string]any {
	t.Helper()
	identities, _ := res.body["identities"].([]any)
	for _, identity := range identities {
		if found := identity.(map[string]any); found["key"] == key {
			return found
		}
	}
	t.Fatalf("no identity %s in %s", key, res.raw)
	return nil
}

// uploadEstate records three identities:
//
//   - billing is owned, has two secrets and one privileged grant, and was
//     used recently
//   - payroll is third-party and unowned, with an old use
//   - archive is unowned and has no usage record
func (f *inventoryFixture) uploadEstate(apps record.Status) {
	f.t.Helper()
	recent := f.clock.Add(-24 * time.Hour)
	old := f.clock.Add(-200 * 24 * time.Hour)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), thirdParty(2, "payroll"), app(3, "archive"), app(9, "Owner app"),
		ownedBy(1, 9), ownedBy(9, 1),
		secretHeldBy(1, 1, "2026-10-20T00:00:00Z"), secretHeldBy(2, 1, record.ExpiryUnknown),
		grant(1, true),
		usedAt(1, &recent), usedAt(2, &old),
	}, apps, "tenant-1"), http.StatusCreated)
}

func TestIdentitySummaryRows(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEstate(record.StatusComplete)
	page := f.get("/api/v1/identities?sort=name")
	byName := []string{"fake:3", "fake:1", "fake:9", "fake:2"}
	if got := identityKeys(page); !slices.Equal(got, byName) {
		t.Errorf("order = %v, want by display name ignoring case", got)
	}

	billing := identityByKey(t, page, "fake:1")
	owners, _ := billing["owners"].([]any)
	if len(owners) != 1 || owners[0].(map[string]any)["key"] != "fake:9" {
		t.Errorf("owners = %v", billing["owners"])
	} else if kind := owners[0].(map[string]any)["ref_kind"]; kind != "identity" {
		t.Errorf("owner ref_kind = %v, want identity so the UI does not link it as a person", kind)
	}
	credentials := billing["credentials"].(map[string]any)
	if credentials["count"] != float64(2) || credentials["nearest_expiry"] != "2026-10-20T00:00:00Z" {
		t.Errorf("credentials = %v, want 2 with the dated expiry", credentials)
	}
	grants := billing["grants"].(map[string]any)
	if grants["count"] != float64(1) || grants["privileged"] != float64(1) {
		t.Errorf("grants = %v", grants)
	}
	usage := billing["usage"].(map[string]any)
	if usage["known"] != true || usage["last_used_at"] == nil {
		t.Errorf("usage = %v", usage)
	}

	archive := identityByKey(t, page, "fake:3")
	if usage := archive["usage"].(map[string]any); usage["known"] != false {
		t.Errorf("an identity without a usage record has known use: %v", usage)
	}
	if _, dated := archive["credentials"].(map[string]any)["nearest_expiry"]; dated {
		t.Error("an identity without credentials has an expiry")
	}
	if archive["display_name"] != "archive" || archive["origin"] != "internal" {
		t.Errorf("archive = %v", archive)
	}
}

func TestIdentityFilters(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEstate(record.StatusComplete)
	for query, want := range map[string][]string{
		"owner_state=none":                     {"fake:2", "fake:3"},
		"privileged=true":                      {"fake:1"},
		"expiring_before=2026-11-01T00:00:00Z": {"fake:1"},
		"expiring_before=2026-10-01T00:00:00Z": nil,
		"use=stale":                            {"fake:2"},
		"origin=third_party":                   {"fake:2"},
		"q=BILL":                               {"fake:1"},
		"kind=fake.app&presence=absent":        nil,
	} {
		got := identityKeys(f.get("/api/v1/identities?sort=name&order=desc&" + query))
		if !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
}

func TestIdentityPaging(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEstate(record.StatusComplete)
	var seen []string
	path := "/api/v1/identities?sort=name&limit=1&include_total=true"
	for range 5 {
		page := f.get(path)
		seen = append(seen, identityKeys(page)...)
		if page.body["total"] != float64(4) {
			t.Errorf("total = %v, want 4", page.body["total"])
		}
		next, more := page.body["next_after"].(string)
		if !more {
			break
		}
		path = "/api/v1/identities?sort=name&limit=1&include_total=true&after=" + next
	}
	if !slices.Equal(seen, []string{"fake:3", "fake:1", "fake:9", "fake:2"}) {
		t.Errorf("pages = %v, want every identity once, in order", seen)
	}
	for _, query := range []string{"limit=501", "limit=0", "after=not-a-cursor"} {
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/identities?"+query, aliceToken, nil)
	}
}

func TestIdentityCounts(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEstate(record.StatusPartial)
	counts := f.get("/api/v1/identities/summary?source_id=" + f.source)
	if counts.body["total"] != float64(4) {
		t.Errorf("total = %v, want 4", counts.body["total"])
	}
	if counts.body["unverified"] != float64(4) {
		t.Errorf("unverified = %v, want 4 after a partial scan of their area", counts.body["unverified"])
	}
	byOrigin := counts.body["by_origin"].(map[string]any)
	if byOrigin["internal"] != float64(3) || byOrigin["third_party"] != float64(1) {
		t.Errorf("by_origin = %v", byOrigin)
	}
	if byKind := counts.body["by_kind"].(map[string]any); byKind["fake.app"] != float64(4) {
		t.Errorf("by_kind = %v", byKind)
	}
}

func TestIdentitiesStayInTheirWorkspace(t *testing.T) {
	f, other := newInventoryFixture(t), newInventoryFixture(t)
	f.uploadEstate(record.StatusComplete)
	if got := identityKeys(other.get("/api/v1/identities")); len(got) != 0 {
		t.Errorf("another workspace sees %v", got)
	}
	if total := other.get("/api/v1/identities/summary").body["total"]; total != float64(0) {
		t.Errorf("another workspace counts %v identities", total)
	}
}

// The list says whether each human owner's account is enabled, so that a client
// can tell whether the owner check could run.
func TestIdentityOwnersSayTheirAccountState(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(2, "payroll"),
		humanOwner(1, "fake:alice", record.AccountDisabled),
		humanOwner(2, "fake:bob", ""),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	page := f.get("/api/v1/identities")
	state := func(key string) any {
		owners, _ := identityByKey(t, page, key)["owners"].([]any)
		if len(owners) != 1 {
			t.Fatalf("%s owners = %v, want one", key, owners)
		}
		return owners[0].(map[string]any)["account_state"]
	}
	if got := state("fake:1"); got != "disabled" {
		t.Errorf("account_state = %v, want disabled", got)
	}
	if got := state("fake:2"); got != nil {
		t.Errorf("account_state = %v, want none where the source gave none", got)
	}
}
