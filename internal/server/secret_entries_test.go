package server_test

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/server"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// uploadEntries records an identity and two secret-store entries on 1 October
// 2026. Entry 1 never expires, and entry 2 expires on 20 October.
func (f *inventoryFixture) uploadEntries() {
	f.t.Helper()
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), entry(1, "db-password", record.ExpiryNone),
		entry(2, "api-key", "2026-10-20T00:00:00Z"),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
}

// Secret-store entries are rows of the identity list, with their store,
// expiry and state, issues from their own findings, and no owner or use.
func TestSecretEntriesListedWithIdentities(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEntries()
	page := f.get("/api/v1/identities?sort=name")
	wantKeys := []string{"fake:entry-2", "fake:1", "fake:entry-1"}
	if got := identityKeys(page); !slices.Equal(got, wantKeys) {
		t.Fatalf("identities = %v, want the identity and both entries", got)
	}
	if identity := identityByKey(t, page, "fake:1"); identity["record_type"] != "identity" ||
		identity["entry"] != nil {
		t.Errorf("identity = %v, want record_type identity and no entry", identity)
	}
	for key, want := range map[string]struct{ expiry, check string }{
		"fake:entry-1": {record.ExpiryNone, "secret_no_expiry"},
		"fake:entry-2": {"2026-10-20T00:00:00Z", "credential_expiring"},
	} {
		row := identityByKey(t, page, key)
		if row["record_type"] != "secret_entry" || row["category"] != "secret_entry" ||
			row["origin"] != "unknown" || row["kind"] != "fake.secret" {
			t.Errorf("%s = %v, want a secret entry", key, row)
		}
		facts, _ := row["entry"].(map[string]any)
		store, _ := facts["store"].(map[string]any)
		if store["key"] != "fake:store" || facts["expiry"] != want.expiry || facts["state"] != "active" {
			t.Errorf("%s entry = %v, want store fake:store, expiry %s, active", key, facts, want.expiry)
		}
		if row["owner_state"] != "not_recorded" || row["use"] != "not_measured" {
			t.Errorf("%s owner_state, use = %v, %v", key, row["owner_state"], row["use"])
		}
		issues, _ := row["issues"].(map[string]any)
		if !slices.Equal(issues["checks"].([]any), []any{want.check}) || issues["count"] != float64(1) {
			t.Errorf("%s issues = %v, want %s", key, issues, want.check)
		}
		if credentials := row["credentials"].(map[string]any); credentials["count"] != float64(0) {
			t.Errorf("%s credentials = %v, want none", key, credentials)
		}
	}
}

// record_type does not change the facet counts. expiring_before uses the
// entry's own expiry.
func TestSecretEntryFilters(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEntries()
	for query, want := range map[string][]string{
		"record_type=identity":                           {"fake:1"},
		"record_type=secret_entry":                       {"fake:entry-2", "fake:entry-1"},
		"record_type=identity&record_type=secret_entry":  {"fake:entry-2", "fake:1", "fake:entry-1"},
		"expiring_before=2026-11-01T00:00:00Z":           {"fake:entry-2"},
		"expiring_before=2026-10-01T00:00:00Z":           nil,
		"record_type=identity&check=credential_expiring": nil,
		"origin=unknown":                                 {"fake:entry-2", "fake:entry-1"},
		"origin=internal":                                {"fake:1"},
	} {
		got := identityKeys(f.get("/api/v1/identities?sort=name&" + query))
		if !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", query, got, want)
		}
	}
	f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/identities?record_type=credential",
		aliceToken, nil)
	f.expect(http.StatusBadRequest, http.MethodGet,
		"/api/v1/identities/facets?record_type=credential", aliceToken, nil)

	facets := f.get("/api/v1/identities/facets?record_type=identity").body
	recordTypes, _ := facets["record_type"].(map[string]any)
	if recordTypes["identity"] != float64(1) || recordTypes["secret_entry"] != float64(2) ||
		facets["total"] != float64(1) {
		t.Errorf("facets record_type = %v, total = %v, want 1 and 2 of 1", recordTypes, facets["total"])
	}
	entries := f.get("/api/v1/identities/facets?record_type=secret_entry").body
	checks, _ := entries["check"].(map[string]any)
	if checks["secret_no_expiry"] != float64(1) || checks["credential_expiring"] != float64(1) {
		t.Errorf("entry check facets = %v", checks)
	}
}

// An entry without access scopes has no effective access, so it does not look
// like nobody has access. An identity's page has none either.
func TestSecretEntryDetail(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEntries()
	detail := f.get("/api/v1/identities/" + f.objectID("fake:entry-2")).body
	summaries, _ := detail["summaries"].([]any)
	if len(summaries) != 1 || summaries[0].(map[string]any)["record_type"] != "secret_entry" {
		t.Fatalf("summaries = %v, want the entry", summaries)
	}
	findingFor(t, detail["findings"].([]any), "credential_expiring", "fake:entry-2")
	if access, ok := detail["effective_access"]; ok {
		t.Errorf("effective access = %v, want none for an entry without scopes", access)
	}
	if credentials, _ := detail["credentials"].([]any); len(credentials) != 0 {
		t.Errorf("credentials = %v, want none", credentials)
	}
	if access, ok := f.get("/api/v1/identities/" + f.objectID("fake:1")).body["effective_access"]; ok {
		t.Errorf("identity effective access = %v, want none", access)
	}
}

// These scopes are a group, a store in it and a store elsewhere.
const (
	testGroup  = "fake:group"
	testStore  = testGroup + "/store"
	otherStore = "fake:other-store"
)

// storeEntry is a secret-store entry of class that the given scopes reach.
func storeEntry(key string, class record.EntryClass, scopes ...string) record.Line {
	return record.SecretEntry{
		Type: record.TypeSecretEntry, Key: key, Unit: unitApps, Kind: "fake.entry", Class: class,
		Store: record.Ref{Key: testStore, RefKind: record.RefResource}, DisplayName: key,
		Expiry: "2027-01-01T00:00:00Z", State: record.CredentialActive, AccessScopes: scopes,
	}
}

// grantOn records that identity n holds a grant at scope that gives access to classes.
func grantOn(n int, scope string, access ...record.EntryClass) record.Line {
	return record.Relationship{
		Type: record.TypeRelationship, Key: fmt.Sprintf("fake:grant-%d-%s", n, scope),
		Unit: unitApps, Rel: record.RelHasPermission, From: record.Ref{Key: fmt.Sprintf("fake:%d", n)},
		To: record.Ref{Key: scope, RefKind: record.RefResource}, Access: access,
		Attributes: map[string]any{"privileged": false},
	}
}

// granteeKeys lists the grantees in an entry's effective access, sorted.
func (f *inventoryFixture) granteeKeys(key string) []string {
	f.t.Helper()
	access, _ := f.get("/api/v1/identities/" + f.objectID(key)).body["effective_access"].([]any)
	var keys []string
	for _, item := range access {
		keys = append(keys, item.(map[string]any)["grantee"].(map[string]any)["key"].(string))
	}
	slices.Sort(keys)
	return keys
}

// A grant gives access if it is on a scope that the entry lists and covers the
// entry's class. The server knows nothing else about the store.
func TestEntryEffectiveAccess(t *testing.T) {
	f := newInventoryFixture(t)
	lines := []record.Line{
		storeEntry("fake:secret", record.ClassSecret, testStore+"/secret", testStore, testGroup),
		storeEntry("fake:key", record.ClassKey, testStore, testGroup),
		storeEntry("fake:cert", record.ClassCertificate, testStore),
		storeEntry("fake:unscoped", record.ClassSecret),
		grantOn(1, testStore, record.ClassSecret, record.ClassCertificate),
		grantOn(2, testGroup, record.ClassKey),
		grantOn(3, testGroup),
		grantOn(4, testStore+"/secret", record.ClassSecret),
		grantOn(5, otherStore, record.ClassSecret, record.ClassKey, record.ClassCertificate),
		grantOn(6, testStore+"/key", record.ClassSecret),
	}
	for n := 1; n <= 6; n++ {
		lines = append(lines, app(n, fmt.Sprintf("App %d", n)))
	}
	f.upload(f.stream(lines, record.StatusComplete, "tenant-1"), http.StatusCreated)

	for key, want := range map[string][]string{
		"fake:secret":   {"fake:1", "fake:4"},
		"fake:key":      {"fake:2"},
		"fake:cert":     {"fake:1"},
		"fake:unscoped": nil,
	} {
		if got := f.granteeKeys(key); !slices.Equal(got, want) {
			t.Errorf("grantees of %s = %v, want %v", key, got, want)
		}
	}

	access, _ := f.get("/api/v1/identities/" + f.objectID("fake:key")).body["effective_access"].([]any)
	entry := access[0].(map[string]any)
	grantee, _ := entry["grantee"].(map[string]any)
	if grantee["object_id"] != f.objectID("fake:2") || grantee["display_name"] != "App 2" ||
		grantee["kind"] != "fake.app" {
		t.Errorf("grantee = %v, want App 2 with its object", grantee)
	}
	grant, _ := entry["grant"].(map[string]any)
	if grant["key"] != "fake:grant-2-"+testGroup {
		t.Errorf("grant = %v, want the group grant", grant["key"])
	}
}

// A grant that two sources both record counts as one grantee.
func TestEntryAccessOncePerGrant(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "App 1"), grantOn(1, testStore, record.ClassSecret),
		storeEntry("fake:kv-secret", record.ClassSecret, testStore),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.useSecondSource()
	f.upload(f.stream([]record.Line{app(1, "App 1"), grantOn(1, testStore, record.ClassSecret)},
		record.StatusComplete, "tenant-2"), http.StatusCreated)
	if got := f.granteeKeys("fake:kv-secret"); !slices.Equal(got, []string{"fake:1"}) {
		t.Errorf("grantees = %v, want fake:1 once", got)
	}
}

// An entry and an identity with the same key share one object. Both are listed,
// and the identity's issues include the entry's finding.
func TestEntrySharingKeyWithIdentity(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), secretHeldBy(1, 1, "2026-10-20T00:00:00Z"),
		record.SecretEntry{
			Class: record.ClassSecret,
			Type:  record.TypeSecretEntry, Key: "fake:1", Unit: unitApps, Kind: "fake.secret",
			Store:       record.Ref{Key: "fake:store", RefKind: record.RefResource},
			DisplayName: "billing", Expiry: record.ExpiryNone, State: record.CredentialActive,
			AccessScopes: []string{"fake:store"},
		},
		app(2, "Reader"), grantOn(2, "fake:store", record.ClassSecret),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	// The page has both the identity and the entry. The entry's scopes decide
	// the access.
	if got := f.granteeKeys("fake:1"); !slices.Equal(got, []string{"fake:2"}) {
		t.Errorf("grantees = %v, want the grant on the entry's store", got)
	}
	runs, _ := f.get("/api/v1/runs").body["runs"].([]any)
	if state := runs[0].(map[string]any)["state"]; state != "complete" {
		t.Fatalf("run state = %v, want complete", state)
	}
	page := f.get("/api/v1/identities?record_type=identity")
	issues, _ := identityByKey(t, page, "fake:1")["issues"].(map[string]any)
	want := []any{"credential_expiring", "no_owner", "secret_no_expiry"}
	checks, _ := issues["checks"].([]any)
	if !slices.Equal(checks, want) || issues["count"] != float64(len(want)) {
		t.Errorf("identity issues = %v, want %v", issues, want)
	}
	entries := identityKeys(f.get("/api/v1/identities?record_type=secret_entry"))
	if !slices.Equal(entries, []string{"fake:1"}) {
		t.Errorf("entries = %v, want the entry with the identity's key", entries)
	}
}

// The list and the detail return what an entry holds and how its key and
// certificate are described.
func TestEntryDescribesItsKeyAndCertificate(t *testing.T) {
	f := newInventoryFixture(t)
	hsm := true
	entry := storeEntry("fake:cert", record.ClassCertificate).(record.SecretEntry)
	entry.KeyInfo = &record.EntryKey{Algorithm: record.KeyEC, Curve: "P-256", HardwareBacked: &hsm}
	entry.Certificate = &record.EntryCertificate{
		Subject: "CN=api.example.test", SignatureAlgorithm: "ECDSA-SHA256", AutoRenew: &hsm,
	}
	f.upload(f.stream([]record.Line{entry}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	facts, _ := identityByKey(t, f.get("/api/v1/identities"), "fake:cert")["entry"].(map[string]any)
	key, _ := facts["key_info"].(map[string]any)
	certificate, _ := facts["certificate"].(map[string]any)
	if facts["class"] != "certificate" || key["algorithm"] != "ec" || key["curve"] != "P-256" ||
		key["hardware_backed"] != true || certificate["subject"] != "CN=api.example.test" ||
		certificate["auto_renew"] != true {
		t.Errorf("entry = %v", facts)
	}
}

// When one source's record of an entry is absent and another's is present,
// the present one decides the grantees, wherever the absent one sorts.
func TestEntryAccessComesFromAPresentRecord(t *testing.T) {
	f := newInventoryFixture(t)
	stale := storeEntry("fake:shared", record.ClassSecret).(record.SecretEntry)
	stale.DisplayName = "a-stale"
	// App 9 stays, so the deletion threshold lets the entry be marked absent.
	f.upload(f.stream([]record.Line{stale, app(9, "App 9")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	f.upload(f.stream([]record.Line{app(9, "App 9")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)

	f.useSecondSource()
	current := storeEntry("fake:shared", record.ClassSecret, testStore).(record.SecretEntry)
	current.DisplayName = "b-current"
	f.upload(f.stream([]record.Line{
		current, app(1, "App 1"), grantOn(1, testStore, record.ClassSecret),
	}, record.StatusComplete, "tenant-2"), http.StatusCreated)

	if got := f.granteeKeys("fake:shared"); !slices.Equal(got, []string{"fake:1"}) {
		t.Errorf("grantees = %v, want fake:1 from the present record", got)
	}
}

// A record with scopes decides, even if an older one without scopes sorts
// first.
func TestEntryAccessComesFromARecordWithScopes(t *testing.T) {
	f := newInventoryFixture(t)
	old := storeEntry("fake:shared", record.ClassSecret).(record.SecretEntry)
	old.DisplayName = "a-old"
	f.upload(f.stream([]record.Line{old}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.useSecondSource()
	current := storeEntry("fake:shared", record.ClassSecret, testStore).(record.SecretEntry)
	current.DisplayName = "b-current"
	f.upload(f.stream([]record.Line{
		current, app(1, "App 1"), grantOn(1, testStore, record.ClassSecret),
	}, record.StatusComplete, "tenant-2"), http.StatusCreated)

	if got := f.granteeKeys("fake:shared"); !slices.Equal(got, []string{"fake:1"}) {
		t.Errorf("grantees = %v, want fake:1 from the record with scopes", got)
	}
}

// The newest copy of a grant counts, so an older copy cannot keep access that
// was removed.
func TestRemovedAccessIsNotKeptByAnOlderCopy(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		storeEntry("fake:secret", record.ClassSecret, testStore),
		app(1, "App 1"), grantOn(1, testStore, record.ClassSecret),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	if got := f.granteeKeys("fake:secret"); !slices.Equal(got, []string{"fake:1"}) {
		t.Fatalf("grantees before = %v, want fake:1", got)
	}
	f.useSecondSource()
	f.upload(f.stream([]record.Line{app(1, "App 1"), grantOn(1, testStore)},
		record.StatusComplete, "tenant-2"), http.StatusCreated)
	if got := f.granteeKeys("fake:secret"); got != nil {
		t.Errorf("grantees after = %v, want none: the newest copy gives no access", got)
	}
}

// useSecondSource switches uploads to a second source, for the cases
// where two sources record the same entry or grant differently.
func (f *inventoryFixture) useSecondSource() {
	f.t.Helper()
	second := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "tenant-two", "integration": "fake",
			"config": map[string]string{"tenant_id": "tenant-2"},
		})
	f.source, _ = second.body["id"].(string)
}

// An entry that no source records has no access, even if grants still cover
// where it was.
func TestAbsentEntryHasNoEffectiveAccess(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		storeEntry("fake:gone", record.ClassSecret, testStore),
		app(1, "App 1"), grantOn(1, testStore, record.ClassSecret),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.upload(f.stream([]record.Line{app(1, "App 1"), grantOn(1, testStore, record.ClassSecret)},
		record.StatusComplete, "tenant-1"), http.StatusCreated)
	detail := f.get("/api/v1/identities/" + f.objectID("fake:gone")).body
	access, ok := detail["effective_access"].([]any)
	if !ok || len(access) != 0 {
		t.Errorf("effective access = %v, want an empty list for an absent entry", access)
	}
}

// Most integrations record entries without access scopes. Such an entry has no
// effective access, which is different from nobody having access. A grant
// without access classes is still accepted.
func TestUnscopedEntryLeavesEffectiveAccessOut(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		storeEntry("fake:unscoped", record.ClassSecret),
		app(1, "App 1"), grantOn(1, "fake:unscoped"),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	detail := f.get("/api/v1/identities/" + f.objectID("fake:unscoped")).body
	for _, field := range []string{
		"effective_access", "inherited_access_unread", "earlier_access_scopes",
	} {
		if value, ok := detail[field]; ok {
			t.Errorf("%s = %v, want it absent: Ilune did not work out the access", field, value)
		}
	}
	object := f.get("/api/v1/objects/" + f.objectID("fake:unscoped")).body
	incoming, _ := object["incoming"].([]any)
	if len(incoming) != 1 || incoming[0].(map[string]any)["key"] != "fake:grant-1-fake:unscoped" {
		t.Errorf("incoming = %v, want the grant without access classes", incoming)
	}
}

// When two sources' records of an entry both list scopes, the one seen
// last decides, wherever it sorts.
func TestNewestRecordWithScopesDecidesAccess(t *testing.T) {
	f := newInventoryFixture(t)
	older := storeEntry("fake:shared", record.ClassSecret, otherStore).(record.SecretEntry)
	older.DisplayName = "a-older"
	f.upload(f.stream([]record.Line{
		older, app(2, "App 2"), grantOn(2, otherStore, record.ClassSecret),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.useSecondSource()
	newer := storeEntry("fake:shared", record.ClassSecret, testStore).(record.SecretEntry)
	newer.DisplayName = "b-newer"
	f.upload(f.stream([]record.Line{
		newer, app(1, "App 1"), grantOn(1, testStore, record.ClassSecret),
	}, record.StatusComplete, "tenant-2"), http.StatusCreated)
	if got := f.granteeKeys("fake:shared"); !slices.Equal(got, []string{"fake:1"}) {
		t.Errorf("grantees = %v, want fake:1 from the newer record", got)
	}
}

// unreadEntry is storeEntry from a scan that could not read the access
// inherited from above the store.
func unreadEntry(key string, scopes ...string) record.Line {
	entry := storeEntry(key, record.ClassSecret, scopes...).(record.SecretEntry)
	entry.InheritedAccessUnread = true
	return entry
}

// earlierAccess is an entry's inherited-access state and, by grant key,
// whether each grant's access is from an earlier read.
func (f *inventoryFixture) earlierAccess(key string) (map[string]any, map[string]any) {
	f.t.Helper()
	detail := f.get("/api/v1/identities/" + f.objectID(key)).body
	earlier := map[string]any{}
	access, _ := detail["effective_access"].([]any)
	for _, entry := range access {
		grant, _ := entry.(map[string]any)["grant"].(map[string]any)
		earlier[fmt.Sprint(grant["key"])] = entry.(map[string]any)["earlier_read"]
	}
	return detail, earlier
}

// When a scan cannot read the access inherited from above the store, the
// entry says so, names the scopes kept from its earlier read, and marks the
// grants that reach it through them.
func TestEntryAccessFromAnEarlierRead(t *testing.T) {
	f := newInventoryFixture(t)
	grants := []record.Line{
		app(1, "App 1"), grantOn(1, testStore, record.ClassSecret),
		app(2, "App 2"), grantOn(2, testGroup, record.ClassSecret),
	}
	f.upload(f.stream(append([]record.Line{
		storeEntry("fake:kept", record.ClassSecret, testStore, testGroup),
	}, grants...), record.StatusComplete, "tenant-1"), http.StatusCreated)
	detail, earlier := f.earlierAccess("fake:kept")
	if detail["inherited_access_unread"] != false || fmt.Sprint(detail["earlier_access_scopes"]) !=
		"[]" || earlier["fake:grant-2-"+testGroup] != false {
		t.Errorf("after a full read: %v, earlier %v; want nothing from an earlier read",
			detail, earlier)
	}
	f.upload(f.stream(append([]record.Line{unreadEntry("fake:kept", testStore)}, grants...),
		record.StatusComplete, "tenant-1"), http.StatusCreated)
	detail, earlier = f.earlierAccess("fake:kept")
	if detail["inherited_access_unread"] != true ||
		fmt.Sprint(detail["earlier_access_scopes"]) != "["+testGroup+"]" {
		t.Errorf("after an unread scan: %v, want the group kept from the earlier read", detail)
	}
	if earlier["fake:grant-1-"+testStore] != false || earlier["fake:grant-2-"+testGroup] != true {
		t.Errorf("earlier_read by grant = %v, want only the group's grant", earlier)
	}
}

// wideEntry uploads fake:wide with n scopes and a grant on each, and returns
// the scopes. It also updates the database statistics. Otherwise the grants
// query can take minutes, longer than the API's time limit.
func (f *inventoryFixture) wideEntry(n int, unread bool) []string {
	f.t.Helper()
	all := make([]string, n)
	grants := make([]record.Line, n)
	for i := range n {
		all[i] = fmt.Sprintf("fake:scope-%04d", i)
		grants[i] = grantOn(i, all[i], record.ClassSecret)
	}
	f.upload(f.stream(append([]record.Line{storeEntry("fake:wide", record.ClassSecret, all...)},
		grants...), record.StatusComplete, "tenant-1"), http.StatusCreated)
	if unread {
		f.upload(f.stream(append([]record.Line{unreadEntry("fake:wide", all[:n/2]...)},
			grants...), record.StatusComplete, "tenant-1"), http.StatusCreated)
	}
	if err := f.access.Store.AnalyzeInventory(context.Background()); err != nil {
		f.t.Fatalf("update the statistics: %v", err)
	}
	return all
}

// An entry with thousands of scopes, half of them kept from an earlier read,
// marks exactly the grants on those scopes.
func TestEntryAccessWithManyEarlierScopes(t *testing.T) {
	const scopes = 2000
	f := newInventoryFixture(t)
	all := f.wideEntry(scopes, true)
	_, earlier := f.earlierAccess("fake:wide")
	if len(earlier) != scopes {
		t.Fatalf("grants = %d, want %d", len(earlier), scopes)
	}
	for n, scope := range all {
		want := n >= scopes/2
		if got := earlier[fmt.Sprintf("fake:grant-%d-%s", n, scope)]; got != want {
			t.Fatalf("earlier_read of the grant on %s = %v, want %v", scope, got, want)
		}
	}
}

// Looking up grants must take time linear in the number of earlier scopes.
// Searching the list once for each of 2,000 grants would take about ten times
// as long as putting the scopes in a set, and thirty times with the race
// detector. The limit is based on the time to build the set, so it works on
// slow machines too. Scopes without grants cost the database nothing.
//
// A million scopes is more than an entry may have, but with fewer the limit is
// too close to the slow case.
func TestEntryAccessLookupIsLinear(t *testing.T) {
	const scopes = 2000
	f := newInventoryFixture(t)
	all := f.wideEntry(scopes, false)
	earlier := all[scopes/2:]
	unmatched := slices.Clone(earlier)
	for n := range 1_000_000 {
		unmatched = append(unmatched, fmt.Sprintf("fake:no-grant-%07d", n))
	}
	// The fastest of two runs each, alternated, so a pause on a loaded machine
	// counts against none of them.
	setTime, base, wide := time.Duration(math.MaxInt64), time.Duration(math.MaxInt64),
		time.Duration(math.MaxInt64)
	for range 2 {
		setTime = min(setTime, timeSet(unmatched))
		base = min(base, f.timedEntryAccess(all, earlier))
		wide = min(wide, f.timedEntryAccess(all, unmatched))
	}
	bound := 3*setTime + time.Second
	t.Logf("lookup took %v, and %v with a million more earlier scopes (bound %v added)",
		base, wide, bound)
	if added := wide - base; added > bound {
		t.Errorf("a million more earlier scopes added %v, want under %v: is the lookup "+
			"no longer linear?", added, bound)
	}
}

// timeSet returns how long it takes to put scopes in a set.
func timeSet(scopes []string) time.Duration {
	start := time.Now()
	set := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		set[scope] = true
	}
	return time.Since(start)
}

// timedEntryAccess looks up the grants that reach an entry on every one of
// scopes, with earlier kept from an earlier read, checks that it finds a
// grant on each scope and that the second half are marked earlier, and
// returns how long the lookup took.
func (f *inventoryFixture) timedEntryAccess(scopes, earlier []string) time.Duration {
	f.t.Helper()
	ctx := context.Background()
	var access []apiserver.EntryAccess
	start := time.Now()
	err := f.access.Store.InWorkspace(ctx, f.access.Workspace, func(q *db.Queries) error {
		var err error
		access, err = server.EntryAccessOf(ctx, q, string(record.ClassSecret), scopes, earlier)
		return err
	})
	took := time.Since(start)
	if err != nil {
		f.t.Fatalf("entry access: %v", err)
	}
	if len(access) != len(scopes) {
		f.t.Fatalf("grants = %d, want %d", len(access), len(scopes))
	}
	isEarlier := make(map[string]*bool, len(access))
	for _, grant := range access {
		isEarlier[grant.Grant.Key] = grant.EarlierRead
	}
	for n, scope := range scopes {
		want := n >= len(scopes)/2
		got := isEarlier[fmt.Sprintf("fake:grant-%d-%s", n, scope)]
		if got == nil {
			f.t.Fatalf("the grant on %s is missing or has no earlier_read", scope)
		}
		if *got != want {
			f.t.Fatalf("earlier_read of the grant on %s = %v, want %v", scope, *got, want)
		}
	}
	return took
}

// The first scan has no earlier read to keep scopes from.
func TestEntryFirstScanWithInheritedAccessUnread(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		unreadEntry("fake:new", testStore), app(1, "App 1"),
		grantOn(1, testStore, record.ClassSecret), storeEntry("fake:unscoped", record.ClassSecret),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	detail, earlier := f.earlierAccess("fake:new")
	if detail["inherited_access_unread"] != true ||
		fmt.Sprint(detail["earlier_access_scopes"]) != "[]" ||
		earlier["fake:grant-1-"+testStore] != false {
		t.Errorf("detail = %v, earlier %v; want unread with no earlier scopes", detail, earlier)
	}
	// An identity, and an entry recorded without scopes, say nothing of inherited access.
	for _, key := range []string{"fake:1", "fake:unscoped"} {
		detail := f.get("/api/v1/identities/" + f.objectID(key)).body
		if _, has := detail["inherited_access_unread"]; has {
			t.Errorf("%s = %v, want no inherited access state", key, detail)
		}
	}
}

// A record with all scopes read beats a newer one without.
func TestFullyReadRecordDecidesAccess(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		storeEntry("fake:shared", record.ClassSecret, otherStore), app(2, "App 2"),
		grantOn(2, otherStore, record.ClassSecret),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.useSecondSource()
	f.upload(f.stream([]record.Line{
		unreadEntry("fake:shared", testStore), app(1, "App 1"),
		grantOn(1, testStore, record.ClassSecret),
	}, record.StatusComplete, "tenant-2"), http.StatusCreated)
	if got := f.granteeKeys("fake:shared"); !slices.Equal(got, []string{"fake:2"}) {
		t.Errorf("grantees = %v, want fake:2 from the fully read record", got)
	}
	if detail, _ := f.earlierAccess("fake:shared"); detail["inherited_access_unread"] != false {
		t.Errorf("inherited_access_unread = %v, want the deciding record's false",
			detail["inherited_access_unread"])
	}
}

// A grantee has an object ID only while a source that is not deleted records it
// as an identity, so the ID always opens a page. Its grant stays listed.
func TestGranteeOfADeletedSourceHasNoObject(t *testing.T) {
	f := newInventoryFixture(t)
	grantWithName := func(n int) record.Line {
		grant := grantOn(n, testStore, record.ClassSecret).(record.Relationship)
		grant.From.DisplayName = fmt.Sprintf("Named %d", n)
		return grant
	}
	// The first source records the use of App 2, but not App 2 itself.
	f.upload(f.stream([]record.Line{
		storeEntry("fake:secret", record.ClassSecret, testStore),
		grantWithName(1), grantWithName(2),
		record.Usage{
			Type: record.TypeUsage, Key: "fake:2", Unit: unitActivity,
			Basis: "sign_in", Window: "P30D",
		},
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.useSecondSource()
	f.upload(f.stream([]record.Line{app(1, "App 1"), app(2, "App 2")},
		record.StatusComplete, "tenant-2"), http.StatusCreated)

	path := "/api/v1/identities/" + f.objectID("fake:secret")
	grantees := func() map[string]map[string]any {
		access, _ := f.get(path).body["effective_access"].([]any)
		byKey := map[string]map[string]any{}
		for _, item := range access {
			grantee := item.(map[string]any)["grantee"].(map[string]any)
			byKey[grantee["key"].(string)] = grantee
		}
		return byKey
	}
	for key, grantee := range grantees() {
		if grantee["object_id"] != f.objectID(key) {
			t.Errorf("grantee before = %v, want the object of %s", grantee, key)
		}
	}

	f.expect(http.StatusNoContent, http.MethodDelete, f.sourcePath(), aliceToken, nil)
	after := grantees()
	if len(after) != 2 {
		t.Fatalf("grantees after = %v, want both grants still listed", after)
	}
	for key, want := range map[string]string{"fake:1": "Named 1", "fake:2": "Named 2"} {
		grantee := after[key]
		if id, ok := grantee["object_id"]; ok {
			page := f.call(http.MethodGet, fmt.Sprintf("/api/v1/identities/%s", id), aliceToken, nil)
			t.Errorf("grantee %s has object %v, whose page answers %d", key, id, page.status)
		}
		if grantee["display_name"] != want || grantee["kind"] != nil {
			t.Errorf("grantee %s = %v, want the name from the grant and no kind", key, grantee)
		}
	}
}
