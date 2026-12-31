package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/server"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

const (
	unitApps     record.Unit = "apps/tenant"
	unitActivity record.Unit = "activity/tenant"
)

func fakeMetadata() sdk.Metadata {
	return sdk.Metadata{
		ID: "fake", DisplayName: "Fake", Version: "1.0.0",
		Namespaces: []string{"fake"}, IdentityKinds: []string{"fake.app", "entra.managed_identity"},
		SignIn: sdk.SignIn{AuthMethods: []string{"azure"}, CredentialType: "azure_cli"},
		Hosts: func(settings map[string]string) []string {
			if settings["tenant_id"] == "hostless" {
				return nil
			}
			return []string{"api.fake.example"}
		},
		Units: []sdk.UnitKind{
			{
				ID: "apps", SubScope: "tenant", Required: true,
				Produces: []record.Type{
					record.TypeIdentity, record.TypeCredential, record.TypeSecretEntry,
					record.TypeRelationship,
				},
				Relationships: []record.Rel{
					record.RelOwnedBy, record.RelHasPermission, record.RelFederatedWith,
				},
			},
			{ID: "activity", SubScope: "tenant", Produces: []record.Type{record.TypeUsage}},
		},
		Config: []sdk.ConfigField{
			{Name: "tenant_id", Help: "the tenant", Required: true},
			{Name: "regions", Help: "the regions", List: true},
		},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeCredential: {"valid_from": sdk.AttrString},
			record.TypeIdentity:   {"valid_from": sdk.AttrString},
			record.TypeRelationship: {
				"privileged": sdk.AttrBool, "grant": sdk.AttrRef,
				"grant_kind": sdk.AttrString, "secret_permissions": sdk.AttrStrings,
				"key_permissions": sdk.AttrStrings,
			},
		},
	}
}

func fakeConnectors(id string) (sdk.Metadata, bool) {
	meta := fakeMetadata()
	return meta, id == meta.ID
}

// inventoryFixture is the API with an administrator and one source.
type inventoryFixture struct {
	*fixture
	source string
	clock  time.Time
	// origin, when set, is what the fixture's streams report about where they ran.
	origin *record.ScanOrigin
}

func newInventoryFixture(t *testing.T) *inventoryFixture {
	t.Helper()
	f := newFixture(t)
	database := f.access.Store
	f.handler = mustNew(t, server.Config{
		Database: database, Access: f.access, Connectors: []sdk.Metadata{fakeMetadata()},
		Ingest: &ingest.Service{Store: database, Metadata: fakeConnectors},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Build:  server.Build{Version: "1.2.3", Commit: "0123abc"},
	})
	f.becomeAdmin()
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "tenant-one", "integration": "fake",
			"config": map[string]string{"tenant_id": "tenant-1"},
		})
	id, _ := created.body["id"].(string)
	return &inventoryFixture{
		fixture: f, source: id, clock: time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC),
	}
}

func app(n int, name string) record.Line {
	return record.Identity{
		Type: record.TypeIdentity, Key: fmt.Sprintf("fake:%d", n), Unit: unitApps,
		Kind: "fake.app", Category: record.CategoryWorkload, DisplayName: name,
		SourceState: record.SourceStateEnabled, Origin: record.OriginInternal,
	}
}

// entry is a secret-store entry named name that expires at expiry.
func entry(n int, name, expiry string) record.Line {
	return record.SecretEntry{
		Class: record.ClassSecret,
		Type:  record.TypeSecretEntry, Key: fmt.Sprintf("fake:entry-%d", n), Unit: unitApps,
		Kind: "fake.secret", Store: record.Ref{Key: "fake:store", RefKind: record.RefResource},
		DisplayName: name, Expiry: expiry, State: record.CredentialActive,
	}
}

// ownedBy records that identity n is owned by identity owner.
func ownedBy(n, owner int) record.Line {
	return record.Relationship{
		Type: record.TypeRelationship, Key: fmt.Sprintf("fake:owned-by-%d-%d", n, owner), Unit: unitApps,
		Rel: record.RelOwnedBy, From: record.Ref{Key: fmt.Sprintf("fake:%d", n)},
		To: record.Ref{Key: fmt.Sprintf("fake:%d", owner), RefKind: record.RefIdentity},
	}
}

// stream builds a scan file. apps is the status of the apps unit.
func (f *inventoryFixture) stream(lines []record.Line, apps record.Status, tenant string) []byte {
	f.t.Helper()
	assertion := record.Assertion{Unit: unitApps, Status: apps}
	if apps != record.StatusComplete {
		assertion.Reason = "test"
	}
	return f.streamAsserting(lines, assertion, tenant)
}

// streamAsserting is stream with the applications unit asserted as given.
func (f *inventoryFixture) streamAsserting(
	lines []record.Line, apps record.Assertion, tenant string,
) []byte {
	f.t.Helper()
	var out bytes.Buffer
	encoder := record.NewEncoder(&out)
	encode := func(line record.Line) {
		if err := encoder.Encode(line); err != nil {
			f.t.Fatalf("encode: %v", err)
		}
	}
	encode(record.Header{
		Type: record.TypeHeader, Schema: record.SchemaVersion,
		Connector: record.ConnectorInfo{ID: "fake", Version: "1.0.0"}, Runtime: "test",
		Source: map[string]string{"tenant_id": tenant}, Scope: []record.Unit{unitApps, unitActivity},
		StartedAt: f.clock,
		Origin:    f.origin,
	})
	counts := map[record.Type]int{}
	for _, line := range lines {
		encode(line)
		counts[line.LineType()]++
	}
	assertions := []record.Assertion{apps, {Unit: unitActivity, Status: record.StatusComplete}}
	for _, assertion := range assertions {
		encode(record.Coverage{Type: record.TypeCoverage, Assertion: assertion})
	}
	encode(record.Trailer{
		Type: record.TypeTrailer, Records: counts, Coverage: assertions,
		FinishedAt: f.clock.Add(time.Minute), Outcome: record.OutcomeComplete,
	})
	f.clock = f.clock.Add(time.Hour)
	return out.Bytes()
}

func (f *inventoryFixture) upload(data []byte, wantStatus int) response {
	f.t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"/api/v1/sources/"+f.source+"/uploads", bytes.NewReader(data))
	request.Header.Set("Authorization", "Bearer "+aliceToken)
	request.Header.Set("Content-Type", "application/x-ndjson")
	recorder := newUploadRecorder()
	f.handler.ServeHTTP(recorder, request)
	res := response{status: recorder.Code, raw: recorder.Body.String()}
	if res.status != wantStatus {
		f.t.Fatalf("upload = %d, want %d: %s", res.status, wantStatus, res.raw)
	}
	_ = jsonDecode(recorder.Body.Bytes(), &res.body)
	return res
}

func keysOf(res response) []string {
	var keys []string
	records, _ := res.body["records"].([]any)
	for _, r := range records {
		keys = append(keys, r.(map[string]any)["key"].(string))
	}
	return keys
}

func TestSources(t *testing.T) {
	f := newInventoryFixture(t)
	listed := f.get("/api/v1/sources")
	if len(listed.list) != 1 {
		t.Fatalf("sources = %s", listed.raw)
	}
	got := f.get("/api/v1/sources/" + f.source)
	if got.body["name"] != "tenant-one" {
		t.Errorf("source = %v", got.body)
	}
	for _, body := range []map[string]any{
		{"name": "tenant-one", "integration": "fake", "config": map[string]string{"tenant_id": "x"}},
		{"name": "other", "integration": "github", "config": map[string]string{}},
		{"name": "other", "integration": "fake", "config": map[string]string{}},
		{
			"name": "other", "integration": "fake",
			"config": map[string]string{"tenant_id": "x", "client_secret": "s"},
		},
		{"name": "", "integration": "fake", "config": map[string]string{"tenant_id": "x"}},
		{
			"name": "same-tenant", "integration": "fake",
			"config": map[string]string{"tenant_id": "tenant-1"},
		},
	} {
		f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/sources", aliceToken, body)
	}
	f.expect(http.StatusNotFound, http.MethodGet, "/api/v1/sources/"+uuidZero, aliceToken, nil)
}

const uuidZero = "00000000-0000-0000-0000-000000000001"

func TestUploadAndQuery(t *testing.T) {
	f := newInventoryFixture(t)
	run := f.upload(f.stream([]record.Line{app(1, "billing"), app(2, "payroll"), ownedBy(2, 1)},
		record.StatusComplete, "tenant-1"), http.StatusCreated)
	if run.body["state"] != "complete" || run.body["trigger"] != "upload" {
		t.Fatalf("run = %v", run.body)
	}
	coverage, _ := run.body["coverage"].([]any)
	if len(coverage) != 2 {
		t.Errorf("coverage = %v", run.body["coverage"])
	}

	identities := f.get("/api/v1/records?type=identity")
	if got := keysOf(identities); !slices.Equal(got, []string{"fake:1", "fake:2"}) {
		t.Errorf("identities = %v", got)
	}
	search := f.get("/api/v1/records?q=BILL")
	if got := keysOf(search); !slices.Equal(got, []string{"fake:1"}) {
		t.Errorf("search = %v", got)
	}
	owned := f.get("/api/v1/records?kind=owned_by")
	if got := keysOf(owned); !slices.Equal(got, []string{"fake:owned-by-2-1"}) {
		t.Errorf("relationships = %v", got)
	}
	runs := f.get("/api/v1/runs?source_id=" + f.source)
	if list, _ := runs.body["runs"].([]any); len(list) != 1 {
		t.Errorf("runs = %s", runs.raw)
	}
	f.get("/api/v1/runs/" + run.body["id"].(string))
}

func TestSecretEntriesAreStoredAndFiltered(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		entry(1, "db-password", "2026-10-15T00:00:00Z"),
		entry(2, "api-token", record.ExpiryNone),
		app(1, "billing"),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)

	entries := f.get("/api/v1/records?type=secret_entry")
	if got := keysOf(entries); !slices.Equal(got, []string{"fake:entry-1", "fake:entry-2"}) {
		t.Errorf("secret entries = %v", got)
	}
	search := f.get("/api/v1/records?q=db-pass")
	if got := keysOf(search); !slices.Equal(got, []string{"fake:entry-1"}) {
		t.Errorf("search = %v", got)
	}
	expiring := f.get("/api/v1/records?expiring_before=2026-11-01T00:00:00Z")
	if got := keysOf(expiring); !slices.Equal(got, []string{"fake:entry-1"}) {
		t.Errorf("expiring = %v", got)
	}
}

func TestObjectDetailAndHistory(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "billing"), app(2, "payroll"), ownedBy(1, 2)},
		record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.upload(f.stream([]record.Line{app(1, "billing-v2"), app(2, "payroll"), ownedBy(1, 2)},
		record.StatusComplete, "tenant-1"), http.StatusCreated)

	found := f.get("/api/v1/records?q=billing")
	records, _ := found.body["records"].([]any)
	if len(records) != 1 {
		t.Fatalf("records = %s", found.raw)
	}
	object := records[0].(map[string]any)["object_id"].(string)

	detail := f.get("/api/v1/objects/" + object)
	if detail.body["key"] != "fake:1" {
		t.Errorf("object = %v", detail.body)
	}
	if outgoing, _ := detail.body["outgoing"].([]any); len(outgoing) != 1 {
		t.Errorf("outgoing = %v", detail.body["outgoing"])
	}
	history := f.get("/api/v1/objects/" + object + "/history")
	if len(history.list) != 2 {
		t.Errorf("history = %s, want two versions", history.raw)
	}
	changed := f.get("/api/v1/events?event=changed")
	events, _ := changed.body["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["object_id"] != object {
		t.Errorf("changed events = %s", changed.raw)
	}
	f.expect(http.StatusNotFound, http.MethodGet, "/api/v1/objects/"+uuidZero, aliceToken, nil)
}

func TestUnverifiedRecords(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	before := f.get("/api/v1/records")
	if before.body["records"].([]any)[0].(map[string]any)["unverified"] != false {
		t.Errorf("a record of a complete unit is unverified: %s", before.raw)
	}
	f.upload(f.stream([]record.Line{app(1, "billing")}, record.StatusSkipped, "tenant-1"),
		http.StatusCreated)
	after := f.get("/api/v1/records")
	if after.body["records"].([]any)[0].(map[string]any)["unverified"] != true {
		t.Errorf("a record of a skipped unit is not unverified: %s", after.raw)
	}
}

func TestRecordPages(t *testing.T) {
	f := newInventoryFixture(t)
	var lines []record.Line
	for n := range 7 {
		lines = append(lines, app(n, fmt.Sprintf("app-%d", n)))
	}
	f.upload(f.stream(lines, record.StatusComplete, "tenant-1"), http.StatusCreated)

	var seen []string
	path := "/api/v1/records?limit=3"
	for page := 0; page < 5; page++ {
		res := f.get(path)
		seen = append(seen, keysOf(res)...)
		next, ok := res.body["next_after"].(string)
		if !ok {
			break
		}
		path = "/api/v1/records?limit=3&after=" + next
	}
	if len(seen) != 7 || len(slices.Compact(slices.Clone(seen))) != 7 {
		t.Errorf("paging returned %v, want each of 7 records once", seen)
	}
	f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/records?after=garbage!", aliceToken, nil)
	f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/records?limit=1001", aliceToken, nil)
}

func TestUploadsAreChecked(t *testing.T) {
	f := newInventoryFixture(t)
	wrongTenant := f.upload(f.stream([]record.Line{app(1, "x")}, record.StatusComplete, "tenant-2"),
		http.StatusBadRequest)
	if !strings.Contains(wrongTenant.raw, "tenant_id") {
		t.Errorf("refusal = %s", wrongTenant.raw)
	}
	f.source = uuidZero
	f.upload(f.stream(nil, record.StatusComplete, "tenant-1"), http.StatusNotFound)
}

func TestInventoryNeedsARole(t *testing.T) {
	f := newInventoryFixture(t)
	paths := []string{"/api/v1/records", "/api/v1/runs", "/api/v1/events", "/api/v1/sources"}
	for _, path := range paths {
		f.expect(http.StatusForbidden, http.MethodGet, path, bobToken, nil)
	}
}

func TestBulkReadsAreAudited(t *testing.T) {
	f := newInventoryFixture(t)
	f.get("/api/v1/records?limit=100")
	f.get("/api/v1/records?limit=1000")
	audit := f.get("/api/v1/audit")
	if count := strings.Count(audit.raw, "inventory.bulk_read"); count != 1 {
		t.Errorf("bulk reads audited %d times, want once", count)
	}
}

// An object ID from one workspace is not found from another.
func TestObjectsOfAnotherWorkspaceAreInvisible(t *testing.T) {
	f, other := newInventoryFixture(t), newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	found := f.get("/api/v1/records")
	object := found.body["records"].([]any)[0].(map[string]any)["object_id"].(string)
	other.expect(http.StatusNotFound, http.MethodGet, "/api/v1/objects/"+object, aliceToken, nil)
	if keys := keysOf(other.get("/api/v1/records")); len(keys) != 0 {
		t.Errorf("another workspace sees %v", keys)
	}
}

// get reads a path as the administrator and expects success.
func (f *fixture) get(path string) response {
	f.t.Helper()
	return f.expect(http.StatusOK, http.MethodGet, path, aliceToken, nil)
}

func grant(n int, privileged bool) record.Line {
	return record.Relationship{
		Type: record.TypeRelationship, Key: fmt.Sprintf("fake:grant-%d", n), Unit: unitApps,
		Rel: record.RelHasPermission, From: record.Ref{Key: fmt.Sprintf("fake:%d", n)},
		To:         record.Ref{Key: "fake:resource", RefKind: record.RefIdentity},
		Attributes: map[string]any{"privileged": privileged},
	}
}

func TestOpenItemFilters(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "owned"), app(2, "ownerless"), ownedBy(1, 2), grant(1, true), grant(2, false),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)

	privileged := f.get("/api/v1/records?privileged=true&include_total=true")
	if got := keysOf(privileged); !slices.Equal(got, []string{"fake:grant-1"}) {
		t.Errorf("privileged = %v", got)
	}
	if privileged.body["total"] != float64(1) {
		t.Errorf("total = %v, want 1", privileged.body["total"])
	}
	// fake:1 is owned by fake:2, and nothing owns fake:2.
	ownerless := f.get("/api/v1/records?no_owner=true&origin=internal")
	if got := keysOf(ownerless); !slices.Equal(got, []string{"fake:2"}) {
		t.Errorf("ownerless = %v", got)
	}
	all := f.get("/api/v1/records?type=identity")
	if all.body["total"] != nil {
		t.Error("a total was returned without include_total")
	}
}

// The same key being owned in another source does not count.
func TestNoOwnerIsPerSource(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "owned"), app(2, "owner"), ownedBy(1, 2)},
		record.StatusComplete, "tenant-1"), http.StatusCreated)
	second := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "tenant-two", "integration": "fake",
			"config": map[string]string{"tenant_id": "tenant-2"},
		})
	f.source, _ = second.body["id"].(string)
	f.upload(f.stream([]record.Line{app(1, "alone")}, record.StatusComplete, "tenant-2"),
		http.StatusCreated)
	ownerless := f.get("/api/v1/records?no_owner=true&include_total=true")
	if got := keysOf(ownerless); !slices.Equal(got, []string{"fake:1", "fake:2"}) {
		t.Errorf("ownerless = %v, want tenant-2's fake:1 and tenant-1's fake:2", got)
	}
	if ownerless.body["total"] != float64(2) {
		t.Errorf("total = %v, want 2", ownerless.body["total"])
	}
}

// A scan file with a far-future time must not block later uploads. The stale
// check compares finish times, which are never in the future.
func TestFutureScanTimeDoesNotBlockLaterUploads(t *testing.T) {
	f := newInventoryFixture(t)
	f.clock = time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC)
	f.upload(f.stream([]record.Line{app(1, "future")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	f.clock = time.Now().UTC().Add(time.Second)
	f.upload(f.stream([]record.Line{app(1, "now")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
}

// The handlers enforce the contract's bounds on q and origin.
func TestSearchFiltersAreBounded(t *testing.T) {
	f := newInventoryFixture(t)
	long := strings.Repeat("é", 201)
	for _, path := range []string{
		"/api/v1/records?q=" + long, "/api/v1/records?origin=everyone",
		"/api/v1/identities?q=" + long, "/api/v1/identities?origin=everyone",
	} {
		f.expect(http.StatusBadRequest, http.MethodGet, path, aliceToken, nil)
	}
	f.get("/api/v1/records?q=" + strings.Repeat("é", 200) + "&origin=internal")
}

// An authenticated upload may take longer than the server's read timeout.
func TestUploadOutlastsTheReadTimeout(t *testing.T) {
	f := newInventoryFixture(t)
	server := httptest.NewUnstartedServer(f.handler)
	server.Config.ReadTimeout = 200 * time.Millisecond
	server.Start()
	t.Cleanup(server.Close)
	data := f.stream([]record.Line{app(1, "slow")}, record.StatusComplete, "tenant-1")
	body, writer := io.Pipe()
	go func() {
		half := len(data) / 2
		_, _ = writer.Write(data[:half])
		time.Sleep(500 * time.Millisecond)
		_, _ = writer.Write(data[half:])
		_ = writer.Close()
	}()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		server.URL+"/api/v1/sources/"+f.source+"/uploads", body)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+aliceToken)
	request.Header.Set("Content-Type", "application/x-ndjson")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("slow upload: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		t.Errorf("slow upload = %d, want 201", response.StatusCode)
	}
}

// Runs created in the same instant are each listed once across pages.
func TestRunsPageThroughTiedTimes(t *testing.T) {
	f := newInventoryFixture(t)
	for n := range 3 {
		f.upload(f.stream([]record.Line{app(n, "app")}, record.StatusComplete, "tenant-1"),
			http.StatusCreated)
	}
	tieRunTimes(t, f.access.Workspace)
	seen := map[string]bool{}
	path := "/api/v1/runs?limit=1&source_id=" + f.source
	for range 5 {
		page := f.get(path)
		for _, run := range page.body["runs"].([]any) {
			id := run.(map[string]any)["id"].(string)
			if seen[id] {
				t.Errorf("run %s listed twice", id)
			}
			seen[id] = true
		}
		next, ok := page.body["next_after"].(string)
		if !ok {
			break
		}
		path = "/api/v1/runs?limit=1&source_id=" + f.source + "&after=" + next
	}
	if len(seen) != 3 {
		t.Errorf("listed %d runs across pages, want 3", len(seen))
	}
}

// A cursor that decodes but names no run, such as {} or null, is refused
// rather than read as "before the year 1", which would return nothing.
func TestRunsRefuseEmptyCursors(t *testing.T) {
	f := newInventoryFixture(t)
	for _, after := range []string{"e30", "bnVsbA"} { // {} and null
		f.expect(http.StatusBadRequest, http.MethodGet, "/api/v1/runs?after="+after, aliceToken, nil)
	}
}

// tieRunTimes gives every run in the workspace the same creation time.
func tieRunTimes(t *testing.T, workspace uuid.UUID) {
	t.Helper()
	url := os.Getenv("ILUNE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ILUNE_TEST_DATABASE_URL to run the API tests; CI always sets it")
	}
	ctx := context.Background()
	conn := testConnection(t)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("tie run times: begin: %v", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // A no-op after Commit.
	_, err = tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`, workspace.String())
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE scan_runs SET created_at = '2026-10-01T09:00:00Z'`)
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		t.Fatalf("tie run times: %v", err)
	}
}

func TestCredentialsByHolder(t *testing.T) {
	f := newInventoryFixture(t)
	secret := func(n, holder int) record.Line {
		return record.Credential{
			Type: record.TypeCredential, Key: fmt.Sprintf("fake:secret-%d", n), Unit: unitApps,
			Kind: record.CredentialSecret, Expiry: record.ExpiryUnknown, State: record.CredentialActive,
			Holder: record.Ref{Key: fmt.Sprintf("fake:%d", holder), RefKind: record.RefIdentity},
		}
	}
	lines := []record.Line{app(1, "a"), app(2, "b"), secret(1, 1), secret(2, 2), secret(3, 1)}
	f.upload(f.stream(lines, record.StatusComplete, "tenant-1"), http.StatusCreated)
	held := f.get("/api/v1/records?holder=fake:1")
	if got := keysOf(held); !slices.Equal(got, []string{"fake:secret-1", "fake:secret-3"}) {
		t.Errorf("credentials held by fake:1 = %v", got)
	}
}

func TestConnectorsAndKeyLookup(t *testing.T) {
	f := newInventoryFixture(t)
	listed := f.get("/api/v1/integrations")
	if len(listed.list) != 1 || !strings.Contains(listed.raw, `"tenant_id"`) {
		t.Errorf("integrations = %s", listed.raw)
	}
	if !strings.Contains(listed.raw, `"produces":["usage"]`) {
		t.Errorf("integration units do not say what they read: %s", listed.raw)
	}
	f.upload(f.stream([]record.Line{app(1, "a"), app(2, "b")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	if got := keysOf(f.get("/api/v1/records?key=fake:2")); !slices.Equal(got, []string{"fake:2"}) {
		t.Errorf("key lookup = %v", got)
	}
}

// The upload's response is the run as GET /runs/{id} shows it. It also has the
// instances that the run no longer lists, both those that the deletion
// threshold kept and those marked absent.
func TestUploadAnswersWithTheRunAndUnseenInstances(t *testing.T) {
	f := newInventoryFixture(t)
	uploaded := f.upload(f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete,
		"tenant-1"), http.StatusCreated)
	for _, field := range []string{"unseen", "unseen_held", "unseen_absent"} {
		list, ok := uploaded.body[field].([]any)
		if !ok || len(list) != 0 {
			t.Errorf("%s = %v, want an empty list", field, uploaded.body[field])
		}
		delete(uploaded.body, field)
	}
	stored := f.get("/api/v1/runs/" + uploaded.body["id"].(string))
	if !reflect.DeepEqual(uploaded.body, stored.body) {
		t.Errorf("upload answered\n%v\nGET /runs answers\n%v", uploaded.body, stored.body)
	}
}

// withWarning puts a warning line before a stream's trailer.
func withWarning(t *testing.T, stream []byte, warning record.Warning) []byte {
	t.Helper()
	line, err := json.Marshal(warning)
	if err != nil {
		t.Fatalf("encode the warning: %v", err)
	}
	body := bytes.TrimSuffix(stream, []byte("\n"))
	last := bytes.LastIndexByte(body, '\n') + 1
	return slices.Concat(body[:last], line, []byte("\n"), body[last:], []byte("\n"))
}

// Every response with a run has its statistics. Only GET /runs/{id} and the
// upload response have its warnings.
func TestRunShowsStatisticsAndWarnings(t *testing.T) {
	f := newInventoryFixture(t)
	stream := withWarning(t, f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete,
		"tenant-1"), record.Warning{
		Type: record.TypeWarning, Code: "throttled", Unit: unitApps, Message: "slow", Count: 3,
	})
	uploaded := f.upload(stream, http.StatusCreated)
	stored := f.get("/api/v1/runs/" + uploaded.body["id"].(string))
	wantWarnings := []any{map[string]any{
		"code": "throttled", "unit": string(unitApps), "message": "slow", "count": float64(3),
	}}
	for name, res := range map[string]response{"upload": uploaded, "GET /runs/{id}": stored} {
		if !reflect.DeepEqual(res.body["warnings"], wantWarnings) {
			t.Errorf("%s: warnings = %v, want %v", name, res.body["warnings"], wantWarnings)
		}
		stats, _ := res.body["statistics"].(map[string]any)
		records, _ := stats["records"].(map[string]any)
		if stats["warnings"] != float64(3) || records["identity"] != float64(1) {
			t.Errorf("%s: statistics = %v, want 3 warnings and 1 identity", name, stats)
		}
	}
	runs, _ := f.get("/api/v1/runs").body["runs"].([]any)
	listed, _ := runs[0].(map[string]any)
	if _, has := listed["warnings"]; has || listed["statistics"] == nil {
		t.Errorf("listed run = %v, want statistics and no warnings", listed)
	}
}

// Every list ends with a page that carries no cursor, including a last page
// that is exactly full, so paging through n items takes ceil(n/limit) calls.
func TestPagesEndWithoutACursor(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEstate(record.StatusComplete)
	f.upload(f.stream([]record.Line{app(1, "Billing"), app(5, "New")}, record.StatusComplete,
		"tenant-1"), http.StatusCreated)
	lists := []struct{ path, items, next, param string }{
		{"/api/v1/audit", "events", "next_before_id", "before_id"},
		{"/api/v1/runs", "runs", "next_after", "after"},
		{"/api/v1/records", "records", "next_after", "after"},
		{"/api/v1/identities", "identities", "next_after", "after"},
		{"/api/v1/events", "events", "next_before_id", "before_id"},
		{"/api/v1/findings", "findings", "next_after", "after"},
	}
	for _, list := range lists {
		all := f.get(list.path + "?limit=100")
		n := len(all.body[list.items].([]any))
		if n < 2 {
			t.Fatalf("%s has %d items; the test needs at least 2", list.path, n)
		}
		if _, more := all.body[list.next]; more {
			t.Errorf("%s: one page holding all %d items still has %s", list.path, n, list.next)
		}
		for _, limit := range []int{1, n} {
			calls, seen := 0, 0
			path := fmt.Sprintf("%s?limit=%d", list.path, limit)
			for calls < n+2 {
				page := f.get(path)
				calls++
				seen += len(page.body[list.items].([]any))
				next, more := page.body[list.next]
				if !more {
					break
				}
				path = fmt.Sprintf("%s?limit=%d&%s=%s", list.path, limit, list.param, cursorParam(next))
			}
			if want := (n + limit - 1) / limit; calls != want || seen != n {
				t.Errorf("%s limit %d: %d calls for %d items, want %d calls for %d",
					list.path, limit, calls, seen, want, n)
			}
		}
	}
}

// cursorParam writes a list's next cursor as a query value. JSON decodes a
// numeric cursor as a float64, which %v would print in exponent form once IDs
// reach a million.
func cursorParam(next any) string {
	if id, ok := next.(float64); ok {
		return strconv.FormatFloat(id, 'f', -1, 64)
	}
	return url.QueryEscape(fmt.Sprint(next))
}

// A cursor works only on the list that issued it. Anything else is refused, not
// read as another position.
func TestCursorsAreCheckedOnEveryList(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEstate(record.StatusComplete)
	f.uploadEstate(record.StatusComplete)
	lists := []string{"/api/v1/runs", "/api/v1/records", "/api/v1/identities", "/api/v1/findings"}
	cursors := map[string]string{}
	for _, list := range lists {
		next, ok := f.get(list + "?limit=1").body["next_after"].(string)
		if !ok {
			t.Fatalf("%s gave no cursor with limit=1", list)
		}
		cursors[list] = next
	}
	encode := func(raw string) string { return base64.RawURLEncoding.EncodeToString([]byte(raw)) }
	source := f.source
	for _, list := range lists {
		f.expect(http.StatusOK, http.MethodGet, list+"?after="+cursors[list], aliceToken, nil)
		for _, other := range lists {
			if other != list {
				f.expect(http.StatusBadRequest, http.MethodGet, list+"?after="+cursors[other],
					aliceToken, nil)
			}
		}
		for _, bad := range []string{
			strings.Repeat("A", 40000),
			encode(`{}`),
			encode(`{"k":"fake:1","c":"` + source + `","t":"identity","n":"x","extra":1}`),
			encode(`{"k":"fake:1","c":"` + source + `","t":"identity"} {}`),
		} {
			f.expect(http.StatusBadRequest, http.MethodGet, list+"?after="+bad, aliceToken, nil)
		}
	}
}

func TestEventsOfOneSource(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEstate(record.StatusComplete)
	f.upload(f.stream([]record.Line{app(1, "Billing"), app(5, "New")}, record.StatusComplete,
		"tenant-1"), http.StatusCreated)
	mine := f.get("/api/v1/events?event=appeared&source_id=" + f.source)
	events, _ := mine.body["events"].([]any)
	if len(events) == 0 {
		t.Fatalf("no events for the source: %s", mine.raw)
	}
	for _, event := range events {
		if event.(map[string]any)["source_id"] != f.source {
			t.Errorf("event of another source listed: %v", event)
		}
	}
	other := f.get("/api/v1/events?source_id=" + uuid.NewString())
	if listed, _ := other.body["events"].([]any); len(listed) != 0 {
		t.Errorf("a source without events lists %d", len(listed))
	}
}

func TestRecordTotalsMatchTheirPages(t *testing.T) {
	f := newInventoryFixture(t)
	f.uploadEstate(record.StatusComplete)
	f.upload(f.stream([]record.Line{app(1, "Billing"), app(5, "New")}, record.StatusComplete,
		"tenant-1"), http.StatusCreated)
	for _, filter := range []string{"", "&type=identity", "&presence=absent", "&q=app"} {
		page := f.get("/api/v1/records?limit=1000&include_total=true" + filter)
		listed := len(page.body["records"].([]any))
		if total, _ := page.body["total"].(float64); int(total) != listed || listed == 0 {
			t.Errorf("filter %q: total %v, listed %d", filter, page.body["total"], listed)
		}
	}
}

// If two sources for one system are created at once, the loser is told that the
// system is taken, not the name.
func TestConcurrentSourcesForOneSystem(t *testing.T) {
	f := newInventoryFixture(t)
	ctx := context.Background()
	conn := testConnection(t)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // A no-op after Commit.
	workspace := f.access.Workspace
	_, err = tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true)`, workspace.String())
	if err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO sources (workspace_id, name, integration, config)
			VALUES ($1, 'first', 'fake', '{"tenant_id": "tenant-9"}')`, workspace)
	}
	if err != nil {
		t.Fatalf("hold a source for the system: %v", err)
	}
	done := make(chan response, 1)
	go func() {
		done <- f.call(http.MethodPost, "/api/v1/sources", aliceToken, map[string]any{
			"name": "second", "integration": "fake", "config": map[string]string{"tenant_id": "tenant-9"},
		})
	}()
	waitForBlockedInsert(t, tx)
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	res := <-done
	// The constraint's own message, not the earlier "source X already
	// covers this system" check, which would mean the race never happened.
	_, fields := refusal(t, res)
	want := []refusedField{{Field: "tenant_id", Detail: "another source already covers this system"}}
	if res.status != http.StatusBadRequest || !reflect.DeepEqual(fields, want) {
		t.Errorf("second source = %d %s, want 400 saying the system is taken",
			res.status, res.raw)
	}
	dup := f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "first", "integration": "fake", "config": map[string]string{"tenant_id": "y"},
		})
	if !strings.Contains(dup.raw, "named") {
		t.Errorf("duplicate name = %s, want it to say the name is taken", dup.raw)
	}
}

// waitForBlockedInsert waits until the request's insert waits on a lock that tx
// holds. It only looks at the locks of tx, so tests in other packages cannot
// end the wait early. pg_locks is always current, unlike the statistics that tx
// sees.
func waitForBlockedInsert(t *testing.T, tx pgx.Tx) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks
			WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting)
		if err != nil {
			t.Fatalf("read pg_locks: %v", err)
		}
		if waiting {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the request never waited on the uncommitted insert")
}

// testConnection connects to the test database and closes the connection after
// the test.
func testConnection(t *testing.T) *pgx.Conn {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("connect to the test database: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(ctx); err != nil {
			t.Errorf("close the test connection: %v", err)
		}
	})
	return conn
}

// Creating a source through the API is refused when another covers the
// same system, with list settings compared as sets.
func TestCreateSourceComparesListSettingsAsSets(t *testing.T) {
	f := newInventoryFixture(t)
	f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		sourceBody("eu-first", "eu-west-1,us-east-1"))
	res := f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/sources", aliceToken,
		sourceBody("us-first", "US-EAST-1, eu-west-1"))
	if !strings.Contains(res.raw, `source \"eu-first\" already covers this system`) {
		t.Errorf("refusal = %s, want it to name eu-first", res.raw)
	}
	f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		sourceBody("eu-only", "eu-west-1"))
}

// A second request for the same system, with its list in another order, must
// wait and then be refused. Otherwise both could pass the check and insert.
func TestConcurrentSourcesWithReorderedLists(t *testing.T) {
	f := newInventoryFixture(t)
	ctx := context.Background()
	tx, err := testConnection(t).Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // A no-op after Commit.
	for _, statement := range []string{
		`SELECT set_config('ilune.workspace_id', $1, true)`,
		`SELECT pg_advisory_xact_lock(` + systemLockKey + `)`,
		`INSERT INTO sources (workspace_id, name, integration, config)
		   VALUES ($1, 'first', 'fake', '{"tenant_id": "tenant-8", "regions": "eu-west-1,us-east-1"}')`,
	} {
		if _, err := tx.Exec(ctx, statement, f.access.Workspace.String()); err != nil {
			t.Fatalf("hold the source: %v", err)
		}
	}
	done := make(chan response, 1)
	go func() {
		done <- f.call(http.MethodPost, "/api/v1/sources", aliceToken,
			sourceBody("second", "us-east-1, eu-west-1"))
	}()
	waitForSystemLock(t, f.access.Workspace.String())
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	res := <-done
	if res.status != http.StatusBadRequest ||
		!strings.Contains(res.raw, `source \"first\" already covers this system`) {
		t.Errorf("second source = %d %s, want 400 naming first", res.status, res.raw)
	}
}

// systemLockKey is the advisory-lock key LockSourceSystems takes for the
// fake integration in the workspace given as $1.
const systemLockKey = `hashtextextended('ilune.source-system:' || $1::text || ':fake', 0)`

// waitForSystemLock waits until a request waits for the workspace's source lock
// of the fake integration. Other locks do not count, because tests in other
// packages share the database.
func waitForSystemLock(t *testing.T, workspace string) {
	t.Helper()
	ctx := context.Background()
	watcher := testConnection(t)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		err := watcher.QueryRow(ctx, `SELECT count(*) FROM pg_locks l,
			  (SELECT `+systemLockKey+` AS k) lock
			WHERE l.locktype = 'advisory' AND NOT l.granted AND l.objsubid = 1
			  AND l.classid::bigint = (lock.k >> 32) & 4294967295
			  AND l.objid::bigint = lock.k & 4294967295`, workspace).Scan(&waiting)
		if err != nil {
			t.Fatalf("read pg_locks: %v", err)
		}
		if waiting > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the request never waited on the integration's system lock")
}

// sourceBody is the request body for a fake source of tenant-8 in regions.
func sourceBody(name, regions string) map[string]any {
	return map[string]any{
		"name": name, "integration": "fake",
		"config": map[string]string{"tenant_id": "tenant-8", "regions": regions},
	}
}
