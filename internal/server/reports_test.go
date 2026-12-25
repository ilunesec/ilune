package server_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/server"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

func (f *inventoryFixture) report(name string) [][]string {
	f.t.Helper()
	rows, _ := f.get("/api/v1/reports/" + name).body["rows"].([]any)
	var table [][]string
	for _, row := range rows {
		var cells []string
		for _, cell := range row.([]any) {
			cells = append(cells, cell.(string))
		}
		table = append(table, cells)
	}
	return table
}

func hasRow(table [][]string, cells ...string) bool {
	for _, row := range table {
		joined := strings.Join(row, "|")
		matched := true
		for _, cell := range cells {
			matched = matched && strings.Contains(joined, cell)
		}
		if matched {
			return true
		}
	}
	return false
}

// Each report lists the rows its description in the contract promises.
func TestReports(t *testing.T) {
	f := newInventoryFixture(t)
	estate := []record.Line{
		app(1, "Orphan"), app(2, "Admin"), humanOwner(2, "fake:alice", record.AccountEnabled),
		grant(2, true), entry(1, "old", "2026-09-01T00:00:00Z"),
	}
	f.upload(f.stream(estate, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.clock = f.clock.Add(time.Hour)
	f.upload(f.stream(estate, record.StatusPartial, "tenant-1"), http.StatusCreated)
	list := f.expect(http.StatusOK, http.MethodGet, "/api/v1/reports", aliceToken, nil)
	if len(list.list) != 4 {
		t.Errorf("reports = %s, want four", list.raw)
	}
	checks := []struct {
		report string
		cells  []string
	}{
		{"credential_expiry", []string{"fake:entry-1", "expired"}},
		{"stale_and_orphaned", []string{"fake:1", "no_owner"}},
		{"stale_and_orphaned", []string{"fake:2", "usage_not_measured"}},
		{"privileged", []string{"fake:2", "fake:resource"}},
		{"changes_and_coverage", []string{"coverage", "apps/tenant", "partial"}},
	}
	for _, check := range checks {
		if table := f.report(check.report); !hasRow(table, check.cells...) {
			t.Errorf("%s has no row with %v: %v", check.report, check.cells, table)
		}
	}
	f.expect(http.StatusNotFound, http.MethodGet, "/api/v1/reports/salaries", aliceToken, nil)
	f.expect(http.StatusBadRequest, http.MethodGet,
		"/api/v1/reports/changes_and_coverage?since=2026-10-02T00:00:00Z&until=2026-10-01T00:00:00Z",
		aliceToken, nil)
	f.expect(http.StatusForbidden, http.MethodGet, "/api/v1/reports/privileged", bobToken, nil)
}

// heldByGrant is a credential that is held by a grant. Ilune has a record with
// that key, but it has no page.
func heldByGrant() record.Line {
	credential := secretHeldBy(3, 2, "2026-09-01T00:00:00Z").(record.Credential)
	credential.Holder.Key = "fake:grant-2"
	return credential
}

// reportRefs maps each report row, with cells joined by |, to its source and
// object.
func (f *inventoryFixture) reportRefs(name string) map[string][2]any {
	f.t.Helper()
	body := f.get("/api/v1/reports/" + name).body
	rows, _ := body["rows"].([]any)
	refs, _ := body["row_refs"].([]any)
	if len(refs) != len(rows) {
		f.t.Fatalf("%s: %d row_refs for %d rows", name, len(refs), len(rows))
	}
	byRow := map[string][2]any{}
	for i, row := range rows {
		var cells []string
		for _, cell := range row.([]any) {
			cells = append(cells, fmt.Sprint(cell))
		}
		ref, _ := refs[i].(map[string]any)
		byRow[strings.Join(cells, "|")] = [2]any{ref["source_id"], ref["object_id"]}
	}
	return byRow
}

// refOf is the refs of the one row that starts with prefix and holds key.
func refOf(t *testing.T, refs map[string][2]any, prefix, key string) [2]any {
	t.Helper()
	var found [][2]any
	for row, ref := range refs {
		if strings.HasPrefix(row, prefix) && strings.Contains(row, "|"+key+"|") {
			found = append(found, ref)
		}
	}
	if len(found) != 1 {
		t.Fatalf("rows starting %q with %s: %v in %v", prefix, key, found, refs)
	}
	return found[0]
}

// Each row says which source and object it is about. A coverage row has only a
// source.
func TestReportRowRefs(t *testing.T) {
	f := newInventoryFixture(t)
	estate := []record.Line{
		app(1, "Orphan"), app(2, "Admin"), grant(2, true),
		entry(1, "old", "2026-09-01T00:00:00Z"), secretHeldBy(1, 1, "2026-09-01T00:00:00Z"),
		secretHeldBy(2, 9, "2026-09-01T00:00:00Z"), heldByGrant(),
	}
	f.upload(f.stream(estate, record.StatusComplete, "tenant-1"), http.StatusCreated)
	// The first scan is the starting point. Renaming the grant's holder then
	// records a change.
	estate[1] = app(2, "Root")
	estate = append(estate, grant(1, false))
	f.upload(f.stream(estate, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.upload(f.stream(estate, record.StatusPartial, "tenant-1"), http.StatusCreated)
	const changes = "changes_and_coverage?since=2026-09-01T00:00:00Z"
	checks := []struct {
		report, prefix, key, object string
	}{
		{"credential_expiry", "tenant-one|secret_entry", "fake:entry-1", "fake:entry-1"},
		{"credential_expiry", "tenant-one|credential", "fake:secret-1", "fake:1"},
		{"stale_and_orphaned", "tenant-one|fake:1|Orphan|no_owner", "Orphan", "fake:1"},
		{"stale_and_orphaned", "tenant-one|fake:1|Orphan|usage", "Orphan", "fake:1"},
		{"privileged", "tenant-one|fake:2|Root", "fake:2", "fake:2"},
		{changes, "change|tenant-one", "fake:2", "fake:2"},
	}
	for _, check := range checks {
		got := refOf(t, f.reportRefs(check.report), check.prefix, check.key)
		if want := [2]any{f.source, f.objectID(check.object)}; got != want {
			t.Errorf("%s row %s: refs = %v, want %v", check.report, check.key, got, want)
		}
	}
	got := refOf(t, f.reportRefs("credential_expiry"), "tenant-one|credential", "fake:secret-2")
	if got != [2]any{f.source, nil} {
		t.Errorf("refs of a credential whose holder Ilune does not hold = %v, want no object", got)
	}
	got = refOf(t, f.reportRefs("credential_expiry"), "tenant-one|credential", "fake:secret-3")
	if got != [2]any{f.source, nil} {
		t.Errorf("refs of a credential held by a record with no page = %v, want no object", got)
	}
	got = refOf(t, f.reportRefs(changes), "change|tenant-one", "fake:grant-1")
	if got != [2]any{f.source, nil} {
		t.Errorf("refs of a changed grant = %v, want no object: a grant has no page", got)
	}
	got = refOf(t, f.reportRefs(changes), "coverage|tenant-one", "partial")
	if got != [2]any{f.source, nil} {
		t.Errorf("coverage row refs = %v, want the source alone", got)
	}
	// A holder's page only lists credentials from its own source. So a
	// credential from another source gets a row without an object.
	f.useSecondSource()
	f.upload(f.stream([]record.Line{secretHeldBy(4, 1, "2026-09-01T00:00:00Z")},
		record.StatusComplete, "tenant-2"), http.StatusCreated)
	got = refOf(t, f.reportRefs("credential_expiry"), "tenant-two|credential", "fake:secret-4")
	if got != [2]any{f.source, nil} {
		t.Errorf("refs of a credential whose holder is in another source = %v, want no object", got)
	}
}

// If the latest scan did not send a grant again, because it was partial or
// removals were held, the report marks it as known from an earlier read.
func TestPrivilegedReportMarksAnEarlierRead(t *testing.T) {
	f := newInventoryFixture(t)
	estate := []record.Line{app(2, "Admin"), grant(2, true)}
	earlierRead := func() string {
		t.Helper()
		table := f.report("privileged")
		if len(table) != 1 || len(table[0]) != 9 {
			t.Fatalf("privileged = %v, want one row of nine cells", table)
		}
		return table[0][7]
	}
	columns, _ := f.get("/api/v1/reports/privileged").body["columns"].([]any)
	if len(columns) != 9 || columns[7] != "earlier_read" || columns[8] != "grant_source" {
		t.Errorf("columns = %v, want earlier_read, then grant_source last", columns)
	}
	f.upload(f.stream(estate, record.StatusComplete, "tenant-1"), http.StatusCreated)
	if got := earlierRead(); got != "false" {
		t.Errorf("after a complete scan earlier_read = %q, want false", got)
	}
	f.upload(f.stream(estate, record.StatusPartial, "tenant-1"), http.StatusCreated)
	if got := earlierRead(); got != "false" {
		t.Errorf("after a partial scan that sent the grant earlier_read = %q, want false", got)
	}
	f.upload(f.stream(estate[:1], record.StatusPartial, "tenant-1"), http.StatusCreated)
	if got := earlierRead(); got != "true" {
		t.Errorf("after a partial scan without the grant earlier_read = %q, want true", got)
	}
	f.upload(f.stream(estate, record.StatusComplete, "tenant-1"), http.StatusCreated)
	if got := earlierRead(); got != "false" {
		t.Errorf("after the next complete scan earlier_read = %q, want false", got)
	}
	// A complete scan that sends nothing removes every record, so the threshold holds it.
	f.upload(f.stream(nil, record.StatusComplete, "tenant-1"), http.StatusCreated)
	if got := earlierRead(); got != "true" {
		t.Errorf("after a held complete scan without the grant earlier_read = %q, want true", got)
	}
}

// privilegedRows is the privileged report's rows, their cells joined with |.
func (f *inventoryFixture) privilegedRows() []string {
	f.t.Helper()
	var rows []string
	for _, row := range f.report("privileged") {
		rows = append(rows, strings.Join(row, "|"))
	}
	return rows
}

// wantPrivileged checks the privileged report holds exactly the rows, in order.
func (f *inventoryFixture) wantPrivileged(when string, want ...string) {
	f.t.Helper()
	if got := f.privilegedRows(); !slices.Equal(got, want) {
		f.t.Errorf("%s: privileged = %q, want %q", when, got, want)
	}
}

// An identity that is privileged only through another source's grant is in the
// report, with both sources. earlier_read is about the grant's source.
func TestPrivilegedReportReadsGrantsOfEverySource(t *testing.T) {
	f := newInventoryFixture(t)
	directory := f.source
	estate := []record.Line{app(1, "Vendor"), app(2, "Other")}
	f.upload(f.stream(estate, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.useSecondSource()
	cloud := f.source
	f.upload(f.stream([]record.Line{grant(1, true), grant(2, false), grant(3, true)},
		record.StatusComplete, "tenant-2"), http.StatusCreated)
	const row = "tenant-one|fake:1|Vendor|internal||fake:resource||"
	f.wantPrivileged("grant in another source", row+"false|tenant-two")
	want := [2]any{directory, f.objectID("fake:1")}
	if got := refOf(t, f.reportRefs("privileged"), "tenant-one", "fake:1"); got != want {
		t.Errorf("refs = %v, want the identity's source and object %v", got, want)
	}

	f.source = directory
	f.upload(f.stream(estate[1:], record.StatusPartial, "tenant-1"), http.StatusCreated)
	f.wantPrivileged("the identity's source read partly", row+"false|tenant-two")
	f.source = cloud
	f.upload(f.stream([]record.Line{grant(2, false), grant(3, true)}, record.StatusPartial,
		"tenant-2"), http.StatusCreated)
	f.wantPrivileged("the grant's source read partly", row+"true|tenant-two")
	f.upload(f.stream([]record.Line{grant(2, false), grant(3, true)}, record.StatusComplete,
		"tenant-2"), http.StatusCreated)
	f.wantPrivileged("grant absent")
}

// A grant gets one row, however many sources record it. The row uses the copy
// that a latest scan confirms.
func TestPrivilegedReportListsAGrantOnce(t *testing.T) {
	f := newInventoryFixture(t)
	first := f.source
	f.upload(f.stream([]record.Line{app(1, "One"), grant(1, true)}, record.StatusComplete,
		"tenant-1"), http.StatusCreated)
	f.useSecondSource()
	f.upload(f.stream([]record.Line{app(1, "Two"), grant(1, true)}, record.StatusComplete,
		"tenant-2"), http.StatusCreated)
	const (
		one = "tenant-one|fake:1|One|internal||fake:resource||"
		two = "tenant-two|fake:1|Two|internal||fake:resource||"
	)
	f.wantPrivileged("the latest seen copy", two+"false|tenant-two")
	f.upload(f.stream([]record.Line{app(1, "Two")}, record.StatusPartial, "tenant-2"),
		http.StatusCreated)
	f.wantPrivileged("the other copy confirmed", one+"false|tenant-one")
	f.source = first
	f.upload(f.stream([]record.Line{app(1, "One")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	f.wantPrivileged("one copy absent", two+"true|tenant-two")
}

// A grant in one workspace says nothing about another workspace's identity
// with the same key.
func TestPrivilegedReportStaysInItsWorkspace(t *testing.T) {
	f, other := newInventoryFixture(t), newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "Vendor")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	other.upload(other.stream([]record.Line{grant(1, true)}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	f.wantPrivileged("the identity's workspace")
	other.wantPrivileged("the grant's workspace")
}

// window_days sets how far ahead the report looks, for the page and the
// download. The default is 90 days. Credentials that never expire are always
// listed. Other reports ignore the window.
func TestCredentialExpiryWindow(t *testing.T) {
	f := newInventoryFixture(t)
	in := func(days int) string {
		return time.Now().Add(time.Duration(days) * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	f.upload(f.stream([]record.Line{
		entry(1, "in-10", in(10)), entry(2, "in-45", in(45)), entry(3, "in-80", in(80)),
		entry(4, "in-120", in(120)), entry(5, "forever", record.ExpiryNone),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	names := func(table [][]string) []string {
		var listed []string
		for _, row := range table {
			listed = append(listed, row[4])
		}
		slices.Sort(listed)
		return listed
	}
	for query, want := range map[string][]string{
		"":                {"forever", "in-10", "in-45", "in-80"},
		"?window_days=30": {"forever", "in-10"},
		"?window_days=60": {"forever", "in-10", "in-45"},
		"?window_days=90": {"forever", "in-10", "in-45", "in-80"},
	} {
		if got := names(f.report("credential_expiry" + query)); !slices.Equal(got, want) {
			t.Errorf("view%s = %v, want %v", query, got, want)
		}
		csv := f.expect(http.StatusOK, http.MethodGet,
			"/api/v1/reports/credential_expiry/download"+query, aliceToken, nil).raw
		for _, name := range []string{"in-10", "in-45", "in-80", "in-120"} {
			if strings.Contains(csv, ","+name+",") != slices.Contains(want, name) {
				t.Errorf("download%s: holds %s = %v, want %v", query, name,
					strings.Contains(csv, ","+name+","), slices.Contains(want, name))
			}
		}
	}
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/reports/stale_and_orphaned?window_days=45",
		aliceToken, nil)
	for _, bad := range []string{"45", "0", "-30", "ninety", "281474976710686"} {
		for _, path := range []string{"", "/download"} {
			f.expect(http.StatusBadRequest, http.MethodGet,
				"/api/v1/reports/credential_expiry"+path+"?window_days="+bad, aliceToken, nil)
		}
	}
}

// A downloaded report neutralises formula-like cells and is audited.
func TestReportDownload(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "=HYPERLINK(\"http://x\")")}, record.StatusComplete,
		"tenant-1"), http.StatusCreated)
	download := f.expect(http.StatusOK, http.MethodGet,
		"/api/v1/reports/stale_and_orphaned/download", aliceToken, nil)
	if !strings.HasPrefix(download.header.Get("Content-Type"), "text/csv") {
		t.Errorf("content type = %q, want text/csv", download.header.Get("Content-Type"))
	}
	if !strings.Contains(download.raw, `'=HYPERLINK`) ||
		strings.Contains(download.raw, `,=HYPERLINK`) {
		t.Errorf("download did not neutralise the formula:\n%s", download.raw)
	}
	if !strings.Contains(f.get("/api/v1/audit").raw, "report.downloaded") {
		t.Error("the download was not audited")
	}
}

// A download works even if its audit event cannot be written. The log of the
// failure has the report and the caller, but no rows.
func TestReportDownloadOutlivesAFailedAudit(t *testing.T) {
	f := newInventoryFixture(t)
	var logs bytes.Buffer
	database := f.access.Store
	f.handler = mustNew(t, server.Config{
		Database: database, Access: f.access, Connectors: []sdk.Metadata{fakeMetadata()},
		Ingest: &ingest.Service{Store: database, Metadata: fakeConnectors},
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	})
	f.upload(f.stream([]record.Line{app(1, "Unaudited-App")}, record.StatusComplete,
		"tenant-1"), http.StatusCreated)
	refuseAudit(t, f.access.Workspace, "report.downloaded")
	download := f.expect(http.StatusOK, http.MethodGet,
		"/api/v1/reports/stale_and_orphaned/download", aliceToken, nil)
	if !strings.Contains(download.raw, "Unaudited-App") {
		t.Errorf("download = %q, want the report", download.raw)
	}
	if length := download.header.Get("Content-Length"); length != fmt.Sprint(len(download.raw)) {
		t.Errorf("content length = %s, want %d", length, len(download.raw))
	}
	log := logs.String()
	if !strings.Contains(log, "record a report download in the audit log") ||
		!strings.Contains(log, "report=stale_and_orphaned") ||
		!strings.Contains(log, "actor=user:") || !strings.Contains(log, "audit refused") {
		t.Errorf("log = %q, want the failed audit write with the report and caller", log)
	}
	if strings.Contains(log, "Unaudited-App") {
		t.Errorf("log = %q, must not hold the report's content", log)
	}
	if strings.Contains(f.get("/api/v1/audit").raw, "report.downloaded") {
		t.Error("the refused audit event was written")
	}
}

// refuseAudit makes the database refuse audit events of one action in one
// workspace until the test ends.
func refuseAudit(t *testing.T, workspace uuid.UUID, action string) {
	t.Helper()
	name := "refuse_audit_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	ctx := context.Background()
	conn := testConnection(t)
	exec := func(statements string) {
		t.Helper()
		if _, err := conn.Exec(ctx, statements); err != nil {
			t.Fatalf("%s: %v", statements, err)
		}
	}
	exec(fmt.Sprintf(`CREATE FUNCTION %[1]s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.workspace_id = '%[2]s' AND NEW.action = '%[3]s' THEN
				RAISE EXCEPTION 'audit refused by the test';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER %[1]s BEFORE INSERT ON audit_events
			FOR EACH ROW EXECUTE FUNCTION %[1]s();`, name, workspace, action))
	t.Cleanup(func() {
		exec(fmt.Sprintf(`DROP TRIGGER %[1]s ON audit_events; DROP FUNCTION %[1]s();`, name))
	})
}

// reportCoverage is the report's coverage of its one source, and the coverage
// its download's header gives.
func (f *inventoryFixture) reportCoverage(name string) (map[string]any, string) {
	f.t.Helper()
	body := f.get("/api/v1/reports/" + name).body
	if _, err := time.Parse(time.RFC3339, fmt.Sprint(body["built_at"])); err != nil {
		f.t.Errorf("built_at = %v, want a time", body["built_at"])
	}
	coverage, _ := body["coverage"].([]any)
	if len(coverage) != 1 {
		f.t.Fatalf("coverage = %v, want one source", body["coverage"])
	}
	source, _ := coverage[0].(map[string]any)
	return source, f.downloadCoverage(name)
}

// downloadCoverage returns the coverage in a download's header. It also checks
// that the file is plain CSV, starts with the header row and says when it was
// built.
func (f *inventoryFixture) downloadCoverage(name string) string {
	f.t.Helper()
	download := f.expect(http.StatusOK, http.MethodGet, "/api/v1/reports/"+name+"/download",
		aliceToken, nil)
	if _, err := time.Parse(time.RFC3339, download.header.Get("Ilune-Report-Built-At")); err != nil {
		f.t.Errorf("Ilune-Report-Built-At = %q, want a time",
			download.header.Get("Ilune-Report-Built-At"))
	}
	if !strings.HasPrefix(download.raw, "source,") {
		f.t.Errorf("CSV = %q, want the header first", download.raw)
	}
	return download.header.Get("Ilune-Report-Coverage")
}

// activityOnly is a complete scan of the activity area alone.
func (f *inventoryFixture) activityOnly() []byte {
	f.t.Helper()
	var out bytes.Buffer
	encoder := record.NewEncoder(&out)
	assertion := record.Assertion{Unit: unitActivity, Status: record.StatusComplete}
	for _, line := range []record.Line{
		record.Header{
			Type: record.TypeHeader, Schema: record.SchemaVersion,
			Connector: record.ConnectorInfo{ID: "fake", Version: "1.0.0"}, Runtime: "test",
			Source: map[string]string{"tenant_id": "tenant-1"},
			Scope:  []record.Unit{unitActivity}, StartedAt: f.clock, Origin: f.origin,
		},
		record.Coverage{Type: record.TypeCoverage, Assertion: assertion},
		record.Trailer{
			Type: record.TypeTrailer, Records: map[record.Type]int{},
			Coverage:   []record.Assertion{assertion},
			FinishedAt: f.clock.Add(time.Minute), Outcome: record.OutcomeComplete,
		},
	} {
		if err := encoder.Encode(line); err != nil {
			f.t.Fatalf("encode: %v", err)
		}
	}
	f.clock = f.clock.Add(time.Hour)
	return out.Bytes()
}

// A report says which sources may be incomplete and why: never scanned, an area
// not read, or removals held. This stays true after a scan of another area
// only.
func TestReportCoverage(t *testing.T) {
	f := newInventoryFixture(t)
	checks := []struct {
		name     string
		upload   func() []byte
		complete bool
		notRead  string
		held     string
		state    any
	}{
		{"never scanned", nil, false, "[apps activity]", "[]", nil},
		{"an area not read", func() []byte {
			return f.stream([]record.Line{app(1, "Billing")}, record.StatusPartial, "tenant-1")
		}, false, "[apps]", "[]", "partial"},
		{"every area read", func() []byte {
			return f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1")
		}, true, "[]", "[]", "complete"},
		{"removals held", func() []byte {
			return f.stream([]record.Line{}, record.StatusComplete, "tenant-1")
		}, false, "[]", "[apps/tenant]", "complete"},
		{"removals still held", f.activityOnly, false, "[]", "[apps/tenant]", "complete"},
	}
	for _, check := range checks {
		if check.upload != nil {
			f.upload(check.upload(), http.StatusCreated)
		}
		source, header := f.reportCoverage("privileged")
		latest, _ := source["latest_run"].(map[string]any)
		if source["complete"] != check.complete || source["areas_known"] != true ||
			fmt.Sprint(source["areas_not_read"]) != check.notRead ||
			fmt.Sprint(source["held_units"]) != check.held || latest["state"] != check.state ||
			source["source"] != "tenant-one" || source["source_id"] != f.source {
			t.Errorf("%s: coverage = %v", check.name, source)
		}
		want := map[bool]string{true: "complete", false: "incomplete"}[check.complete]
		if header != want {
			t.Errorf("%s: Ilune-Report-Coverage = %q, want %q", check.name, header, want)
		}
	}
}

// Without a connector, Ilune cannot tell which areas a scan should read, so the
// source is never complete.
func TestReportCoverageOfAnUnknownIntegration(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	f.handler = mustNew(t, server.Config{
		Database: f.access.Store, Access: f.access,
		Ingest: &ingest.Service{Store: f.access.Store, Metadata: fakeConnectors},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	source, header := f.reportCoverage("credential_expiry")
	if source["complete"] != false || source["areas_known"] != false || header != "incomplete" {
		t.Errorf("coverage = %v, header %q; want not complete, with the areas unknown",
			source, header)
	}
}

// A workspace with no sources is not called complete.
func TestReportCoverageWithNoSources(t *testing.T) {
	f := newInventoryFixture(t)
	f.expect(http.StatusNoContent, http.MethodDelete, "/api/v1/sources/"+f.source, aliceToken,
		nil)
	body := f.get("/api/v1/reports/stale_and_orphaned").body
	if coverage, ok := body["coverage"].([]any); !ok || len(coverage) != 0 {
		t.Errorf("coverage = %v, want an empty list", body["coverage"])
	}
	if header := f.downloadCoverage("stale_and_orphaned"); header != "incomplete" {
		t.Errorf("Ilune-Report-Coverage = %q, want incomplete", header)
	}
}
