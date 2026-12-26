package server_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

func (f *inventoryFixture) requestScan(status int, body any) response {
	f.t.Helper()
	return f.expect(status, http.MethodPost, "/api/v1/sources/"+f.source+"/scans",
		aliceToken, body)
}

// A request goes to every scanner that may scan the source. It is refused if
// one is already open or there is no such scanner.
func TestRequestScanAsksTheSourcesScanners(t *testing.T) {
	f := newInventoryFixture(t)
	none := f.requestScan(http.StatusConflict, nil)
	if detail, _ := none.body["detail"].(string); !strings.Contains(detail, "no scanner may scan") {
		t.Errorf("refusal without a scanner = %s", none.raw)
	}
	scannerID, _ := f.newScanner()
	asked := f.requestScan(http.StatusAccepted, nil)
	if len(asked.list) != 1 {
		t.Fatalf("requests = %s, want one for the scanner", asked.raw)
	}
	request, _ := asked.list[0].(map[string]any)
	if request["scanner_id"] != scannerID || request["trigger"] != "on_demand" ||
		request["state"] != "pending" || request["source_id"] != f.source {
		t.Errorf("request = %v, want a pending on-demand request for ci", request)
	}
	again := f.requestScan(http.StatusConflict, nil)
	detail, _ := again.body["detail"].(string)
	if !strings.Contains(detail, "already has a scan requested") {
		t.Errorf("second request = %s, want it refused while one is open", again.raw)
	}
	f.expect(http.StatusNotFound, http.MethodPost,
		"/api/v1/sources/"+uuid.NewString()+"/scans", aliceToken, nil)
	f.expect(http.StatusForbidden, http.MethodPost,
		"/api/v1/sources/"+f.source+"/scans", bobToken, nil)
}

// A closed request cannot be cancelled again.
func TestCancelScanRequest(t *testing.T) {
	f := newInventoryFixture(t)
	f.newScanner()
	request, _ := f.requestScan(http.StatusAccepted, nil).list[0].(map[string]any)
	id, _ := request["id"].(string)
	cancelled := f.expect(http.StatusOK, http.MethodPost, "/api/v1/scan-requests/"+id+"/cancel",
		aliceToken, nil)
	if cancelled.body["state"] != "cancelled" || cancelled.body["closed_at"] == nil {
		t.Errorf("request = %s, want it cancelled", cancelled.raw)
	}
	f.expect(http.StatusConflict, http.MethodPost, "/api/v1/scan-requests/"+id+"/cancel",
		aliceToken, nil)
	f.expect(http.StatusNotFound, http.MethodPost,
		"/api/v1/scan-requests/"+uuid.NewString()+"/cancel", aliceToken, nil)
	f.requestScan(http.StatusAccepted, nil) // the source can be asked again
}

// Cancelling a request ends the other scanners' requests of the same source too,
// so none of them scans it and the source can be asked again.
func TestCancelEndsEveryScannersRequest(t *testing.T) {
	f := newInventoryFixture(t)
	f.newScanner()
	f.expect(http.StatusCreated, http.MethodPost, "/api/v1/scanners", aliceToken,
		map[string]any{"name": "ci-two", "environment": "production", "sources": []string{"tenant-one"}})
	asked := f.requestScan(http.StatusAccepted, nil)
	if len(asked.list) != 2 {
		t.Fatalf("requests = %s, want one per scanner", asked.raw)
	}
	first, _ := asked.list[0].(map[string]any)
	f.expect(http.StatusOK, http.MethodPost, "/api/v1/scan-requests/"+first["id"].(string)+"/cancel",
		aliceToken, nil)
	second, _ := asked.list[1].(map[string]any)
	f.expect(http.StatusConflict, http.MethodPost,
		"/api/v1/scan-requests/"+second["id"].(string)+"/cancel", aliceToken, nil)
	f.requestScan(http.StatusAccepted, nil)
}

// If an upload's process dies, its run never finishes. It must not block the
// source forever.
func TestAnAbandonedUploadDoesNotBlockTheSource(t *testing.T) {
	f := newInventoryFixture(t)
	f.newScanner()
	inWorkspaceAsOwner(t, f.access.Workspace, `INSERT INTO scan_runs
		(workspace_id, source_id, sequence, trigger, actor, state, requested_scope, created_at)
		VALUES (current_setting('ilune.workspace_id')::uuid, '`+f.source+`', 99, 'upload', 'test',
		        'running', '{}', now() - interval '1 day')`)
	f.requestScan(http.StatusAccepted, nil)
}

// An upload by a scanner that was asked to scan the source names the request
// and why the run happened, and closes the request.
func TestUploadFulfilsTheRequest(t *testing.T) {
	f := newInventoryFixture(t)
	_, token := f.newScanner()
	request, _ := f.requestScan(http.StatusAccepted, nil).list[0].(map[string]any)
	uploaded := f.uploadAs(token, f.source,
		f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1"))
	if uploaded.status != http.StatusCreated {
		t.Fatalf("upload = %d: %s", uploaded.status, uploaded.raw)
	}
	run := f.get("/api/v1/runs/" + uploaded.body["id"].(string)).body
	if run["trigger"] != "on_demand" || run["scan_request_id"] != request["id"] {
		t.Errorf("run = %v, want it to name request %v as on demand", run, request["id"])
	}
	f.expect(http.StatusConflict, http.MethodPost,
		"/api/v1/scan-requests/"+request["id"].(string)+"/cancel", aliceToken, nil)
	unrequested := f.uploadAs(token, f.source,
		f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1"))
	again := f.get("/api/v1/runs/" + unrequested.body["id"].(string)).body
	if again["trigger"] != "upload" || again["scan_request_id"] != nil {
		t.Errorf("unrequested run = %v, want trigger upload and no request", again)
	}
}

// The first upload of the source closes its requests whoever uploads it, as the
// contract says, not only a scanner's.
func TestAPersonsUploadFulfilsTheRequests(t *testing.T) {
	f := newInventoryFixture(t)
	f.newScanner()
	request, _ := f.requestScan(http.StatusAccepted, nil).list[0].(map[string]any)
	f.upload(f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	f.expect(http.StatusConflict, http.MethodPost,
		"/api/v1/scan-requests/"+request["id"].(string)+"/cancel", aliceToken, nil)
	f.requestScan(http.StatusAccepted, nil)
}

// A cancelled upload closes only the request of its own scanner, so that the
// others still scan. A complete upload closes all of them.
func TestACancelledUploadLeavesTheOtherScannersRequests(t *testing.T) {
	f := newInventoryFixture(t)
	ciID, token := f.newScanner()
	two := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/scanners", aliceToken,
		map[string]any{"name": "ci-two", "environment": "production", "sources": []string{"tenant-one"}})
	twoScanner, _ := two.body["scanner"].(map[string]any)
	twoID, _ := twoScanner["id"].(string)
	if asked := f.requestScan(http.StatusAccepted, nil); len(asked.list) != 2 {
		t.Fatalf("requests = %s, want one per scanner", asked.raw)
	}
	complete := f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1")
	cancelled := bytes.Replace(complete, []byte(`"outcome":"complete"`),
		[]byte(`"outcome":"cancelled"`), 1)
	stopped := f.uploadAs(token, f.source, cancelled)
	if stopped.status != http.StatusCreated {
		t.Fatalf("cancelled upload = %d: %s", stopped.status, stopped.raw)
	}
	if run := f.get("/api/v1/runs/" + stopped.body["id"].(string)).body; run["state"] != "cancelled" {
		t.Fatalf("run = %v, want it cancelled", run)
	}
	for id, want := range map[string]string{ciID: `"state":"uploaded"`, twoID: `"state":"pending"`} {
		scanner := f.expect(http.StatusOK, http.MethodGet, "/api/v1/scanners/"+id, aliceToken, nil)
		if !strings.Contains(scanner.raw, want) {
			t.Errorf("scanner %s = %s, want its request %s", id, scanner.raw, want)
		}
	}
	uploaded := f.uploadAs(token, f.source,
		f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1"))
	if uploaded.status != http.StatusCreated {
		t.Fatalf("complete upload = %d: %s", uploaded.status, uploaded.raw)
	}
	if scanner := f.expect(http.StatusOK, http.MethodGet, "/api/v1/scanners/"+twoID, aliceToken,
		nil); strings.Contains(scanner.raw, `"state":"pending"`) {
		t.Errorf("ci-two = %s, want its request closed by the complete upload", scanner.raw)
	}
}

// An ended source is never scheduled again, so a refused request must still
// mark an abandoned run as failed.
func TestARefusedRequestStillFailsAnAbandonedRun(t *testing.T) {
	f := newInventoryFixture(t)
	f.newScanner()
	inWorkspaceAsOwner(t, f.access.Workspace, `INSERT INTO scan_runs
		(workspace_id, source_id, sequence, trigger, actor, state, requested_scope, created_at)
		VALUES (current_setting('ilune.workspace_id')::uuid, '`+f.source+`', 99, 'upload', 'test',
		        'running', '{}', now() - interval '1 day')`)
	inWorkspaceAsOwner(t, f.access.Workspace, `UPDATE sources
		SET ends_on = (now() AT TIME ZONE 'UTC')::date - 1 WHERE id = '`+f.source+`'`)
	f.requestScan(http.StatusConflict, nil)
	runs := f.get("/api/v1/runs?source_id=" + f.source)
	if strings.Contains(runs.raw, `"state":"running"`) {
		t.Errorf("runs = %s, want the abandoned run failed", runs.raw)
	}
}

// The end date is a UTC day, and the source is still scanned on that day. After
// it, no scan is requested, and an open request is cancelled.
func TestAnEndedSourceIsNotScanned(t *testing.T) {
	f := newInventoryFixture(t)
	scannerID, token := f.newScanner()
	endsOn := func(days string) {
		inWorkspaceAsOwner(t, f.access.Workspace, `UPDATE sources
			SET ends_on = (now() AT TIME ZONE 'UTC')::date + `+days+` WHERE id = '`+f.source+`'`)
	}
	endsOn("0")
	request, _ := f.requestScan(http.StatusAccepted, nil).list[0].(map[string]any)
	endsOn("-1")
	ping := map[string]any{"version": "0.4.0", "host": "scan01", "sources": []any{}}
	reply := f.expect(http.StatusOK, http.MethodPost, "/api/v1/ping", token, ping)
	if !strings.Contains(reply.raw, `"scan_requests":[]`) {
		t.Errorf("ping reply = %s, want no scan of the ended source", reply.raw)
	}
	refused := f.requestScan(http.StatusConflict, nil)
	if detail, _ := refused.body["detail"].(string); !strings.Contains(detail, "end date") {
		t.Errorf("request of an ended source = %s, want it refused for its end date", refused.raw)
	}

	f.expect(http.StatusOK, http.MethodPost, "/api/v1/scan-requests/"+request["id"].(string)+
		"/cancel", aliceToken, nil)
	scans := "/api/v1/scanners/" + scannerID + "/scans"
	named := f.expect(http.StatusConflict, http.MethodPost, scans, aliceToken,
		map[string]any{"sources": []string{"tenant-one"}})
	if detail, _ := named.body["detail"].(string); !strings.Contains(detail, "end date") {
		t.Errorf("naming an ended source = %s, want it refused for its end date", named.raw)
	}
	all := f.expect(http.StatusAccepted, http.MethodPost, scans, aliceToken, nil)
	if strings.Contains(all.raw, `"state":"pending"`) {
		t.Errorf("scanner = %s, want no request of the ended source", all.raw)
	}
}

// A source that was just scanned is next due one interval after that scan.
func TestTheNextScanCountsFromAnUpload(t *testing.T) {
	f := newInventoryFixture(t)
	f.newScanner()
	f.clock = time.Now().UTC().Add(-time.Minute)
	f.upload(f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	runs, _ := f.get("/api/v1/runs?source_id=" + f.source).body["runs"].([]any)
	run, _ := runs[0].(map[string]any)
	schedule, _ := f.get("/api/v1/sources/" + f.source).body["schedule"].(map[string]any)
	next, err := time.Parse(time.RFC3339, fmt.Sprint(schedule["next_scan_at"]))
	if err != nil {
		t.Fatalf("schedule = %v: %v", schedule, err)
	}
	started, err := time.Parse(time.RFC3339, fmt.Sprint(run["started_at"]))
	if err != nil {
		t.Fatalf("run = %v: %v", run, err)
	}
	hours, _ := schedule["interval_hours"].(float64)
	want := started.Add(time.Duration(hours) * time.Hour)
	if next.Before(time.Now()) || next.Sub(want).Abs() > time.Second {
		t.Errorf("next scan = %v, want %v, one interval after the upload's scan", next, want)
	}
}

// The next scan is only shown while some scanner may scan the source.
func TestSetSchedule(t *testing.T) {
	f := newInventoryFixture(t)
	path := "/api/v1/sources/" + f.source + "/schedule"
	set := f.expect(http.StatusOK, http.MethodPut, path, aliceToken,
		map[string]any{"enabled": true, "interval_hours": 6})
	schedule, _ := set.body["schedule"].(map[string]any)
	if schedule["interval_hours"] != float64(6) || schedule["next_scan_at"] != nil {
		t.Errorf("schedule = %v, want 6 hours and no next scan without a scanner", schedule)
	}
	f.newScanner()
	got := f.get("/api/v1/sources/" + f.source).body
	if schedule, _ = got["schedule"].(map[string]any); schedule["next_scan_at"] == nil {
		t.Errorf("schedule = %v, want a next scan once a scanner may scan it", schedule)
	}
	f.expect(http.StatusBadRequest, http.MethodPut, path, aliceToken,
		map[string]any{"enabled": true, "interval_hours": 0})
	f.expect(http.StatusNotFound, http.MethodPut, "/api/v1/sources/"+uuid.NewString()+
		"/schedule", aliceToken, map[string]any{"enabled": true, "interval_hours": 6})

	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "scanned", "integration": "fake", "environment": "staging",
			"ends_on": "2027-03-31", "config": map[string]string{"tenant_id": "tenant-2"},
		})
	if created.body["environment"] != "staging" || created.body["ends_on"] != "2027-03-31" {
		t.Errorf("source = %s, want its environment and end date", created.raw)
	}
	f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "bad", "integration": "fake", "environment": "prod",
			"config": map[string]string{"tenant_id": "tenant-3"},
		})
}

func TestRequestScanKeepsTheOverride(t *testing.T) {
	f := newInventoryFixture(t)
	f.newScanner()
	request, _ := f.requestScan(http.StatusAccepted,
		map[string]any{"override_deletion_threshold": true}).list[0].(map[string]any)
	id := uuid.MustParse(request["id"].(string))
	var rows []db.GetScanRequestsRow
	err := f.access.Store.InWorkspace(context.Background(), f.access.Workspace,
		func(q *db.Queries) error {
			var err error
			rows, err = q.GetScanRequests(context.Background(), []uuid.UUID{id})
			return err
		})
	if err != nil || len(rows) != 1 || !rows[0].OverrideDeletionThreshold {
		t.Errorf("request %+v, %v; want it to keep the override", rows, err)
	}
}

// Health shows the build, the database, a scheduler that never started, and
// each source's latest run with the units that were not complete.
func TestHealth(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{app(1, "Billing")}, record.StatusPartial, "tenant-1"),
		http.StatusCreated)
	health := f.get("/api/v1/health").body
	build, _ := health["build"].(map[string]any)
	_, hasDate := build["commit_date"]
	if build["version"] != "1.2.3" || build["commit"] != "0123abc" || hasDate {
		t.Errorf("build = %v, want version 1.2.3, commit 0123abc and no commit date", build)
	}
	database, _ := health["database"].(map[string]any)
	if database["reachable"] != true || database["schema_version"] == nil {
		t.Errorf("database = %v, want reachable with a schema version", database)
	}
	scheduler, _ := health["scheduler"].(map[string]any)
	if scheduler["state"] != "never_started" {
		t.Errorf("scheduler = %v, want never_started", scheduler)
	}
	// No token was created in this workspace, so none is expiring.
	tokens, _ := health["api_tokens"].(map[string]any)
	if tokens["expiring"] != float64(0) || tokens["expired_in_use"] != float64(0) {
		t.Errorf("api_tokens = %v, want zero counts", tokens)
	}
	sources, _ := health["sources"].([]any)
	if len(sources) != 1 {
		t.Fatalf("sources = %v, want one", sources)
	}
	source, _ := sources[0].(map[string]any)
	latest, _ := source["latest_run"].(map[string]any)
	incomplete, _ := source["units_not_complete"].([]any)
	if latest["state"] != "partial" || len(incomplete) != 1 {
		t.Errorf("source = %v, want the partial run with one incomplete unit", source)
	}
}

// A cause is kept only if the source could not be reached. An error response or
// a failed sign-in has a reason but no cause.
func TestUnreachableCauseReachesTheRunAndHealth(t *testing.T) {
	f := newInventoryFixture(t)
	unreachable := record.Assertion{
		Unit: unitApps, Status: record.StatusFailed,
		Reason: record.ReasonUnreachable, Cause: record.CauseConnectionRefused,
	}
	answered := record.Assertion{Unit: unitApps, Status: record.StatusFailed, Reason: "provider_error"}
	signIn := record.Assertion{Unit: unitApps, Status: record.StatusFailed, Reason: "sign_in_failed"}
	want := func(name string, coverage any, reason, cause any) {
		t.Helper()
		units, _ := coverage.([]any)
		for _, unit := range units {
			got, _ := unit.(map[string]any)
			if got["unit"] == string(unitApps) && got["reason"] == reason && got["cause"] == cause {
				return
			}
		}
		t.Errorf("%s = %v, want %s with reason %v and cause %v", name, coverage, unitApps, reason, cause)
	}
	for _, tt := range []struct {
		assertion record.Assertion
		cause     any
	}{{unreachable, "connection_refused"}, {answered, nil}, {signIn, nil}} {
		uploaded := f.upload(f.streamAsserting(nil, tt.assertion, "tenant-1"), http.StatusCreated)
		want("upload", uploaded.body["coverage"], tt.assertion.Reason, tt.cause)
		run := f.get("/api/v1/runs/" + uploaded.body["id"].(string)).body
		want("run", run["coverage"], tt.assertion.Reason, tt.cause)
		sources, _ := f.get("/api/v1/health").body["sources"].([]any)
		source, _ := sources[0].(map[string]any)
		want("health", source["units_not_complete"], tt.assertion.Reason, tt.cause)
	}
}

// The API lists every cause a stream may carry, so none reaches a caller unlisted.
func TestTheAPIListsEveryCause(t *testing.T) {
	for _, cause := range record.Causes {
		if !apiserver.UnitCoverageCause(cause).Valid() {
			t.Errorf("api/openapi.yaml does not list the cause %q", cause)
		}
	}
}

// Health's next scheduled scan is the earliest next scan among the sources a
// scanner may scan with their schedule on, and health still lists every source.
func TestHealthNextScheduledScan(t *testing.T) {
	f := newInventoryFixture(t)
	first := f.source
	f.useSecondSource()
	second := f.source
	schedule := func(source string, enabled bool) {
		f.expect(http.StatusOK, http.MethodPut, "/api/v1/sources/"+source+"/schedule",
			aliceToken, map[string]any{"enabled": enabled, "interval_hours": 6})
	}
	nextScan := func(source string) any {
		got, _ := f.get("/api/v1/sources/" + source).body["schedule"].(map[string]any)
		return got["next_scan_at"]
	}
	health := func() (any, int) {
		body := f.get("/api/v1/health").body
		scheduler, _ := body["scheduler"].(map[string]any)
		sources, _ := body["sources"].([]any)
		return scheduler["next_scheduled_scan_at"], len(sources)
	}
	schedule(first, false)
	schedule(second, true)
	if next, count := health(); next != nil || count != 2 {
		t.Errorf("health = next %v, %d sources; want none without a scanner, two sources",
			next, count)
	}
	f.expect(http.StatusCreated, http.MethodPost, "/api/v1/scanners", aliceToken,
		map[string]any{
			"name": "ci", "environment": "production",
			"sources": []string{"tenant-one", "tenant-two"},
		})
	if nextScan(second) == nil {
		t.Fatal("the scheduled source has no next scan")
	}
	if next, count := health(); next != nextScan(second) || count != 2 {
		t.Errorf("health = next %v, %d sources; want %v, the only scheduled source's",
			next, count, nextScan(second))
	}
	schedule(first, true)
	if next, _ := health(); next != nextScan(first) || next == nextScan(second) {
		t.Errorf("next scheduled scan = %v; want %v, the earlier source's, not %v",
			next, nextScan(first), nextScan(second))
	}
}

// A scheduler whose heartbeat stopped shows as not responding.
func TestHealthShowsAStaleScheduler(t *testing.T) {
	f := newInventoryFixture(t)
	p := f.access.Workspace
	err := f.access.Store.InWorkspace(context.Background(), p, func(q *db.Queries) error {
		return q.Heartbeat(context.Background(), db.HeartbeatParams{
			WorkspaceID: p, Instance: uuid.New(), StartedAt: f.clock,
		})
	})
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if state := f.schedulerState(); state != "running" {
		t.Errorf("scheduler state = %q just after a heartbeat, want running", state)
	}
	ageHeartbeat(t, p)
	if state := f.schedulerState(); state != "not_responding" {
		t.Errorf("scheduler state = %q after its heartbeat stopped, want not_responding", state)
	}
}

func (f *inventoryFixture) schedulerState() any {
	f.t.Helper()
	scheduler, _ := f.get("/api/v1/health").body["scheduler"].(map[string]any)
	return scheduler["state"]
}

// inWorkspaceAsOwner runs statement in workspace as the database owner, for
// state no API call can create.
func inWorkspaceAsOwner(t *testing.T, workspace uuid.UUID, statement string) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1::text, true)`,
		workspace); err != nil {
		t.Fatalf("set the workspace: %v", err)
	}
	if _, err := tx.Exec(ctx, statement); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

// ageHeartbeat moves the scheduler's heartbeat five minutes into the past.
func ageHeartbeat(t *testing.T, workspace uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1::text, true)`,
		workspace); err != nil {
		t.Fatalf("set the workspace: %v", err)
	}
	if _, err := tx.Exec(ctx,
		`UPDATE worker_status SET heartbeat_at = now() - interval '5 minutes'`); err != nil {
		t.Fatalf("age the heartbeat: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

// An area counts as read only when a scan read it completely. Otherwise health
// gives the reason.
func TestHealthAreas(t *testing.T) {
	f := newInventoryFixture(t)
	areasOf := func() map[string]map[string]any {
		t.Helper()
		sources, _ := f.get("/api/v1/health").body["sources"].([]any)
		if len(sources) != 1 {
			t.Fatalf("sources = %v, want one", sources)
		}
		source, _ := sources[0].(map[string]any)
		list, _ := source["areas"].([]any)
		byArea := map[string]map[string]any{}
		for _, entry := range list {
			area, _ := entry.(map[string]any)
			name, _ := area["area"].(string)
			byArea[name] = area
		}
		return byArea
	}
	if areas := areasOf(); len(areas) != 0 {
		t.Fatalf("areas before any scan = %v, want none", areas)
	}
	f.upload(f.stream([]record.Line{app(1, "Billing")}, record.StatusPartial, "tenant-1"),
		http.StatusCreated)
	areas := areasOf()
	apps, activity := areas["apps"], areas["activity"]
	if apps["read"] != false || apps["read_at"] != nil || fmt.Sprint(apps["reasons"]) != "[test]" {
		t.Errorf("apps after a partial scan = %v, want not read, because of test", apps)
	}
	if activity["read"] != true || activity["read_at"] == nil || activity["run_id"] == nil {
		t.Errorf("activity = %v, want read, with when and by which run", activity)
	}
	f.upload(f.stream([]record.Line{app(1, "Billing")}, record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	apps = areasOf()["apps"]
	if apps["read"] != true || fmt.Sprint(apps["reasons"]) != "[]" {
		t.Errorf("apps after a complete scan = %v, want read with no reasons", apps)
	}
}
