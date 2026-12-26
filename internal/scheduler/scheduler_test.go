package scheduler_test

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/scheduler"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

type harness struct {
	t         *testing.T
	store     *store.Store
	workspace uuid.UUID
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	url := os.Getenv("ILUNE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ILUNE_TEST_DATABASE_URL to run the scheduler tests; CI always sets it")
	}
	ctx := context.Background()
	s, err := store.Open(ctx, url)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(s.Close)
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	workspace, err := s.EnsureWorkspace(ctx, "test-"+uuid.NewString())
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	return &harness{t: t, store: s, workspace: workspace}
}

func (h *harness) in(fn func(*db.Queries) error) {
	h.t.Helper()
	if err := h.store.InWorkspace(context.Background(), h.workspace, fn); err != nil {
		h.t.Fatalf("query: %v", err)
	}
}

// endsIn is the end date in days from today. Zero means none.
func (h *harness) source(name string, scheduled bool, endsIn int) uuid.UUID {
	h.t.Helper()
	var id uuid.UUID
	h.in(func(q *db.Queries) error {
		ctx := context.Background()
		var err error
		id, err = q.CreateSource(ctx, db.CreateSourceParams{
			WorkspaceID: h.workspace, Name: name, Integration: "fake",
			Config: []byte(`{"tenant_id":"` + name + `"}`),
			EndsOn: pgtype.Date{Time: time.Now().AddDate(0, 0, endsIn), Valid: endsIn != 0},
		})
		if err != nil {
			return err
		}
		_, err = q.SetSchedule(ctx, db.SetScheduleParams{ID: id, Enabled: scheduled, IntervalHours: 24})
		return err
	})
	return id
}

func (h *harness) scanner(name string, sources ...uuid.UUID) uuid.UUID {
	h.t.Helper()
	var id uuid.UUID
	h.in(func(q *db.Queries) error {
		ctx := context.Background()
		var err error
		id, err = q.CreateScanner(ctx, db.CreateScannerParams{
			WorkspaceID: h.workspace, Name: name, Environment: "testing", CreatedBy: "test",
		})
		if err != nil {
			return err
		}
		return q.AddScannerSources(ctx, db.AddScannerSourcesParams{
			WorkspaceID: h.workspace, ScannerID: id, SourceIds: sources,
		})
	})
	return id
}

func (h *harness) config() scheduler.Config {
	return scheduler.Config{
		Store: h.store, Workspace: h.workspace, Logger: slog.New(slog.DiscardHandler),
		Heartbeat: 20 * time.Millisecond, Tick: 20 * time.Millisecond,
	}
}

func (h *harness) start(config scheduler.Config) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- scheduler.Run(ctx, config) }()
	h.t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			h.t.Errorf("scheduler.Run: %v", err)
		}
	})
}

type request struct {
	scanner, source uuid.UUID
	trigger         string
}

func (h *harness) requests(scanners ...uuid.UUID) []request {
	h.t.Helper()
	var out []request
	h.in(func(q *db.Queries) error {
		rows, err := q.ListScanRequests(context.Background(), db.ListScanRequestsParams{
			ScannerIds: scanners, Since: time.Now(),
		})
		for _, row := range rows {
			out = append(out, request{scanner: row.ScannerID, source: row.SourceID, trigger: row.Trigger})
		}
		return err
	})
	return out
}

func (h *harness) waitForRequests(n int, scanners ...uuid.UUID) []request {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := h.requests(scanners...)
		if len(got) >= n || time.Now().After(deadline) {
			return got
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestDueSourceGetsARequestForEveryScannerThatMayScanIt(t *testing.T) {
	h := newHarness(t)
	source := h.source("contoso", true, 0)
	first, second := h.scanner("ilune-run", source), h.scanner("ci-scan", source)
	h.start(h.config())

	got := h.waitForRequests(2, first, second)
	want := []request{{first, source, "scheduled"}, {second, source, "scheduled"}}
	sortRequests(got)
	sortRequests(want)
	if !slices.Equal(got, want) {
		t.Fatalf("requests = %v, want %v", got, want)
	}
}

func TestScheduledRequestIsNotRepeatedWithinItsInterval(t *testing.T) {
	h := newHarness(t)
	source := h.source("contoso", true, 0)
	scn := h.scanner("ilune-run", source)
	h.start(h.config())
	h.waitForRequests(1, scn)
	h.in(func(q *db.Queries) error {
		return q.CloseSourceScanRequests(context.Background(), db.CloseSourceScanRequestsParams{
			SourceID: source, Outcome: "uploaded",
		})
	})

	time.Sleep(150 * time.Millisecond) // several ticks
	if got := h.requests(scn); len(got) != 0 {
		t.Fatalf("a closed scheduled request was opened again within 24 hours: %v", got)
	}
}

func TestSourceThatIsNotDueGetsNoRequest(t *testing.T) {
	h := newHarness(t)
	off := h.source("off", false, 0)
	ended := h.source("ended", true, -1)
	orphan := h.source("no-scanner", true, 0)
	retired := h.source("retired-scanner", true, 0)
	scn := h.scanner("ilune-run", off, ended)
	gone := h.scanner("old-ci", retired)
	h.in(func(q *db.Queries) error {
		_, err := q.RetireScanner(context.Background(), gone)
		return err
	})
	due := h.source("due", true, 0)
	dueScanner := h.scanner("due-scanner", due)
	h.start(h.config())

	// By then, the scheduler has also checked the other sources.
	h.waitForRequests(1, dueScanner)
	for name, id := range map[string]uuid.UUID{"schedule off": scn, "retired scanner": gone} {
		if got := h.requests(id); len(got) != 0 {
			t.Errorf("%s: got requests %v, want none", name, got)
		}
	}
	_ = orphan // no scanner may scan it, so there is nobody to send a request to
}

// The request is cancelled even if its scanner never comes back.
func TestEndedSourcesRequestIsCancelled(t *testing.T) {
	h := newHarness(t)
	ended := h.source("ended", false, -2)
	scn := h.scanner("offline-ci", ended)
	h.in(func(q *db.Queries) error {
		return q.OpenScanRequest(context.Background(), db.OpenScanRequestParams{
			WorkspaceID: h.workspace, ScannerID: scn, SourceID: ended, RequestedBy: "Priya",
		})
	})
	if got := h.requests(scn); len(got) != 1 {
		t.Fatalf("requests before the tick = %v, want the open one", got)
	}
	h.start(h.config())

	deadline := time.Now().Add(10 * time.Second)
	for len(h.requests(scn)) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the ended source's request is still open")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestBusySourceIsSkippedAndTheSkipAudited(t *testing.T) {
	h := newHarness(t)
	source := h.source("contoso", true, 0)
	scn := h.scanner("ilune-run", source)
	h.in(func(q *db.Queries) error {
		return q.OpenScanRequest(context.Background(), db.OpenScanRequestParams{
			WorkspaceID: h.workspace, ScannerID: scn, SourceID: source, RequestedBy: "Priya",
		})
	})
	h.start(h.config())

	deadline := time.Now().Add(10 * time.Second)
	for h.audited("scan.scheduled", "denied") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no skipped schedule tick was audited")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond) // several more ticks
	if n := h.audited("scan.scheduled", "denied"); n != 1 {
		t.Errorf("a source that stays busy was audited %d times, want once per interval", n)
	}
	got := h.requests(scn)
	if len(got) != 1 || got[0].trigger != "on_demand" {
		t.Fatalf("requests = %v, want only the person's open request", got)
	}
}

func TestSecondInstanceSchedulesNothing(t *testing.T) {
	h := newHarness(t)
	other, err := h.store.TryLock(context.Background(), store.SchedulerLockKey)
	if err != nil {
		t.Fatalf("take the lock as another control plane: %v", err)
	}
	t.Cleanup(func() { _ = other.Release(context.Background()) })
	source := h.source("contoso", true, 0)
	scn := h.scanner("ilune-run", source)
	h.start(h.config())

	time.Sleep(150 * time.Millisecond)
	if got := h.requests(scn); len(got) != 0 {
		t.Fatalf("a scheduler without the lock requested %v", got)
	}
}

// past is a run or a scheduled request of a source, its age before now. A
// negative age is in the future, as a scanner with a fast clock reports.
type past struct {
	asked   time.Duration // the age of the scheduled request; zero means none
	ran     time.Duration // the age of the run's start on the scanner's clock
	trigger string        // empty means no run
	state   string
}

// history stores what happened to the source. The run is stored when it started,
// or now if its start is in the future.
func (h *harness) history(source, scanner uuid.UUID, p past) {
	h.t.Helper()
	ago := func(age time.Duration) string {
		return fmt.Sprintf("now() - make_interval(secs => %f)", age.Seconds())
	}
	if p.asked != 0 {
		h.exec(`INSERT INTO scan_requests (workspace_id, scanner_id, source_id, requested_by,
			trigger, requested_at, closed_at, outcome)
			VALUES (current_setting('ilune.workspace_id')::uuid, '` + scanner.String() + `', '` +
			source.String() + `', 'scheduler', 'scheduled', ` + ago(p.asked) + `, ` + ago(p.asked) +
			`, 'uploaded')`)
	}
	if p.trigger != "" {
		h.exec(`INSERT INTO scan_runs (workspace_id, source_id, sequence, trigger, actor, state,
			created_at, started_at, finished_at)
			VALUES (current_setting('ilune.workspace_id')::uuid, '` + source.String() + `', 1, '` +
			p.trigger + `', 'test', '` + p.state + `', ` + ago(max(p.ran, 0)) + `, ` + ago(p.ran) +
			`, now())`)
	}
}

// The interval of every case is 24 hours.
func TestTheIntervalCountsFromTheLastScan(t *testing.T) {
	const hour = time.Hour
	uploaded := func(age time.Duration, state string) past {
		return past{ran: age, trigger: "upload", state: state}
	}
	cases := map[string]struct {
		past past
		due  bool
	}{
		"never scanned":                 {past{}, true},
		"first upload just now":         {uploaded(time.Minute, "complete"), false},
		"upload with warnings":          {uploaded(hour, "complete_with_warnings"), false},
		"partial upload":                {uploaded(hour, "partial"), false},
		"failed upload":                 {uploaded(hour, "failed"), true},
		"cancelled upload":              {uploaded(hour, "cancelled"), true},
		"upload older than an interval": {uploaded(25*hour, "complete"), true},
		"on demand scan": {
			past{ran: hour, trigger: "on_demand", state: "complete"}, false,
		},
		"upload after the request": {
			past{asked: 30 * hour, ran: 2 * hour, trigger: "upload", state: "complete"}, false,
		},
		// The request's time counts, or each request would be later than the last.
		"scheduled scan started after its request": {
			past{asked: 24*hour + time.Minute, ran: 23 * hour, trigger: "scheduled", state: "complete"},
			true,
		},
		// The scanner was offline, so another request right after its scan is no use.
		"scheduled scan an interval after its request": {
			past{asked: 30 * hour, ran: hour, trigger: "scheduled", state: "complete"}, false,
		},
		"request within the interval, older upload": {
			past{asked: hour, ran: 40 * hour, trigger: "upload", state: "complete"}, false,
		},
		// A fast clock counts as the time of the upload, not later.
		"upload from a scanner with a fast clock": {uploaded(-240*hour, "complete"), false},
	}
	h := newHarness(t)
	sources, ids := map[string]uuid.UUID{}, []uuid.UUID{}
	for name := range cases {
		sources[name] = h.source(name, true, 0)
		ids = append(ids, sources[name])
	}
	// Sources are scheduled by name, so this one is last.
	control := h.source("zz-control", true, 0)
	scn := h.scanner("ilune-run", append(ids, control)...)
	for name, c := range cases {
		h.history(sources[name], scn, c.past)
	}
	h.start(h.config())

	deadline := time.Now().Add(10 * time.Second)
	requested := map[uuid.UUID]bool{}
	for !requested[control] && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		for _, r := range h.requests(scn) {
			requested[r.source] = true
		}
	}
	if !requested[control] {
		t.Fatal("the scheduler requested nothing")
	}
	for name, c := range cases {
		if got := requested[sources[name]]; got != c.due {
			t.Errorf("%s: requested = %v, want %v", name, got, c.due)
		}
	}
	// A person can request a scan right after the first upload, and the next scan
	// shown does not follow a fast clock.
	h.in(func(q *db.Queries) error {
		busy, err := scheduler.Busy(context.Background(), q, sources["first upload just now"])
		if busy != "" || err != nil {
			t.Errorf("after the first upload, Busy = %q, %v, want a request to be possible", busy, err)
		}
		rows, err := q.ScheduledSources(context.Background())
		for _, row := range rows {
			if row.NextScanAt.After(time.Now().Add(24 * hour)) {
				t.Errorf("%s: next scan = %v, more than an interval away", row.Name, row.NextScanAt)
			}
		}
		return err
	})
}

func (h *harness) audited(action, outcome string) int {
	h.t.Helper()
	var n int
	h.in(func(q *db.Queries) error {
		events, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 100})
		for _, e := range events {
			if e.Action == action && e.Outcome == outcome {
				n++
			}
		}
		return err
	})
	return n
}

func sortRequests(r []request) {
	slices.SortFunc(r, func(a, b request) int { return slices.Compare(a.scanner[:], b.scanner[:]) })
}

// Other sources of the same scanner are not touched.
func TestRequestedPurgeIsCarriedOutAndAudited(t *testing.T) {
	h := newHarness(t)
	doomed, kept := h.source("doomed", false, 0), h.source("kept", false, 0)
	scn := h.scanner("ci", doomed, kept)
	h.in(func(q *db.Queries) error {
		ctx := context.Background()
		if err := q.OpenScanRequest(ctx, db.OpenScanRequestParams{
			WorkspaceID: h.workspace, ScannerID: scn, SourceID: doomed, RequestedBy: "Priya",
		}); err != nil {
			return err
		}
		if _, err := q.DeleteSource(ctx, db.DeleteSourceParams{
			ID: doomed, DeletedBy: pgtype.Text{String: "Grace", Valid: true},
		}); err != nil {
			return err
		}
		_, err := q.RequestPurge(ctx, db.RequestPurgeParams{
			ID: doomed, RequestedBy: pgtype.Text{String: "Grace", Valid: true},
		})
		return err
	})
	h.start(h.config())

	deadline := time.Now().Add(10 * time.Second)
	for {
		var deleted []db.Source
		h.in(func(q *db.Queries) error {
			var err error
			deleted, err = q.ListDeletedSources(context.Background())
			return err
		})
		if len(deleted) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the deleted source was not purged")
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.in(func(q *db.Queries) error {
		ctx := context.Background()
		events, err := q.ListAudit(ctx, db.ListAuditParams{PageSize: 50})
		if err != nil {
			return err
		}
		purged := slices.DeleteFunc(slices.Clone(events), func(e db.ListAuditRow) bool {
			return e.Action != "source.purged" || e.Target != doomed.String()
		})
		if len(purged) != 1 {
			t.Errorf("source.purged was audited %d times, want once", len(purged))
		}
		sources, err := q.ListSources(ctx)
		if err != nil {
			return err
		}
		if len(sources) != 1 || sources[0].ID != kept {
			t.Errorf("sources after the purge = %v, want only kept", sources)
		}
		return nil
	})
	if got := h.requests(scn); len(got) != 0 {
		t.Errorf("requests after the purge = %v, want the doomed source's gone", got)
	}
}

func (h *harness) purgeRequested(source uuid.UUID) {
	h.t.Helper()
	h.in(func(q *db.Queries) error {
		ctx := context.Background()
		if _, err := q.DeleteSource(ctx, db.DeleteSourceParams{
			ID: source, DeletedBy: pgtype.Text{String: "Grace", Valid: true},
		}); err != nil {
			return err
		}
		_, err := q.RequestPurge(ctx, db.RequestPurgeParams{
			ID: source, RequestedBy: pgtype.Text{String: "Grace", Valid: true},
		})
		return err
	})
}

func (h *harness) deletedSources() []string {
	h.t.Helper()
	var names []string
	h.in(func(q *db.Queries) error {
		rows, err := q.ListDeletedSources(context.Background())
		for _, row := range rows {
			names = append(names, row.Name)
		}
		return err
	})
	return names
}

func TestFailingPurgeDoesNotBlockTheOthers(t *testing.T) {
	h := newHarness(t)
	stuck, next := h.source("stuck", false, 0), h.source("next", false, 0)
	h.purgeRequested(stuck)
	h.purgeRequested(next)
	// This table stops the last delete of the stuck source, so its purge fails.
	blocker := "purge_blocker_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	h.exec(`CREATE TABLE ` + blocker + ` (workspace_id uuid, source_id uuid,
		FOREIGN KEY (workspace_id, source_id) REFERENCES sources (workspace_id, id))`)
	t.Cleanup(func() { h.exec(`DROP TABLE ` + blocker) })
	h.exec(`INSERT INTO ` + blocker + ` VALUES ('` + h.workspace.String() + `', '` +
		stuck.String() + `')`)
	h.start(h.config())

	deadline := time.Now().Add(10 * time.Second)
	for !slices.Equal(h.deletedSources(), []string{"stuck"}) {
		if time.Now().After(deadline) {
			t.Fatalf("deleted sources = %v, want only stuck left", h.deletedSources())
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.exec(`DELETE FROM ` + blocker)
	for len(h.deletedSources()) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("stuck was not purged on a later tick")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A request can be made just as the source is disabled.
func TestDisabledSourcesRequestIsCancelled(t *testing.T) {
	h := newHarness(t)
	disabled := h.source("disabled", false, 0)
	scn := h.scanner("ci", disabled)
	h.in(func(q *db.Queries) error {
		ctx := context.Background()
		if _, err := q.UpdateSource(ctx, db.UpdateSourceParams{ID: disabled}); err != nil {
			return err
		}
		return q.OpenScanRequest(ctx, db.OpenScanRequestParams{
			WorkspaceID: h.workspace, ScannerID: scn, SourceID: disabled, RequestedBy: "Priya",
		})
	})
	h.start(h.config())
	deadline := time.Now().Add(10 * time.Second)
	for len(h.requests(scn)) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the disabled source's request is still open")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// exec runs a statement to create state that the scheduler cannot create.
func (h *harness) exec(statement string) {
	h.t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		h.t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, false)`,
		h.workspace.String()); err != nil {
		h.t.Fatalf("set the workspace: %v", err)
	}
	if _, err := conn.Exec(ctx, statement); err != nil {
		h.t.Fatalf("%s: %v", statement, err)
	}
}

// holdRowLock locks rows like a slow writer would.
func (h *harness) holdRowLock(source uuid.UUID) (release func()) {
	h.t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("ILUNE_TEST_DATABASE_URL"))
	if err != nil {
		h.t.Fatalf("connect: %v", err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		h.t.Fatalf("begin: %v", err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('ilune.workspace_id', $1, true),
		set_config('ilune.include_deleted_sources', 'on', true)`, h.workspace.String()); err != nil {
		h.t.Fatalf("scope: %v", err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM unit_status WHERE source_id = $1 FOR UPDATE`,
		source); err != nil {
		h.t.Fatalf("lock: %v", err)
	}
	released := false
	release = func() {
		if !released {
			released = true
			_ = tx.Rollback(ctx)
			_ = conn.Close(ctx)
		}
	}
	h.t.Cleanup(release)
	return release
}

func (h *harness) purgedEvents(source uuid.UUID) int {
	h.t.Helper()
	n := 0
	h.in(func(q *db.Queries) error {
		events, err := q.ListAudit(context.Background(), db.ListAuditParams{PageSize: 100})
		for _, e := range events {
			if e.Action == "source.purged" && e.Target == source.String() {
				n++
			}
		}
		return err
	})
	return n
}

func TestPurgeBehindALockKeepsSchedulingGoing(t *testing.T) {
	h := newHarness(t)
	doomed := h.source("doomed", false, 0)
	h.exec(`INSERT INTO unit_status (workspace_id, source_id, unit, last_run, last_status)
		VALUES ('` + h.workspace.String() + `', '` + doomed.String() + `', 'apps/tenant',
		        gen_random_uuid(), 'complete')`)
	h.purgeRequested(doomed)
	release := h.holdRowLock(doomed)
	h.start(h.config())
	time.Sleep(200 * time.Millisecond)

	due := h.source("due", true, 0)
	scn := h.scanner("ci", due)
	if got := h.waitForRequests(1, scn); len(got) == 0 {
		t.Fatal("no scan was scheduled while the purge waited on the lock")
	}
	got, events := h.deletedSources(), h.purgedEvents(doomed)
	if !slices.Equal(got, []string{"doomed"}) || events != 0 {
		t.Fatalf("while locked: deleted = %v, purged events = %d; want doomed kept, none",
			got, events)
	}

	release()
	deadline := time.Now().Add(10 * time.Second)
	for len(h.deletedSources()) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the purge did not finish after the lock went")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := h.purgedEvents(doomed); n != 1 {
		t.Errorf("source.purged was audited %d times, want once", n)
	}
}
