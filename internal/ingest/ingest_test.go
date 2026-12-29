package ingest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

const (
	unitApps     record.Unit = "apps/tenant"
	unitActivity record.Unit = "activity/tenant"
	tenant                   = "tenant-1"
)

func testMetadata() sdk.Metadata {
	return sdk.Metadata{
		ID: "fake", DisplayName: "Fake", Version: "1.0.0",
		Namespaces:    []string{"fake"},
		SignIn:        sdk.SignIn{AuthMethods: []string{"test"}},
		IdentityKinds: []string{"fake.app"},
		Config: []sdk.ConfigField{
			{Name: "tenant_id", Required: true},
			{Name: "regions", List: true},
			{Name: "api_url", Default: "https://api.example.test"},
		},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity: {
				"tier": sdk.AttrString, "tags": sdk.AttrStrings, "owner": sdk.AttrRef,
				"audience": sdk.AttrString, "stable": sdk.AttrString,
			},
		},
		Units: []sdk.UnitKind{
			{
				ID: "apps", SubScope: "tenant", Required: true,
				Produces:      []record.Type{record.TypeIdentity, record.TypeRelationship},
				Relationships: []record.Rel{record.RelOwnedBy},
			},
			{ID: "activity", SubScope: "tenant", Produces: []record.Type{record.TypeUsage}},
			{ID: "subscriptions", SubScope: "tenant", Produces: []record.Type{record.TypeIdentity}},
			{
				ID: "secrets", SubScope: "subscription", Fanout: true, DiscoveredBy: "subscriptions",
				Produces: []record.Type{record.TypeSecretEntry},
			},
			{
				ID: "keys", SubScope: "subscription", Fanout: true, DiscoveredBy: "subscriptions",
				Produces: []record.Type{record.TypeSecretEntry},
			},
			{
				ID: "entries", SubScope: "vault", Fanout: true, DiscoveredBy: "subscriptions",
				AbsentWhenUnlisted: true, Produces: []record.Type{record.TypeSecretEntry},
			},
		},
	}
}

type harness struct {
	t         testing.TB
	store     *store.Store
	workspace uuid.UUID
	source    string
	service   *ingest.Service
	clock     time.Time
}

func newHarness(tb testing.TB) *harness {
	tb.Helper()
	return newHarnessAt(tb, testDatabaseURL(tb))
}

func testDatabaseURL(tb testing.TB) string {
	tb.Helper()
	url := os.Getenv("ILUNE_TEST_DATABASE_URL")
	if url == "" {
		tb.Skip("set ILUNE_TEST_DATABASE_URL to run the ingestion tests; CI always sets it")
	}
	return url
}

func newHarnessAt(tb testing.TB, url string) *harness {
	tb.Helper()
	ctx := context.Background()
	s, err := store.Open(ctx, url)
	if err != nil {
		tb.Fatalf("open store: %v", err)
	}
	tb.Cleanup(s.Close)
	if err := s.Migrate(ctx); err != nil {
		tb.Fatalf("migrate: %v", err)
	}
	workspace, err := s.EnsureWorkspace(ctx, "test-"+uuid.NewString())
	if err != nil {
		tb.Fatalf("workspace: %v", err)
	}
	h := &harness{
		t: tb, store: s, workspace: workspace, source: "tenant-one",
		clock: time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC),
	}
	h.service = &ingest.Service{
		Store: s,
		Metadata: func(id string) (sdk.Metadata, bool) {
			meta := testMetadata()
			return meta, id == meta.ID
		},
		Now: func() time.Time { return h.clock },
	}
	return h
}

// scan describes one scan file.
type scan struct {
	records  []record.Line
	coverage map[record.Unit]record.Status
	tenant   string
	// regions, if set, is the regions setting, which is a list.
	regions string
	// apiURL, if set, is the api_url setting, which has a default.
	apiURL string
	// started defaults to the harness clock.
	started time.Time
	// These three make a broken file.
	noTrailer     bool
	wrongCount    bool
	wrongWarnings bool
	// rawTrailer writes the trailer without the encoder's checks.
	rawTrailer bool
	warnings   int
	// extra assertions come after the normal ones.
	extra []record.Assertion
	// scope, if set, replaces the requested units.
	scope []record.Unit
	// late records come after the coverage lines.
	late []record.Line
	// warningLines come after the warning line. The trailer counts them too.
	warningLines []record.Warning
	// cancelled marks the scan as cancelled in the trailer.
	cancelled bool
}

func app(n int, name string) record.Line {
	return record.Identity{
		Type: record.TypeIdentity, Key: fmt.Sprintf("fake:%d", n), Unit: unitApps,
		Kind: "fake.app", Category: record.CategoryWorkload, DisplayName: name,
		SourceState: record.SourceStateEnabled, Origin: record.OriginInternal,
	}
}

func apps(n int) []record.Line {
	var lines []record.Line
	for i := range n {
		lines = append(lines, app(i, fmt.Sprintf("app-%d", i)))
	}
	return lines
}

func usage(n int, at time.Time) record.Line {
	return record.Usage{
		Type: record.TypeUsage, Key: fmt.Sprintf("fake:%d", n), Unit: unitActivity,
		LastUsedAt: &at, Basis: "sign_in", Window: "P30D",
	}
}

func complete() map[record.Unit]record.Status {
	return map[record.Unit]record.Status{
		unitApps: record.StatusComplete, unitActivity: record.StatusComplete,
	}
}

func (h *harness) file(s scan) []byte {
	h.t.Helper()
	if s.tenant == "" {
		s.tenant = tenant
	}
	if s.started.IsZero() {
		s.started = h.clock
	}
	if s.scope == nil {
		s.scope = []record.Unit{unitApps, unitActivity}
	}
	var out bytes.Buffer
	encoder := record.NewEncoder(&out)
	encode := func(line record.Line) {
		if err := encoder.Encode(line); err != nil {
			h.t.Fatalf("encode %s: %v", line.LineType(), err)
		}
	}
	source := map[string]string{"tenant_id": s.tenant}
	if s.regions != "" {
		source["regions"] = s.regions
	}
	if s.apiURL != "" {
		source["api_url"] = s.apiURL
	}
	encode(record.Header{
		Type: record.TypeHeader, Schema: record.SchemaVersion,
		Connector: record.ConnectorInfo{ID: "fake", Version: "1.0.0"}, Runtime: "test",
		Source: source, Scope: s.scope, StartedAt: s.started,
	})
	counts := map[record.Type]int{}
	for _, line := range s.records {
		encode(line)
		counts[line.LineType()]++
	}
	var assertions []record.Assertion
	for _, unit := range []record.Unit{unitApps, unitActivity} {
		status, ok := s.coverage[unit]
		if !ok {
			continue
		}
		assertion := record.Assertion{Unit: unit, Status: status}
		if status != record.StatusComplete {
			assertion.Reason = "test"
		}
		assertions = append(assertions, assertion)
		encode(record.Coverage{Type: record.TypeCoverage, Assertion: assertion})
	}
	for _, assertion := range s.extra {
		assertions = append(assertions, assertion)
		encode(record.Coverage{Type: record.TypeCoverage, Assertion: assertion})
	}
	for _, line := range s.late {
		encode(line)
		counts[line.LineType()]++
	}
	if s.warnings > 0 {
		encode(record.Warning{Type: record.TypeWarning, Code: "slow", Message: "slow", Count: s.warnings})
	}
	warnings := s.warnings
	for _, warning := range s.warningLines {
		encode(warning)
		warnings += warning.Count
	}
	if s.wrongCount {
		counts[record.TypeIdentity]++
	}
	if s.wrongWarnings {
		warnings++
	}
	trailer := record.Trailer{
		Type: record.TypeTrailer, Records: counts, Coverage: assertions, Warnings: warnings,
		FinishedAt: s.started.Add(time.Minute), Outcome: record.OutcomeComplete,
	}
	if s.cancelled {
		trailer.Outcome = record.OutcomeCancelled
	}
	switch {
	case s.noTrailer:
	case s.rawTrailer:
		data, err := json.Marshal(trailer)
		if err != nil {
			h.t.Fatalf("marshal trailer: %v", err)
		}
		out.Write(append(data, '\n'))
	default:
		encode(trailer)
	}
	return out.Bytes()
}

func (h *harness) upload(s scan, override bool) (ingest.Result, error) {
	h.t.Helper()
	result, err := h.service.Upload(context.Background(), ingest.Upload{
		Workspace: h.workspace, Source: h.source, Actor: "test",
		Stream: bytes.NewReader(h.file(s)), OverrideDeletionThreshold: override,
	})
	h.clock = h.clock.Add(time.Hour)
	return result, err
}

func (h *harness) mustUpload(s scan) ingest.Result {
	h.t.Helper()
	result, err := h.upload(s, false)
	if err != nil {
		h.t.Fatalf("upload: %v", err)
	}
	return result
}

func (h *harness) stored(recordType record.Type, key string) (string, int32) {
	h.t.Helper()
	var presence string
	var version int32
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		source, err := q.GetSourceByName(context.Background(), h.source)
		if err != nil {
			return err
		}
		row, err := q.GetRecord(context.Background(), db.GetRecordParams{
			SourceID: source.ID, RecordType: string(recordType), Key: key,
		})
		presence, version = row.Presence, row.Version
		return err
	})
	if err != nil {
		return "missing", 0
	}
	return presence, version
}

func (h *harness) events(run uuid.UUID) []string {
	h.t.Helper()
	var events []string
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		rows, err := q.ListRunEvents(context.Background(), run)
		for _, row := range rows {
			event := row.Event + " " + row.Key
			if len(row.ChangedFields) > 0 {
				event += " " + strings.Join(row.ChangedFields, ",")
			}
			events = append(events, event)
		}
		return err
	})
	if err != nil {
		h.t.Fatalf("list events: %v", err)
	}
	return events
}

func (h *harness) runState(run uuid.UUID) string {
	h.t.Helper()
	var state string
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		row, err := q.GetRun(context.Background(), run)
		state = row.State
		return err
	})
	if err != nil {
		h.t.Fatalf("get run: %v", err)
	}
	return state
}

func unitResult(result ingest.Result, unit record.Unit) ingest.UnitResult {
	for _, u := range result.Coverage {
		if u.Unit == unit {
			return u
		}
	}
	return ingest.UnitResult{}
}

func TestFirstUploadIsABaseline(t *testing.T) {
	h := newHarness(t)
	result := h.mustUpload(scan{
		records:  append(apps(3), usage(0, h.clock)),
		coverage: complete(),
	})
	if result.Outcome != record.OutcomeComplete || result.Records != 4 {
		t.Errorf("result = %+v", result)
	}
	if got := h.events(result.Run); len(got) != 0 {
		t.Errorf("a first scan produced events %v; its records are a baseline", got)
	}
	presence, version := h.stored(record.TypeIdentity, "fake:1")
	if presence != "present" || version != 1 {
		t.Errorf("fake:1 = %s v%d", presence, version)
	}
	if state := h.runState(result.Run); state != string(record.OutcomeComplete) {
		t.Errorf("run state = %q", state)
	}
}

func TestUnchangedRecordsProduceNothing(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(3), coverage: complete()})
	second := h.mustUpload(scan{records: apps(3), coverage: complete()})
	if got := h.events(second.Run); len(got) != 0 {
		t.Errorf("an identical scan produced events %v", got)
	}
	if _, version := h.stored(record.TypeIdentity, "fake:2"); version != 1 {
		t.Errorf("an unchanged record has version %d, want 1", version)
	}
}

func TestChangesAppearancesAndAbsences(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(3), coverage: complete()})
	changed := []record.Line{app(0, "renamed"), app(1, "app-1"), app(3, "app-3")}
	second := h.mustUpload(scan{records: changed, coverage: complete()})

	want := []string{"absent fake:2", "appeared fake:3", "changed fake:0 display_name"}
	got := h.events(second.Run)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
	presence, version := h.stored(record.TypeIdentity, "fake:0")
	if presence != "present" || version != 2 {
		t.Errorf("renamed record = %s v%d, want present v2", presence, version)
	}
	if presence, _ := h.stored(record.TypeIdentity, "fake:2"); presence != "absent" {
		t.Errorf("missing record = %s, want absent (never deleted)", presence)
	}

	third := h.mustUpload(scan{records: apps(4), coverage: complete()})
	if got := h.events(third.Run); !slices.Contains(got, "reappeared fake:2") {
		t.Errorf("events = %v, want fake:2 to reappear", got)
	}
}

// A unit that was not read completely must not mark any record absent.
func TestIncompleteUnitsNeverMarkAbsence(t *testing.T) {
	statuses := []record.Status{record.StatusPartial, record.StatusFailed, record.StatusSkipped}
	for _, status := range statuses {
		t.Run(string(status), func(t *testing.T) {
			h := newHarness(t)
			h.mustUpload(scan{records: apps(3), coverage: complete()})
			coverage := complete()
			coverage[unitApps] = status
			result := h.mustUpload(scan{records: apps(1), coverage: coverage})
			if presence, _ := h.stored(record.TypeIdentity, "fake:2"); presence != "present" {
				t.Errorf("a %s unit marked a record %s", status, presence)
			}
			apps := unitResult(result, unitApps).Reconciliation
			if apps != ingest.ReconciliationUnitIncomplete {
				t.Errorf("apps reconciliation = %q", apps)
			}
			activity := unitResult(result, unitActivity).Reconciliation
			if activity != ingest.ReconciliationApplied {
				t.Errorf("activity reconciliation = %q, want applied", activity)
			}
		})
	}
}

func TestDeletionThreshold(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(40), coverage: complete()})

	// Marking all 40 records absent is over the deletion threshold, so they are
	// held.
	held := h.mustUpload(scan{coverage: complete()})
	if got := unitResult(held, unitApps); got.Reconciliation != ingest.ReconciliationHeldByThreshold ||
		got.Absent != 40 {
		t.Errorf("apps = %+v, want held with 40 records", got)
	}
	if presence, _ := h.stored(record.TypeIdentity, "fake:7"); presence != "present" {
		t.Errorf("the threshold let a record become %s", presence)
	}

	applied, err := h.upload(scan{coverage: complete()}, true)
	if err != nil {
		t.Fatalf("upload with override: %v", err)
	}
	if got := unitResult(applied, unitApps).Reconciliation; got != ingest.ReconciliationApplied {
		t.Errorf("reconciliation with override = %q", got)
	}
	if presence, _ := h.stored(record.TypeIdentity, "fake:7"); presence != "absent" {
		t.Errorf("after the override, fake:7 is %s", presence)
	}
}

// A unit that would lose every record is held whatever its size. A small unit can
// still lose most of them.
func TestThresholdHoldsAnEmptiedUnitOfAnySize(t *testing.T) {
	tests := []struct {
		name   string
		before int
		after  int
		want   string
	}{
		{"one record emptied", 1, 0, ingest.ReconciliationHeldByThreshold},
		{"ten records emptied", 10, 0, ingest.ReconciliationHeldByThreshold},
		{"ten of eleven missing, below the minimum", 11, 1, ingest.ReconciliationApplied},
		{"twenty of forty missing", 40, 20, ingest.ReconciliationHeldByThreshold},
		{"ten of forty missing", 40, 30, ingest.ReconciliationApplied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.mustUpload(scan{records: apps(tt.before), coverage: complete()})
			result := h.mustUpload(scan{records: apps(tt.after), coverage: complete()})
			got := unitResult(result, unitApps)
			if got.Reconciliation != tt.want || got.Absent != tt.before-tt.after {
				t.Errorf("apps = %+v, want %s with %d absent", got, tt.want, tt.before-tt.after)
			}
		})
	}
}

// A source with no records has nothing to lose.
func TestGuardLetsAnEmptyUnitStayEmpty(t *testing.T) {
	h := newHarness(t)
	result := h.mustUpload(scan{coverage: complete()})
	if got := unitResult(result, unitApps).Reconciliation; got != ingest.ReconciliationApplied {
		t.Errorf("reconciliation = %q, want applied", got)
	}
}

// fanoutScan requests the given units and asserts the given instances, besides
// the usual units.
func fanoutScan(scope []record.Unit, instances ...record.Assertion) scan {
	discovered := record.Assertion{Unit: "subscriptions/tenant", Status: record.StatusComplete}
	return scan{
		records: apps(1), coverage: complete(),
		scope: append([]record.Unit{unitApps, unitActivity}, scope...),
		extra: append([]record.Assertion{discovered}, instances...),
	}
}

func TestFanoutInstancesAreAccepted(t *testing.T) {
	h := newHarness(t)
	result := h.mustUpload(fanoutScan([]record.Unit{"secrets/*", "subscriptions/tenant"},
		record.Assertion{Unit: "secrets/sub-a", Status: record.StatusComplete},
		record.Assertion{Unit: "secrets/sub-b", Status: record.StatusFailed, Reason: "test"},
	))
	if result.Problem != "" || result.Outcome == record.OutcomeFailed {
		t.Fatalf("result = %+v, want the fan-out run accepted", result)
	}
	if got := unitResult(result, "secrets/sub-a").Status; got != record.StatusComplete {
		t.Errorf("secrets/sub-a = %q, want complete", got)
	}
}

// An unlisted subscription is reported. Its records are kept.
func TestUnseenInstancesAreReported(t *testing.T) {
	h := newHarness(t)
	all := []record.Unit{"secrets/*", "subscriptions/tenant"}
	h.mustUpload(fanoutScan(all,
		record.Assertion{Unit: "secrets/sub-a", Status: record.StatusComplete},
		record.Assertion{Unit: "secrets/sub-b", Status: record.StatusComplete},
	))
	result := h.mustUpload(fanoutScan(all,
		record.Assertion{Unit: "secrets/sub-a", Status: record.StatusComplete},
	))
	if !slices.Equal(result.Unseen, []record.Unit{"secrets/sub-b"}) {
		t.Errorf("unseen = %v, want secrets/sub-b", result.Unseen)
	}
}

// If the subscription list is incomplete, a missing subscription means nothing.
func TestUnseenNeedsACompleteDiscovery(t *testing.T) {
	h := newHarness(t)
	all := []record.Unit{"secrets/*", "subscriptions/tenant"}
	h.mustUpload(fanoutScan(all,
		record.Assertion{Unit: "secrets/sub-a", Status: record.StatusComplete},
	))
	s := fanoutScan(all)
	s.extra[0] = record.Assertion{
		Unit: "subscriptions/tenant", Status: record.StatusFailed, Reason: "test",
	}
	if result := h.mustUpload(s); len(result.Unseen) != 0 {
		t.Errorf("unseen = %v, want none after an incomplete discovery", result.Unseen)
	}
}

func TestFanoutStreamsAreChecked(t *testing.T) {
	tests := map[string]scan{
		"instance of a kind not requested": fanoutScan([]record.Unit{"subscriptions/tenant"},
			record.Assertion{Unit: "secrets/sub-a", Status: record.StatusComplete}),
		"instance of a kind that does not fan out": fanoutScan(
			[]record.Unit{"secrets/*", "subscriptions/tenant"},
			record.Assertion{Unit: "activity/sub-a", Status: record.StatusComplete}),
	}
	for name, s := range tests {
		t.Run(name, func(t *testing.T) {
			result := newHarness(t).mustUpload(s)
			if result.Outcome != record.OutcomeFailed || result.Problem == "" {
				t.Errorf("result = %+v, want a failed run with a problem", result)
			}
		})
	}
}

// Bad coverage is refused as soon as its line is read, so that each record does
// not have to search the earlier lines. In each file, a later record would also
// be refused, and there is no trailer. The error must still name the coverage.
func TestBadCoverageIsRefusedWhenItArrives(t *testing.T) {
	late := []record.Line{app(9, "late")}
	tests := map[string]struct {
		scan scan
		want string
	}{
		"asserted twice": {scan{
			coverage: complete(), noTrailer: true, late: late,
			extra: []record.Assertion{{Unit: unitApps, Status: record.StatusFailed, Reason: "test"}},
		}, "more than once"},
		"not requested": {scan{
			coverage: complete(), noTrailer: true, late: late, scope: []record.Unit{unitApps},
		}, "its header did not request"},
		"not declared": {scan{
			coverage: complete(), noTrailer: true, late: late,
			extra: []record.Assertion{{Unit: "robots/tenant", Status: record.StatusComplete}},
		}, "does not declare"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			result := h.mustUpload(tt.scan)
			if result.Outcome != record.OutcomeFailed || !strings.Contains(result.Problem, tt.want) {
				t.Errorf("result = %+v, want a failed run: %s", result, tt.want)
			}
		})
	}
}

// A stream that fails verification must not change any record, including records
// that came before the problem.
func TestBrokenStreamsChangeNothing(t *testing.T) {
	changed := []record.Line{app(0, "renamed"), app(7, "new")}
	tests := []struct {
		name string
		scan scan
	}{
		{"no trailer", scan{records: changed, coverage: complete(), noTrailer: true}},
		{"trailer count mismatch", scan{records: changed, coverage: complete(), wrongCount: true}},
		{"trailer warning count mismatch", scan{
			records: changed, coverage: complete(), warnings: 1, wrongWarnings: true,
		}},
		{"unit asserted twice", scan{
			records: changed, coverage: complete(), rawTrailer: true,
			extra: []record.Assertion{{Unit: unitApps, Status: record.StatusFailed, Reason: "test"}},
		}},
		{"unit asserted but not requested", scan{
			records: changed, coverage: complete(), scope: []record.Unit{unitApps},
		}},
		{"requested unit not asserted", scan{
			records: changed, coverage: map[record.Unit]record.Status{unitActivity: record.StatusComplete},
		}},
		{"refused record after valid ones", scan{
			records: changed, late: []record.Line{app(9, "late")}, coverage: complete(),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.mustUpload(scan{records: apps(3), coverage: complete()})
			result := h.mustUpload(tt.scan)
			if result.Outcome != record.OutcomeFailed || result.Problem == "" {
				t.Errorf("result = %+v, want a failed run with a problem", result)
			}
			if presence, version := h.stored(record.TypeIdentity, "fake:0"); presence != "present" ||
				version != 1 {
				t.Errorf("fake:0 is %s at version %d, want present at version 1", presence, version)
			}
			if presence, _ := h.stored(record.TypeIdentity, "fake:2"); presence != "present" {
				t.Errorf("a failed run marked a record %s", presence)
			}
			if presence, _ := h.stored(record.TypeIdentity, "fake:7"); presence != "missing" {
				t.Errorf("a record from the failed stream was stored as %s", presence)
			}
			if state := h.runState(result.Run); state != string(record.OutcomeFailed) {
				t.Errorf("run state = %q", state)
			}
		})
	}
}

// cancelAtEOF cancels the context when the stream has been read, like a client
// that disconnects after sending.
type cancelAtEOF struct {
	reader io.Reader
	cancel context.CancelFunc
}

func (c cancelAtEOF) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	if errors.Is(err, io.EOF) {
		c.cancel()
	}
	return n, err
}

// A cancelled upload must still finish its run. Otherwise the source refuses
// every later upload.
func TestCancelledUploadStillEndsItsRun(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(3), coverage: complete()})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result, err := h.service.Upload(ctx, ingest.Upload{
		Workspace: h.workspace, Source: h.source, Actor: "test",
		Stream: cancelAtEOF{reader: bytes.NewReader(h.file(scan{
			records: apps(3), coverage: complete(),
		})), cancel: cancel},
	})
	h.clock = h.clock.Add(time.Hour)
	if result.Run == uuid.Nil {
		t.Fatalf("the upload created no run: %v", err)
	}
	if state := h.runState(result.Run); state == "running" {
		t.Fatalf("the cancelled upload left its run running (error %v)", err)
	}
	h.mustUpload(scan{records: apps(3), coverage: complete()})
}

func TestOutcomeIsRecomputed(t *testing.T) {
	h := newHarness(t)
	coverage := complete()
	coverage[unitApps] = record.StatusFailed
	// The trailer says complete, but a required unit failed.
	result := h.mustUpload(scan{records: apps(1), coverage: coverage})
	if result.Outcome != record.OutcomePartial {
		t.Errorf("outcome = %q, want partial from the assertions", result.Outcome)
	}
	warned := h.mustUpload(scan{records: apps(1), coverage: complete(), warnings: 2})
	if warned.Outcome != record.OutcomeCompleteWithWarnings {
		t.Errorf("outcome = %q, want complete_with_warnings", warned.Outcome)
	}
}

func TestUsageIsNotVersioned(t *testing.T) {
	h := newHarness(t)
	first := h.clock
	h.mustUpload(scan{records: []record.Line{usage(1, first)}, coverage: complete()})
	later := []record.Line{usage(1, first.Add(time.Hour))}
	result := h.mustUpload(scan{records: later, coverage: complete()})
	if _, version := h.stored(record.TypeUsage, "fake:1"); version != 2 {
		t.Errorf("usage version = %d, want the latest value stored as version 2", version)
	}
	if got := h.events(result.Run); len(got) != 0 {
		t.Errorf("usage produced events %v", got)
	}
}

func TestLargeUploadsSpanBatches(t *testing.T) {
	h := newHarness(t)
	result := h.mustUpload(scan{records: apps(2500), coverage: complete()})
	if result.Records != 2500 || result.Outcome != record.OutcomeComplete {
		t.Fatalf("result = %+v", result)
	}
	for _, key := range []string{"fake:0", "fake:1500", "fake:2499"} {
		if presence, _ := h.stored(record.TypeIdentity, key); presence != "present" {
			t.Errorf("%s = %s; a batch was skipped", key, presence)
		}
	}
}

// A batch is limited by size too, so that large records do not use too much
// memory. Text such as "<" is one byte in the file but six once encoded.
func TestLongRecordsAreStoredInSmallerBatches(t *testing.T) {
	tests := []struct {
		name string
		file func(h *harness) []byte
		want []int32
	}{
		{"long lines", func(h *harness) []byte {
			var records []record.Line
			for i := range 5 {
				records = append(records, app(i, strings.Repeat("a", 6<<20)))
			}
			return h.file(scan{records: records, coverage: complete()})
		}, []int32{2, 2, 1}},
		{"long content", func(h *harness) []byte {
			return h.withTags(3, textList(500, "<", 4000))
		}, []int32{1, 1, 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			result, err := h.service.Upload(context.Background(), ingest.Upload{
				Workspace: h.workspace, Source: h.source, Actor: "test",
				Stream: bytes.NewReader(tt.file(h)),
			})
			if err != nil || result.Outcome != record.OutcomeComplete {
				t.Fatalf("result = %+v, error = %v, want a complete run", result, err)
			}
			if got := h.batchRecordCounts(result.Run); !slices.Equal(got, tt.want) {
				t.Errorf("batches hold %v records, want %v", got, tt.want)
			}
		})
	}
}

func (h *harness) batchRecordCounts(run uuid.UUID) []int32 {
	h.t.Helper()
	var counts []int32
	h.exec(func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT b.record_count FROM ingestion_batches b
			JOIN job_attempts a ON a.id = b.attempt_id
			WHERE a.run_id = $1 ORDER BY b.sequence`, run)
		if err != nil {
			return err
		}
		counts, err = pgx.CollectRows(rows, pgx.RowTo[int32])
		return err
	})
	return counts
}

func TestUploadsAreRefusedBeforeWriting(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(1), coverage: complete()})
	tests := []struct {
		name    string
		data    func() []byte
		wantErr string
	}{
		{"another tenant", func() []byte {
			return h.file(scan{tenant: "tenant-2", coverage: complete()})
		}, `has tenant_id "tenant-1"`},
		{"older than the latest run", func() []byte {
			return h.file(scan{started: h.clock.Add(-24 * time.Hour), coverage: complete()})
		}, "before the source's latest run finished"},
		{"empty file", func() []byte { return nil }, "the file is empty"},
		{"no header", func() []byte {
			return bytes.SplitN(h.file(scan{records: apps(1), coverage: complete()}), []byte("\n"), 2)[1]
		}, "starts with its header"},
		{"unknown connector", func() []byte {
			return bytes.Replace(h.file(scan{coverage: complete()}), []byte(`"id":"fake"`),
				[]byte(`"id":"github"`), 1)
		}, `"github" is experimental and not in this build`},
		{"connector that does not exist", func() []byte {
			return bytes.Replace(h.file(scan{coverage: complete()}), []byte(`"id":"fake"`),
				[]byte(`"id":"robot"`), 1)
		}, `connector "robot", which this control plane does not have`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := h.service.Upload(context.Background(), ingest.Upload{
				Workspace: h.workspace, Source: h.source, Actor: "test",
				Stream: bytes.NewReader(tt.data()),
			})
			if !errors.Is(err, ingest.ErrRefused) || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want a refusal containing %q", err, tt.wantErr)
			}
		})
	}
}

// A list setting matches if it has the same items, in any order and with any
// spacing. Other settings must match exactly.
func TestListSettingsCompareAsSets(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{regions: "eu-west-1,us-east-1", records: apps(1), coverage: complete()})
	h.mustUpload(scan{regions: " us-east-1, eu-west-1 ", records: apps(1), coverage: complete()})
	h.mustUpload(scan{regions: "US-EAST-1,eu-west-1", records: apps(1), coverage: complete()})

	for name, tt := range map[string]struct {
		scan    scan
		wantErr string
	}{
		"an item missing and one added": {
			scan{regions: "eu-west-1, ap-south-1", coverage: complete()},
			"the file lacks us-east-1; the file adds ap-south-1",
		},
		"an item only added": {
			scan{regions: "eu-west-1,us-east-1,ap-south-1", coverage: complete()},
			`but the file was scanned from "eu-west-1,us-east-1,ap-south-1": the file adds ap-south-1`,
		},
		"a setting that is not a list, spaced": {
			scan{tenant: " tenant-1", regions: "eu-west-1,us-east-1", coverage: complete()},
			`has tenant_id "tenant-1", but the file was scanned from " tenant-1"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := h.upload(tt.scan, false)
			if !errors.Is(err, ingest.ErrRefused) || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want a refusal containing %q", err, tt.wantErr)
			}
		})
	}
}

// A scan limited to some regions is refused by a source that reads all regions.
func TestSettingOnlyTheFileNamesMustMatch(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(1), coverage: complete()})
	_, err := h.upload(scan{regions: "eu-west-1", coverage: complete()}, false)
	added := err != nil && strings.Contains(err.Error(), "the file adds eu-west-1")
	if !errors.Is(err, ingest.ErrRefused) || !added {
		t.Errorf("error = %v, want a refusal naming the added region", err)
	}
}

// A setting with a default matches whether the source or the scan leaves it out.
func TestDefaultSettingsMatchWhenLeftOut(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(1), coverage: complete()})
	h.mustUpload(scan{apiURL: "https://api.example.test", records: apps(1), coverage: complete()})
	_, err := h.upload(scan{apiURL: "https://other.example.test", coverage: complete()}, false)
	if !errors.Is(err, ingest.ErrRefused) || !strings.Contains(err.Error(), "api_url") {
		t.Errorf("error = %v, want a refusal naming api_url", err)
	}
}

// The same list in another order is the same system.
func TestOneSourcePerSystemWithReorderedLists(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{regions: "eu-west-1,us-east-1", records: apps(1), coverage: complete()})
	h.source = "same-source-other-name"
	_, err := h.upload(scan{regions: "us-east-1, eu-west-1", coverage: complete()}, false)
	if !errors.Is(err, ingest.ErrRefused) || !strings.Contains(err.Error(), "already covers") {
		t.Errorf("error = %v, want a refusal naming the existing source", err)
	}
}

func TestChangedFieldsNameNestedEntries(t *testing.T) {
	h := newHarness(t)
	withAttr := func(value string) record.Line {
		identity := app(0, "app-0").(record.Identity)
		identity.Attributes = map[string]any{"audience": value, "stable": "same"}
		return identity
	}
	h.mustUpload(scan{records: []record.Line{withAttr("single")}, coverage: complete()})
	result := h.mustUpload(scan{records: []record.Line{withAttr("multi")}, coverage: complete()})
	want := []string{"changed fake:0 attributes.audience"}
	if got := h.events(result.Run); !slices.Equal(got, want) {
		t.Errorf("events = %v", got)
	}
}

// A connector can send the same key twice. The first copy wins and no change is
// recorded.
func TestARepeatedKeyIsStoredOnce(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(1), coverage: complete()})
	result := h.mustUpload(scan{
		records:  []record.Line{app(0, "first"), app(0, "second")},
		coverage: complete(),
	})
	if _, version := h.stored(record.TypeIdentity, "fake:0"); version != 2 {
		t.Errorf("version = %d, want 2: one change for the run, not two", version)
	}
	if got := h.events(result.Run); !slices.Equal(got, []string{"changed fake:0 display_name"}) {
		t.Errorf("events = %v, want a single change", got)
	}
}

// Two scans can be imported later. The second is accepted because it started
// after the first one finished, although before the first was imported.
func TestScansTakenBeforeImportingAreAccepted(t *testing.T) {
	h := newHarness(t)
	first, second := h.clock, h.clock.Add(2*time.Minute)
	fileA := h.file(scan{records: apps(1), coverage: complete(), started: first})
	fileB := h.file(scan{records: apps(2), coverage: complete(), started: second})
	h.clock = h.clock.Add(time.Hour)
	for _, data := range [][]byte{fileA, fileB} {
		_, err := h.service.Upload(context.Background(), ingest.Upload{
			Workspace: h.workspace, Source: h.source, Actor: "test",
			Stream: bytes.NewReader(data),
		})
		if err != nil {
			t.Fatalf("upload: %v", err)
		}
	}
	if presence, _ := h.stored(record.TypeIdentity, "fake:1"); presence != "present" {
		t.Errorf("the second scan was not stored")
	}
}

func TestOneSourcePerSystem(t *testing.T) {
	h := newHarness(t)
	h.mustUpload(scan{records: apps(1), coverage: complete()})
	h.source = "same-tenant-other-name"
	_, err := h.upload(scan{records: apps(1), coverage: complete()}, false)
	named := err != nil && strings.Contains(err.Error(), `"tenant-one" already covers`)
	if !errors.Is(err, ingest.ErrRefused) || !named {
		t.Errorf("error = %v, want a refusal naming the existing source", err)
	}
}

func fanoutEntry(unit record.Unit, key string) record.SecretEntry {
	return record.SecretEntry{
		Class: record.ClassSecret,
		Type:  record.TypeSecretEntry, Key: key, Unit: unit, Kind: "fake.secret",
		Store:       record.Ref{Key: "fake:store", RefKind: record.RefResource},
		DisplayName: "entry", Expiry: record.ExpiryNone, State: record.CredentialActive,
	}
}

func TestRecordsInFanoutInstancesAreStored(t *testing.T) {
	h := newHarness(t)
	s := fanoutScan([]record.Unit{"secrets/*", "subscriptions/tenant"},
		record.Assertion{Unit: "secrets/sub-a", Status: record.StatusComplete})
	s.records = append(s.records, fanoutEntry("secrets/sub-a", "fake:entry-a"))
	if result := h.mustUpload(s); result.Outcome == record.OutcomeFailed {
		t.Fatalf("result = %+v, want the entry accepted", result)
	}
	if presence, _ := h.stored(record.TypeSecretEntry, "fake:entry-a"); presence != "present" {
		t.Errorf("entry in secrets/sub-a is %s, want present", presence)
	}
}

// Uploaded records get the same checks as records from a live scan.
func TestUndeclaredRecordsAreRefused(t *testing.T) {
	onlySubA := []record.Unit{"secrets/sub-a", "subscriptions/tenant"}
	subA := record.Assertion{Unit: "secrets/sub-a", Status: record.StatusComplete}
	foreignNamespace := app(9, "foreign").(record.Identity)
	foreignNamespace.Key = "other:9"
	foreignKind := app(9, "foreign kind").(record.Identity)
	foreignKind.Kind = "fake.robot"
	undeclaredAttribute := app(9, "undeclared attribute").(record.Identity)
	undeclaredAttribute.Attributes = map[string]any{"colour": "red"}
	wrongAttribute := app(9, "wrong attribute").(record.Identity)
	wrongAttribute.Attributes = map[string]any{"tags": "one"}
	undeclaredRel := record.Relationship{
		Type: record.TypeRelationship, Key: "fake:grant-9", Unit: unitApps, Rel: record.RelHasPermission,
		From: record.Ref{Key: "fake:9"}, To: record.Ref{Key: "fake:1", RefKind: record.RefIdentity},
	}
	undeclaredUnit := app(9, "undeclared unit").(record.Identity)
	undeclaredUnit.Unit = "robots/tenant"
	wrongType := fanoutEntry(unitApps, "fake:9")
	tests := map[string]struct {
		scan      scan
		key, want string
	}{
		"instance not requested": {
			withRecords(fanoutScan(onlySubA, subA), fanoutEntry("secrets/sub-z", "fake:9")),
			"fake:9", "not in the header's scope",
		},
		"unit not declared": {oneRecord(undeclaredUnit), "fake:9", "not declared by connector"},
		"type the unit does not produce": {
			oneRecord(wrongType), "fake:9", "does not declare secret_entry records",
		},
		"namespace not declared":     {oneRecord(foreignNamespace), "other:9", "namespace \"other\""},
		"identity kind not declared": {oneRecord(foreignKind), "fake:9", "kind \"fake.robot\""},
		"attribute not declared": {
			oneRecord(undeclaredAttribute), "fake:9", "\"colour\" is not declared",
		},
		"attribute of the wrong type": {oneRecord(wrongAttribute), "fake:9", "want strings"},
		"relationship type not declared": {
			oneRecord(undeclaredRel), "fake:grant-9", "does not declare has_permission relationships",
		},
		"record after its coverage": {
			scan{late: []record.Line{app(9, "late")}, coverage: complete()},
			"fake:9", "already asserted",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			result := h.mustUpload(tt.scan)
			problem := result.Problem
			if result.Outcome != record.OutcomeFailed || !strings.Contains(problem, tt.key) ||
				!strings.Contains(problem, tt.want) {
				t.Errorf("result = %+v, want a failed run naming %s: %s", result, tt.key, tt.want)
			}
			for _, recordType := range []record.Type{record.TypeIdentity, record.TypeSecretEntry} {
				if presence, _ := h.stored(recordType, tt.key); presence != "missing" {
					t.Errorf("the refused %s %s was stored as %s", recordType, tt.key, presence)
				}
			}
		})
	}
}

func oneRecord(line record.Line) scan {
	return scan{records: []record.Line{line}, coverage: complete()}
}

func withRecords(s scan, records ...record.Line) scan {
	s.records = append(s.records, records...)
	return s
}

// A header may say that its source is null. A source created from it has empty
// settings, and the settings column accepts only an object.
func TestANullSourceInTheHeaderCreatesASourceWithoutSettings(t *testing.T) {
	h := newHarness(t)
	data := bytes.Replace(h.file(scan{records: apps(1), coverage: complete()}),
		[]byte(`"source":{"tenant_id":"tenant-1"}`), []byte(`"source":null`), 1)
	result, err := h.service.Upload(context.Background(), ingest.Upload{
		Workspace: h.workspace, Source: h.source, Actor: "test", Stream: bytes.NewReader(data),
	})
	if err != nil || result.Outcome != record.OutcomeComplete {
		t.Fatalf("upload = %+v, %v; want a complete run", result, err)
	}
	var config []byte
	err = h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		source, err := q.GetSourceByName(context.Background(), h.source)
		config = source.Config
		return err
	})
	if err != nil || string(config) != "{}" {
		t.Errorf("settings = %s, %v; want {}", config, err)
	}
}
