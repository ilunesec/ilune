package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAPI answers the calls the tool makes, as the control plane would.
type fakeAPI struct {
	mu        sync.Mutex
	sources   []source
	scannable bool
	// runState and reconciliation are what each upload's run reports.
	runState       string
	reconciliation string
	scheduleOff    bool
	uploads        []int
	scans          int
	cancelled      int
	// scanners is how many requests each scan request opens. Cancelling one closes them all.
	scanners int
	open     int
	gets     map[string]int
	failPath string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test-token" {
		http.Error(w, `{"title":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")
	if path == f.failPath {
		http.Error(w, `{"title":"Bad Request","detail":"no such filter"}`, http.StatusBadRequest)
		return
	}
	switch {
	case r.Method == http.MethodGet:
		f.get(w, path)
	case path == "/sources":
		f.sources = append(f.sources, source{ID: "src-1", Name: "loadtest-entra"})
		writeJSON(w, f.sources[len(f.sources)-1])
	case strings.HasSuffix(path, "/schedule"):
		f.scheduleOff = r.Method == http.MethodPut
	case strings.HasSuffix(path, "/uploads"):
		f.upload(w, r)
	case strings.HasSuffix(path, "/scans"):
		f.scans++
		f.open = max(f.scanners, 1)
		opened := make([]scanRequest, f.open)
		for i := range opened {
			opened[i] = scanRequest{ID: fmt.Sprintf("req-%d", i)}
		}
		writeJSON(w, opened)
	case strings.HasSuffix(path, "/cancel"):
		if f.open == 0 {
			http.Error(w, `{"title":"Conflict"}`, http.StatusConflict)
			return
		}
		f.open = 0
		f.cancelled++
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeAPI) get(w http.ResponseWriter, path string) {
	if f.gets == nil {
		f.gets = map[string]int{}
	}
	f.gets[path]++
	switch path {
	case "/sources":
		writeJSON(w, f.sources)
	case "/scanners":
		scanners := []map[string]any{{"sources": []map[string]string{{"id": "other"}}}}
		if f.scannable {
			scanners = append(scanners, map[string]any{"sources": []map[string]string{{"id": "src-1"}}})
		}
		writeJSON(w, scanners)
	case "/identities":
		writeJSON(w, map[string]any{"identities": []any{}, "next_after": "cursor"})
	default:
		writeJSON(w, map[string]any{})
	}
}

func (f *fakeAPI) upload(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Content-Type") != "application/x-ndjson" {
		http.Error(w, `{"title":"Unsupported Media Type"}`, http.StatusUnsupportedMediaType)
		return
	}
	lines := 0
	scanner := bufio.NewScanner(r.Body)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		lines++
	}
	f.uploads = append(f.uploads, lines)
	state, reconciliation := "complete", "applied"
	if f.runState != "" {
		state = f.runState
	}
	if f.reconciliation != "" {
		reconciliation = f.reconciliation
	}
	writeJSON(w, map[string]any{"id": "run", "state": state, "coverage": []map[string]any{
		{"unit": "applications/tenant", "reconciliation": reconciliation},
	}})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func startFake(t *testing.T, f *fakeAPI) string {
	t.Helper()
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	t.Setenv("ILUNE_TOKEN", "test-token")
	t.Setenv("ILUNE_TOKEN_FILE", "")
	return server.URL
}

func smallRun(url string, extra ...string) []string {
	args := []string{
		"-server", url, "-identities", "100", "-records", "500", "-calls", "2", "-warmup", "1",
	}
	return append(args, extra...)
}

func TestRunUploadsBothScansAndTimesEveryQuery(t *testing.T) {
	f := &fakeAPI{scannable: true}
	url := startFake(t, f)
	var out bytes.Buffer
	args := append([]string{"run"}, smallRun(url, "-dir", t.TempDir())...)
	if err := run(context.Background(), args, &out); err != nil {
		t.Fatalf("run: %v\n%s", err, out.String())
	}
	// Each upload is the header, the records, a coverage line per unit and the trailer.
	if len(f.uploads) != 2 || f.uploads[0] != 100+500+len(units)+2 {
		t.Fatalf("uploads = %v, want 2 with %d lines first", f.uploads, 600+len(units)+2)
	}
	for _, q := range queries("src-1", today()) {
		path, _, _ := strings.Cut(q.path, "?")
		if f.gets[path] == 0 {
			t.Errorf("%s was never called", q.path)
		}
	}
	if !f.scheduleOff {
		t.Error("the source's schedule was left on")
	}
	if f.scans != 2 || f.cancelled != 2 {
		t.Errorf("scan requests = %d, cancelled = %d; want 2 of each", f.scans, f.cancelled)
	}
	for _, want := range []string{"### Scan 1", "### Scan 2", "After scan 2", "request a scan"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, out.String())
		}
	}
}

func TestScanRequestsOfSeveralScannersAreCancelledOnce(t *testing.T) {
	f := &fakeAPI{
		scannable: true, scanners: 2, sources: []source{{ID: "src-1", Name: "loadtest-entra"}},
	}
	url := startFake(t, f)
	args := []string{"measure", "-server", url, "-calls", "3", "-warmup", "0"}
	if err := run(context.Background(), args, &bytes.Buffer{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if f.scans != 3 || f.cancelled != 3 {
		t.Errorf("scan requests = %d, cancelled = %d; want 3 of each", f.scans, f.cancelled)
	}
}

func TestRunRefusesAFolderItCannotWriteBeforeCreatingTheSource(t *testing.T) {
	f := &fakeAPI{}
	url := startFake(t, f)
	missing := t.TempDir() + "/missing/folder"
	err := run(context.Background(), append([]string{"run"}, smallRun(url, "-dir", missing)...),
		&bytes.Buffer{})
	if err == nil || len(f.sources) != 0 {
		t.Fatalf("err = %v, sources = %v; want a refusal before any source", err, f.sources)
	}
}

func TestAnUnreadableFirstPageIsReportedAndTheRestTimed(t *testing.T) {
	f := &fakeAPI{
		sources: []source{{ID: "src-1", Name: "loadtest-entra"}}, failPath: "/identities",
	}
	url := startFake(t, f)
	var out bytes.Buffer
	args := []string{"measure", "-server", url, "-calls", "1", "-warmup", "0"}
	if err := run(context.Background(), args, &out); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(out.String(), "| identities, second page | 0 |") ||
		!strings.Contains(out.String(), "**no**: read the first page's cursor") ||
		f.gets["/people"] == 0 {
		t.Fatalf("want the cursor failure reported and the other queries timed:\n%s", out.String())
	}
}

func TestAFailureSpanningLinesStaysInItsRow(t *testing.T) {
	var out bytes.Buffer
	writeTimings(&out, "t", []timing{{name: "q", failure: "GET /q: 500:\n| a |\n## b"}})
	want := "| q | 0 | 0 ms | 0 ms | 0 ms | **no**: GET /q: 500: / a / ## b |\n"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("got:\n%s", out.String())
	}
}

func TestRunSkipsScanRequestsWithoutAScanner(t *testing.T) {
	f := &fakeAPI{}
	url := startFake(t, f)
	var out bytes.Buffer
	args := append([]string{"run"}, smallRun(url, "-dir", t.TempDir())...)
	if err := run(context.Background(), args, &out); err != nil {
		t.Fatalf("run: %v", err)
	}
	if f.scans != 0 || !strings.Contains(out.String(), "Scan requests not timed") {
		t.Errorf("scans = %d; report:\n%s", f.scans, out.String())
	}
}

func TestRunRefusesASourceThatExists(t *testing.T) {
	f := &fakeAPI{sources: []source{{ID: "src-1", Name: "loadtest-entra"}}}
	url := startFake(t, f)
	err := run(context.Background(), append([]string{"run"}, smallRun(url)...), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "exists already") || len(f.uploads) != 0 {
		t.Fatalf("err = %v, uploads = %v; want a refusal before any upload", err, f.uploads)
	}
}

func TestRunStopsAtAnUploadThatDidNotReconcile(t *testing.T) {
	for _, f := range []*fakeAPI{
		{runState: "failed"}, {reconciliation: "held_by_deletion_threshold"},
	} {
		url := startFake(t, f)
		args := append([]string{"run"}, smallRun(url, "-dir", t.TempDir())...)
		err := run(context.Background(), args, &bytes.Buffer{})
		if err == nil || len(f.uploads) != 1 || len(f.gets) > 1 {
			t.Errorf("%+v: err = %v after %d uploads and %d kinds of GET; want a stop after "+
				"the first upload, before any query", f, err, len(f.uploads), len(f.gets))
		}
	}
}

func TestRunChecksItsFlagsBeforeCreatingTheSource(t *testing.T) {
	for _, extra := range [][]string{
		{"-calls", "0"}, {"-warmup", "-1"}, {"-identities", "5"}, {"-seed", "4294967296"},
	} {
		f := &fakeAPI{}
		url := startFake(t, f)
		err := run(context.Background(), append([]string{"run"}, smallRun(url, extra...)...),
			&bytes.Buffer{})
		if err == nil || len(f.sources) != 0 {
			t.Errorf("%v: err = %v, sources = %v; want a refusal before any source", extra,
				err, f.sources)
		}
	}
}

func TestMeasureNeedsTheSource(t *testing.T) {
	url := startFake(t, &fakeAPI{})
	err := run(context.Background(), []string{"measure", "-server", url}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "there is no source") {
		t.Fatalf("err = %v, want no source", err)
	}
}

func TestMeasureReportsAFailedQueryAndGoesOn(t *testing.T) {
	f := &fakeAPI{
		sources: []source{{ID: "src-1", Name: "loadtest-entra"}}, failPath: "/findings",
	}
	url := startFake(t, f)
	var out bytes.Buffer
	args := []string{"measure", "-server", url, "-calls", "1", "-warmup", "0"}
	if err := run(context.Background(), args, &out); err != nil {
		t.Fatalf("run: %v", err)
	}
	report := out.String()
	if !strings.Contains(report, "| findings, open | 0 |") ||
		!strings.Contains(report, "**no**: GET /findings") ||
		!strings.Contains(report, "no such filter") || f.gets["/people"] == 0 {
		t.Fatalf("want the failure quoted and later queries timed:\n%s", report)
	}
}

func TestCommandsRefuseBadArguments(t *testing.T) {
	t.Setenv("ILUNE_TOKEN", "")
	t.Setenv("ILUNE_TOKEN_FILE", "")
	for name, args := range map[string][]string{
		"no command":       nil,
		"unknown command":  {"upload"},
		"generate no -out": {"generate"},
		"generate scan 3":  {"generate", "-scan", "3", "-out", "x"},
		"unknown flag":     {"run", "-nope"},
		"no token":         {"measure"},
	} {
		if err := run(context.Background(), args, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestClientRefusesAServerThatIsNotALocalOrHTTPSURL(t *testing.T) {
	t.Setenv("ILUNE_TOKEN", "test-token")
	t.Setenv("ILUNE_TOKEN_FILE", "")
	for _, server := range []string{"not a url", "http://ilune.example.com"} {
		if _, err := newClient(server); err == nil {
			t.Errorf("%s: accepted", server)
		}
	}
}

func TestPercentileIsNearestRank(t *testing.T) {
	var took []time.Duration
	for i := 1; i <= 40; i++ {
		took = append(took, time.Duration(i)*time.Millisecond)
	}
	got := summarise("q", took)
	want := timing{
		name: "q", calls: 40, p50: 20 * time.Millisecond, p95: 38 * time.Millisecond,
		max: 40 * time.Millisecond,
	}
	if got != want {
		t.Fatalf("got %+v", got)
	}
	if one := summarise("q", took[:1]); one.p95 != time.Millisecond {
		t.Fatalf("one call: got %+v", one)
	}
	if percentile(nil, 95) != 0 {
		t.Fatal("no calls: want 0")
	}
}

func TestTimingsMarkWhatMissesTheTarget(t *testing.T) {
	var out bytes.Buffer
	writeTimings(&out, "t", []timing{
		{name: "fast", calls: 40, p95: 999 * time.Millisecond},
		{name: "slow", calls: 5, p95: time.Second},
	})
	if !strings.Contains(out.String(), "| fast | 40 | 0 ms | 999 ms | 0 ms | yes |") ||
		!strings.Contains(out.String(), "| slow | 5 | 0 ms | 1000 ms | 0 ms | **no** |") {
		t.Fatalf("got:\n%s", out.String())
	}
}

func TestASlowQueryStopsAtItsBudget(t *testing.T) {
	f := &fakeAPI{}
	url := startFake(t, f)
	c, err := newClient(url)
	if err != nil {
		t.Fatal(err)
	}
	q := []query{{name: "q", path: "/findings"}}
	for budget, want := range map[time.Duration]int{0: minCalls, time.Hour: 12} {
		f.gets = nil
		got, err := measure(context.Background(), c, q, plan{calls: 12, warmup: 1, budget: budget})
		if err != nil {
			t.Fatal(err)
		}
		if got[0].calls != want || f.gets["/findings"] != want+1 {
			t.Errorf("budget %s: %d timed calls, %d made; want %d and one more", budget,
				got[0].calls, f.gets["/findings"], want)
		}
	}
}
