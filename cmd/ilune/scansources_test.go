package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// streams lists the files a scan wrote in dir.
func streams(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

var complete = map[record.Unit]record.Status{
	"apps/tenant": record.StatusComplete, "activity/tenant": record.StatusComplete,
}

func TestScanSelectsSources(t *testing.T) {
	config := fakeConfig(t, assertAll(complete), "a", "b", "c")
	tests := map[string]struct {
		args []string
		want []string
	}{
		"every source by default": {nil, []string{"a.ndjson", "b.ndjson", "c.ndjson"}},
		"all":                     {[]string{"-s", "all"}, []string{"a.ndjson", "b.ndjson", "c.ndjson"}},
		"one":                     {[]string{"--source", "b"}, []string{"b.ndjson"}},
		"comma list":              {[]string{"-s", "c,a"}, []string{"a.ndjson", "c.ndjson"}},
		"repeated, with a duplicate": {
			[]string{"-s", "a", "-s", "c", "-s", "a"}, []string{"a.ndjson", "c.ndjson"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			args := append([]string{"scan", "-c", config, "-o", dir}, tt.args...)
			code, stdout, stderr := runCommand(t, context.Background(), args...)
			if code != cli.ExitOK || stdout != "" {
				t.Fatalf("exit code %d, stdout %q, stderr %s", code, stdout, stderr)
			}
			if got := streams(t, dir); !slices.Equal(got, tt.want) {
				t.Errorf("files = %v, want %v", got, tt.want)
			}
		})
	}
}

// One source failing does not stop the others. The exit code is the worst result, and the summary
// names the source that caused it.
func TestOneFailingSourceDoesNotStopTheOthers(t *testing.T) {
	config := fakeConfig(t, assertAll(complete), "a", "bad", "c")
	dir := t.TempDir()
	code, _, stderr := runCommand(t, context.Background(), "scan", "-c", config, "-o", dir)
	if code != cli.ExitFailed {
		t.Errorf("exit code = %d, want %d\nstderr: %s", code, cli.ExitFailed, stderr)
	}
	if got := streams(t, dir); !slices.Equal(got, []string{"a.ndjson", "bad.ndjson", "c.ndjson"}) {
		t.Errorf("files = %v, want every source's stream, the failed one's included", got)
	}
	if !strings.Contains(stderr, "ilune scan: 3 sources scanned; exit 1 from bad\n") {
		t.Errorf("stderr does not name the failed source:\n%s", stderr)
	}
	if !strings.Contains(stderr, "a: Outcome: complete") {
		t.Errorf("stderr lacks a's own summary:\n%s", stderr)
	}
}

func TestWorstExitCode(t *testing.T) {
	for _, tt := range []struct {
		codes []int
		want  int
	}{
		{[]int{cli.ExitOK, cli.ExitOK}, cli.ExitOK},
		{[]int{cli.ExitOK, cli.ExitPartial}, cli.ExitPartial},
		{[]int{cli.ExitPartial, cli.ExitFailed}, cli.ExitFailed},
		{[]int{cli.ExitFailed, cli.ExitUsage}, cli.ExitUsage},
		{[]int{cli.ExitUsage, cli.ExitCancelled, cli.ExitOK}, cli.ExitCancelled},
	} {
		results := make([]sourceResult, 0, len(tt.codes))
		for i, code := range tt.codes {
			results = append(results, sourceResult{key: string(rune('a' + i)), code: code})
		}
		var stderr strings.Builder
		if got := summarise(&stderr, "ilune scan: test", results); got != tt.want {
			t.Errorf("summarise(%v) = %d, want %d", tt.codes, got, tt.want)
		}
	}
}

// At most scanConcurrency sources are read at once, and more than one is.
func TestScanReadsAtMostFourSourcesAtOnce(t *testing.T) {
	var running, most atomic.Int32
	config := fakeConfig(t, func(ctx context.Context, emit sdk.Emitter) error {
		now := running.Add(1)
		for {
			seen := most.Load()
			if now <= seen || most.CompareAndSwap(seen, now) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		running.Add(-1)
		return assertAll(complete)(ctx, emit)
	}, "a", "b", "c", "d", "e", "f")
	code, _, stderr := runCommand(t, context.Background(), "scan", "-c", config, "-o", t.TempDir())
	if code != cli.ExitOK {
		t.Fatalf("exit code %d\nstderr: %s", code, stderr)
	}
	if got := most.Load(); got > scanConcurrency || got < 2 {
		t.Errorf("at most %d sources ran at once, want between 2 and %d", got, scanConcurrency)
	}
}

func TestCheckEverySource(t *testing.T) {
	config := fakeConfig(t, assertAll(nil), "a", "b")
	code, stdout, _ := runCommand(t, context.Background(), "check", "-c", config)
	if code != cli.ExitOK || !strings.Contains(stdout, "a (fake)\n") ||
		!strings.Contains(stdout, "b (fake)\n  apps/tenant") {
		t.Errorf("exit code %d, stdout %q; want each source's predictions", code, stdout)
	}
	code, stdout, _ = runCommand(t, context.Background(), "check", "-c", config, "-s", "b",
		"--json")
	var results []checkResult
	if err := json.Unmarshal([]byte(stdout), &results); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if code != cli.ExitOK || len(results) != 1 || results[0].Source != "b" ||
		len(results[0].Predictions) != 2 || results[0].Predictions[1].Detail == "" {
		t.Errorf("exit code %d, results %+v; want b's two predictions", code, results)
	}
}

// A source that cannot be set up is reported, and the others are still checked.
func TestCheckReportsASourceItCannotSetUp(t *testing.T) {
	config := fakeConfig(t, assertAll(nil), "a", "b")
	working := newClient
	newClient = func(source scanconfig.Source, signIn sdk.SignIn) (*http.Client, error) {
		if source.Key == "a" {
			return nil, errors.New("environment variable ILUNE_TEST_SECRET is not set")
		}
		return working(source, signIn)
	}
	code, stdout, stderr := runCommand(t, context.Background(), "check", "-c", config)
	if code != cli.ExitUsage || !strings.Contains(stderr, "ilune check: a: environment variable") ||
		!strings.Contains(stdout, "a (fake)\n  not checked") ||
		!strings.Contains(stdout, "b (fake)\n  apps/tenant") {
		t.Errorf("exit code %d, stdout %q, stderr %q; want a refused and b checked", code, stdout,
			stderr)
	}
}

// badCheckFake is the fake connector, except that a source whose key starts with bad gets the
// predictions given here.
type badCheckFake struct {
	fakeConnector
	bad []sdk.Prediction
}

func (f badCheckFake) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	if req.Config["tenant_id"] == "9999" {
		return f.bad, nil
	}
	return f.fakeConnector.Check(ctx, req)
}

// A pipeline that uses the check as a gate must not pass when nothing could be checked.
func TestCheckFailsWhenItCanDetermineNoArea(t *testing.T) {
	unknown := sdk.Prediction{Unit: "apps/tenant", Access: sdk.AccessUndetermined}
	tests := []struct {
		name string
		bad  []sdk.Prediction
		code int
	}{
		{"every area is undetermined", []sdk.Prediction{unknown, unknown}, cli.ExitFailed},
		{"no predictions", nil, cli.ExitFailed},
		{"one area is sufficient", []sdk.Prediction{
			unknown, {Unit: "activity/tenant", Access: sdk.AccessSufficient},
		}, cli.ExitOK},
		{"one area is insufficient", []sdk.Prediction{
			unknown, {Unit: "activity/tenant", Access: sdk.AccessInsufficient},
		}, cli.ExitOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := fakeConfig(t, assertAll(nil), "a", "bad")
			connectors["fake"] = func() sdk.Connector { return badCheckFake{bad: tt.bad} }
			code, stdout, stderr := runCommand(t, context.Background(), "check", "-c", config,
				"--json")
			var results []checkResult
			if err := json.Unmarshal([]byte(stdout), &results); err != nil {
				t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
			}
			if code != tt.code || len(results) != 2 || len(results[1].Predictions) != len(tt.bad) ||
				results[1].Error != "" {
				t.Errorf("exit code %d, results %+v; want %d and every prediction", code, results,
					tt.code)
			}
			reason := ""
			if tt.code == cli.ExitFailed {
				reason = "ilune check: bad: could not determine access to any area\n"
			}
			if stderr != reason {
				t.Errorf("stderr = %q, want %q", stderr, reason)
			}
		})
	}
}

// --source completes the file's keys, after any already typed.
func TestSourceCompletion(t *testing.T) {
	config := fakeConfig(t, assertAll(nil), "prod-entra", "staging")
	for typed, want := range map[string][]string{
		"":            {"all", "prod-entra", "staging"},
		"prod-entra,": {"all", "prod-entra,prod-entra", "prod-entra,staging"},
	} {
		_, stdout, _ := runCommand(t, context.Background(),
			"__complete", "scan", "-c", config, "--source", typed)
		got := strings.Split(strings.TrimSpace(stdout), "\n")
		got = got[:len(got)-1] // the last line is Cobra's directive
		if !slices.Equal(got, want) {
			t.Errorf("completing %q = %v, want %v", typed, got, want)
		}
	}
	_, stdout, _ := runCommand(t, context.Background(),
		"__complete", "scan", "-c", filepath.Join(t.TempDir(), "absent.yaml"), "--source", "")
	if strings.Contains(stdout, "prod-entra") {
		t.Errorf("completion offered keys without a readable file:\n%s", stdout)
	}
}

// Sources still waiting when the scan is cancelled never start, so their
// earlier files stay as they were.
func TestCancelledScanLeavesSourcesItDidNotStart(t *testing.T) {
	keys := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var started atomic.Int32
	config := fakeConfig(t, func(ctx context.Context, _ sdk.Emitter) error {
		if started.Add(1) == scanConcurrency {
			cancel()
		}
		<-ctx.Done()
		return ctx.Err()
	}, keys...)
	dir := t.TempDir()
	for _, key := range keys {
		path := filepath.Join(dir, key+".ndjson")
		if err := os.WriteFile(path, []byte("previous\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, _, stderr := runCommand(t, ctx, "scan", "-c", config, "-o", dir)
	if code != cli.ExitCancelled {
		t.Fatalf("exit code %d, want %d\nstderr: %s", code, cli.ExitCancelled, stderr)
	}
	kept := 0
	for _, key := range keys {
		data, err := fs.ReadFile(os.DirFS(dir), key+".ndjson")
		if err == nil && string(data) == "previous\n" {
			kept++
		}
	}
	if kept != len(keys)-scanConcurrency || started.Load() != scanConcurrency {
		t.Errorf("%d started and %d files kept, want %d and %d\nstderr: %s", started.Load(), kept,
			scanConcurrency, len(keys)-scanConcurrency, stderr)
	}
}

func TestCancelledCheckExits130(t *testing.T) {
	config := fakeConfig(t, assertAll(nil), "a", "b")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, _, stderr := runCommand(t, ctx, "check", "-c", config)
	if code != cli.ExitCancelled || !strings.Contains(stderr, "cancelled") {
		t.Errorf("exit code %d, stderr %q; want 130", code, stderr)
	}
}

// threeAreaFake adds an area to the fake connector, so a scan of two areas can
// be told from a scan of every area.
type threeAreaFake struct{ fakeConnector }

func (f threeAreaFake) Metadata() sdk.Metadata {
	meta := f.fakeConnector.Metadata()
	meta.Units = append(meta.Units, sdk.UnitKind{
		ID: "extra", SubScope: "tenant", Produces: []record.Type{record.TypeUsage},
	})
	return meta
}

// --area takes a comma list or the flag repeated, like --source, and scans
// only the areas named.
func TestScanAreasCanBeRepeated(t *testing.T) {
	config := useFake(t, assertAll(complete))
	connectors["fake"] = func() sdk.Connector {
		return threeAreaFake{fakeConnector{discover: assertAll(complete)}}
	}
	code, stdout, stderr := runCommand(t, context.Background(), "scan", "-c", config, "-o", "-",
		"--area", "apps", "--area", "activity")
	if code != cli.ExitOK || !strings.Contains(stdout, `"apps/tenant"`) ||
		!strings.Contains(stdout, `"activity/tenant"`) || strings.Contains(stdout, "extra/tenant") {
		t.Errorf("exit code %d, stderr %s; want apps and activity scanned, not extra\n%s", code,
			stderr, stdout)
	}
}

// Anyone can choose the name of a file in a folder, so a file name in the summary must not control
// the terminal.
func TestSummariseEscapesItsKeys(t *testing.T) {
	var stderr strings.Builder
	summarise(&stderr, "ilune upload: 2 files sent", []sourceResult{
		{key: "ok.ndjson", code: cli.ExitOK},
		{key: "evil\x1b]0;owned\x07.ndjson", code: cli.ExitFailed},
	})
	if strings.ContainsAny(stderr.String(), "\x1b\x07") {
		t.Errorf("summary = %q, want control characters escaped", stderr.String())
	}
}

func TestSummaryNamesTheCause(t *testing.T) {
	var out strings.Builder
	report := reporter{key: "vault", stderr: &out}
	report.observe(record.Trailer{Coverage: []record.Assertion{
		{
			Unit: "approle_roles/cluster", Status: record.StatusFailed,
			Reason: record.ReasonUnreachable, Cause: record.CauseConnectionRefused,
		},
		{Unit: "kv_secrets/cluster", Status: record.StatusFailed, Reason: "provider_error"},
	}})
	report.summary()
	for _, want := range []string{"(unreachable: connection_refused)", "(provider_error)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("summary = %q, want it to contain %q", out.String(), want)
		}
	}
}
