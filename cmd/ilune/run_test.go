package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// runPlane is a fake control plane for ilune run. It lists sources, given as JSON objects separated
// by commas, answers each ping with requested, and cancels ctx at each upload, which ends the
// test's run.
type runPlane struct {
	uploadedTo     atomic.Value // the last upload's source ID
	pings, uploads atomic.Int32
	runFlags       atomic.Int32 // pings that set run
	override       atomic.Bool  // the last upload's override_deletion_threshold
}

func startRunPlane(
	t *testing.T, cancel context.CancelFunc, sources, configured, requested string,
) (*runPlane, string) {
	t.Helper()
	plane := &runPlane{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case listSources(w, r, sources):
		case r.URL.Path == "/api/v1/ping":
			plane.pings.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["run"] == true {
				plane.runFlags.Add(1)
			}
			_, _ = io.WriteString(w, `{"scanner":"ci","configured":[`+configured+`],`+
				`"not_allowed":[],"not_detected":[],"scan_requests":[`+requested+`]}`)
		case strings.HasSuffix(r.URL.Path, "/uploads"):
			plane.uploads.Add(1)
			plane.uploadedTo.Store(strings.Split(r.URL.Path, "/")[4])
			plane.override.Store(r.URL.Query().Get("override_deletion_threshold") == "true")
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id": "r", "state": "complete"}`)
			cancel()
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	t.Cleanup(api.Close)
	return plane, api.URL
}

// runConfig registers the fake connector with discover and writes a
// configuration with address as its server and source test.
func runConfig(t *testing.T, address string, discover func(context.Context, sdk.Emitter) error,
) string {
	t.Helper()
	useFake(t, discover)
	t.Setenv("ILUNE_TEST_PING_TOKEN", "t")
	t.Setenv("TMPDIR", t.TempDir())
	return pingConfig(t, address, "test")
}

// testSource is the Ilune source for the file's entry named test.
var testSource = fakeSource(fakeSourceID, "test", "1111")

func completeScan() func(context.Context, sdk.Emitter) error {
	return assertAll(map[record.Unit]record.Status{
		"apps/tenant": record.StatusComplete, "activity/tenant": record.StatusComplete,
	})
}

// Each cycle pings with run set, scans what the reply asks for, uploads it with the request's
// override and leaves nothing on disk. A stop exits 0.
func TestRunScansWhatIsRequested(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	plane, address := startRunPlane(t, cancel, testSource, `"test"`,
		`{"source":"test","override_deletion_threshold":true}`)
	config := runConfig(t, address, completeScan())
	code, stdout, stderr := runCommand(t, ctx, "run", "-c", config)
	if code != cli.ExitOK || plane.uploads.Load() != 1 || !plane.override.Load() {
		t.Fatalf("exit %d after %d uploads (override %v): %s%s", code, plane.uploads.Load(),
			plane.override.Load(), stdout, stderr)
	}
	if plane.runFlags.Load() != plane.pings.Load() || plane.pings.Load() == 0 {
		t.Errorf("%d of %d pings set run", plane.runFlags.Load(), plane.pings.Load())
	}
	if entries, _ := os.ReadDir(os.Getenv("TMPDIR")); len(entries) != 0 {
		t.Errorf("left on disk: %v", entries)
	}
	if !strings.Contains(stderr, "ilune run: stopped") || strings.Contains(stderr, "ilune scan:") {
		t.Errorf("stderr = %q", stderr)
	}
}

// A stop during a scan cancels it and uploads nothing, so the request stays
// open for the next start.
func TestRunStopsWithoutUploading(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	plane, address := startRunPlane(t, cancel, testSource, `"test"`,
		`{"source":"test","override_deletion_threshold":false}`)
	config := runConfig(t, address, func(ctx context.Context, _ sdk.Emitter) error {
		cancel()
		<-ctx.Done()
		return ctx.Err()
	})
	code, stdout, stderr := runCommand(t, ctx, "run", "-c", config)
	if code != cli.ExitOK || plane.uploads.Load() != 0 || strings.Contains(stderr, "canceled") {
		t.Errorf("exit %d after %d uploads, want 0 and no failed upload noted: %s%s", code,
			plane.uploads.Load(), stdout, stderr)
	}
}

// ilune run logs a request, and does not scan it, if the reply does not list the source as
// configured. That is so if the file has no such source, or has it with another integration.
func TestRunNotesAMissingSource(t *testing.T) {
	for _, requested := range []string{"elsewhere", "test"} {
		t.Run(requested, func(t *testing.T) { checkRunNotes(t, requested) })
	}
}

func checkRunNotes(t *testing.T, requested string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second) // fails rather than hangs
	var noted atomic.Bool
	plane, address := startRunPlane(t, cancel, testSource, ``,
		`{"source":"`+requested+`","override_deletion_threshold":false}`)
	config := runConfig(t, address, completeScan())
	stderr := &cancellingWriter{cancel: cancel, after: "does not hold", seen: &noted}
	code := run(ctx, []string{"run", "-c", config}, io.Discard, stderr)
	if code != cli.ExitOK || !noted.Load() || plane.uploads.Load() != 0 {
		t.Errorf("exit %d, noted %v, %d uploads", code, noted.Load(), plane.uploads.Load())
	}
}

// cancellingWriter cancels once a write contains after.
type cancellingWriter struct {
	cancel context.CancelFunc
	after  string
	seen   *atomic.Bool
	// text keeps what was written, when set.
	text *strings.Builder
}

func (w *cancellingWriter) Write(p []byte) (int, error) {
	if w.text != nil {
		w.text.Write(p)
	}
	if strings.Contains(string(p), w.after) {
		w.seen.Store(true)
		w.cancel()
	}
	return len(p), nil
}

func TestRunRefusesAShortCycle(t *testing.T) {
	code, _, stderr := runCommand(t, t.Context(), "run", "--cycle", "5s")
	if code != cli.ExitUsage || !strings.Contains(stderr, "under the 10s minimum") {
		t.Errorf("exit %d, %q", code, stderr)
	}
}

// A cycle that cannot list its sources does not ping, because each ping counts a try of every
// requested scan, and this cycle could not upload them.
func TestRunDoesNotPingWithoutItsSources(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second) // fails rather than hangs
	var pings atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ping" {
			pings.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(api.Close)
	config := runConfig(t, api.URL, completeScan())
	var noted atomic.Bool
	stderr := &cancellingWriter{cancel: cancel, after: "trying again next cycle", seen: &noted}
	code := run(ctx, []string{"run", "-c", config}, io.Discard, stderr)
	if code != cli.ExitOK || !noted.Load() || pings.Load() != 0 {
		t.Errorf("exit %d, noted %v, %d pings; want no ping", code, noted.Load(), pings.Load())
	}
}

// A requested scan goes only to the source that the request named. If the file's entry has the
// settings of another source, it is refused before it is scanned. It is never sent to that source
// with this request's override.
func TestRunUploadsOnlyToTheRequestedSource(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second) // fails rather than hangs
	sources := fakeSource(fakeSourceID, "other", "1111") + "," +
		fakeSource("00000000-0000-0000-0000-000000000002", "test", "2222")
	plane, address := startRunPlane(t, cancel, sources, `"test"`,
		`{"source":"test","override_deletion_threshold":true}`)
	var scans atomic.Int32
	config := runConfig(t, address, func(ctx context.Context, e sdk.Emitter) error {
		scans.Add(1)
		return completeScan()(ctx, e)
	})
	var refused atomic.Bool
	// The run ends a second after the refusal. If the refusal had not stopped the scan, it would
	// have run by then.
	endSoon := func() { time.AfterFunc(time.Second, cancel) }
	stderr := &cancellingWriter{cancel: endSoon, after: "; not scanned", seen: &refused}
	code := run(ctx, []string{"run", "-c", config}, io.Discard, stderr)
	if code != cli.ExitOK || !refused.Load() || plane.uploads.Load() != 0 || scans.Load() != 0 {
		t.Errorf("exit %d, refused %v, %d scans, %d uploads (to %v); want it refused, never "+
			"scanned or sent", code, refused.Load(), scans.Load(), plane.uploads.Load(),
			plane.uploadedTo.Load())
	}
}
