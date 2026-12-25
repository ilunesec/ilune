package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/record"
)

// scanUploadConfig registers the fake connector with scans that complete, and writes a
// configuration with address as its server and source test.
func scanUploadConfig(t *testing.T, address string) string {
	t.Helper()
	useFake(t, assertAll(map[record.Unit]record.Status{
		"apps/tenant": record.StatusComplete, "activity/tenant": record.StatusComplete,
	}))
	t.Setenv("ILUNE_TEST_PING_TOKEN", "t")
	return pingConfig(t, address, "test")
}

// ilune scan --upload sends each stream as its scan ends, to the source its
// header matches, and keeps the file.
func TestScanUploadSendsEachStream(t *testing.T) {
	address, uploads := uploadServer(t, "test")
	config := scanUploadConfig(t, address)
	dir := t.TempDir()
	code, stdout, stderr := runCommand(t, t.Context(), "scan", "-c", config, "-o", dir, "--upload")
	if code != cli.ExitOK || uploads.Load() != 1 {
		t.Fatalf("exit %d after %d uploads: %s%s", code, uploads.Load(), stdout, stderr)
	}
	if !strings.Contains(stdout, "to test") {
		t.Errorf("stdout = %q, want the upload reported", stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "test.ndjson")); err != nil {
		t.Errorf("the stream was not kept: %v", err)
	}
}

func TestScanUploadFailsWhenTheUploadFails(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if listSources(w, r, fakeSource(fakeSourceID, "test", "1111")) {
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(api.Close)
	config := scanUploadConfig(t, api.URL)
	code, _, stderr := runCommand(t, t.Context(), "scan", "-c", config, "-o", t.TempDir(),
		"--upload")
	if code != cli.ExitFailed || !strings.Contains(stderr, "ilune scan: ") ||
		!strings.Contains(stderr, "400") {
		t.Errorf("exit %d, %q; want 1 naming the refusal", code, stderr)
	}
}

// --upload needs a server section and a folder. Without them nothing is scanned.
func TestScanUploadIsChecked(t *testing.T) {
	address, uploads := uploadServer(t, "test")
	config := scanUploadConfig(t, address)
	code, _, stderr := runCommand(t, t.Context(), "scan", "-c", config, "-o", "-", "--upload")
	if code != cli.ExitUsage || !strings.Contains(stderr, "cannot write to standard output") {
		t.Errorf("-o - with --upload: exit %d, %q", code, stderr)
	}
	dir := t.TempDir()
	code, _, stderr = runCommand(t, t.Context(), "scan", "-c", useFake(t, nil), "-o", dir,
		"--upload")
	if code != cli.ExitUsage || !strings.Contains(stderr, "has no server section") {
		t.Errorf("no server section: exit %d, %q", code, stderr)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 || uploads.Load() != 0 {
		t.Errorf("something was scanned or sent: %v, %d uploads", entries, uploads.Load())
	}
}

// A stream that was scanned in full, but stopped before it was sent, counts as cancelled, because
// the control plane never got it.
func TestScanUploadStoppedBeforeSendingIsCancelled(t *testing.T) {
	address, uploads := uploadServer(t, "test")
	config := scanUploadConfig(t, address)
	ctx, cancel := context.WithCancel(t.Context())
	var seen atomic.Bool
	stderr := &cancellingWriter{
		cancel: cancel, after: "test: Outcome: complete", seen: &seen,
		text: &strings.Builder{},
	}
	code := run(ctx, []string{"scan", "-c", config, "-o", t.TempDir(), "--upload"}, io.Discard,
		stderr)
	if code != cli.ExitCancelled || uploads.Load() != 0 || !seen.Load() ||
		!strings.Contains(stderr.text.String(), "stopped before the upload started") {
		t.Errorf("exit %d after %d uploads (stopped %v); want 130 and none", code,
			uploads.Load(), seen.Load())
	}
}

// A stop during an upload says so, rather than reporting a failure. The file was sent in full, so
// the run may be stored.
func TestUploadStoppedMidwaySaysSo(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fakeSources(w, r) {
			return
		}
		// The server sees the client leave only once the body is read.
		_, _ = io.Copy(io.Discard, r.Body)
		cancel()
		<-r.Context().Done()
	}))
	t.Cleanup(api.Close)
	t.Setenv(tokenVariable, "t")
	t.Setenv(tokenVariable+cli.FileSuffix, "")
	code, _, stderr := runCommand(t, ctx, "upload", "--server", api.URL, headerFile(t))
	if code != cli.ExitCancelled || !strings.Contains(stderr, "stopped once the whole scan") ||
		strings.Contains(stderr, "canceled") {
		t.Errorf("exit %d, %q", code, stderr)
	}
}

// ilune scan --upload sends an entry's stream only to the Ilune source with the same name. An entry
// with the settings of a different source is refused.
func TestScanUploadSendsOnlyToTheNamedSource(t *testing.T) {
	address, uploads := uploadServer(t, "tenant-one")
	config := scanUploadConfig(t, address)
	code, _, stderr := runCommand(t, t.Context(), "scan", "-c", config, "-o", t.TempDir(),
		"--upload")
	if code != cli.ExitUsage || uploads.Load() != 0 ||
		!strings.Contains(stderr, "no fake source named test in Ilune") {
		t.Errorf("exit %d after %d uploads, %q", code, uploads.Load(), stderr)
	}
}

// A stop before the upload counts as cancelled, even if the entry also has no Ilune source to go
// to.
func TestScanUploadStoppedWithoutADestinationIsCancelled(t *testing.T) {
	address, uploads := uploadServer(t, "tenant-one")
	config := scanUploadConfig(t, address)
	ctx, cancel := context.WithCancel(t.Context())
	var seen atomic.Bool
	stderr := &cancellingWriter{cancel: cancel, after: "test: Outcome: complete", seen: &seen}
	code := run(ctx, []string{"scan", "-c", config, "-o", t.TempDir(), "--upload"}, io.Discard,
		stderr)
	if code != cli.ExitCancelled || uploads.Load() != 0 || !seen.Load() {
		t.Errorf("exit %d after %d uploads (stopped %v); want 130", code, uploads.Load(),
			seen.Load())
	}
}
