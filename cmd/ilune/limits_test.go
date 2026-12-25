package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// testLimits are short enough for tests and far apart enough to tell which one fired. The
// answer limit also covers draining the socket buffers to a slow reader, as in production,
// so it is ten times the idle limit.
var testLimits = limits{
	call: 300 * time.Millisecond, idle: 300 * time.Millisecond,
	answer: 3 * time.Second,
}

// bigScan is larger than a loopback connection's socket buffers, so a server that stops
// reading stalls the sender.
const bigScan = 32 << 20

func sizedScan(t *testing.T, size int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scan.ndjson")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// testUploader serves handler and returns an uploader with the test limits. handler gets a channel
// that is closed when the test ends. A handler that never reads the body never sees the client
// leave, so it must be released before the server can close.
func testUploader(
	t *testing.T, handler func(http.ResponseWriter, *http.Request, <-chan struct{}),
) *uploader {
	t.Helper()
	release := make(chan struct{})
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r, release)
	}))
	t.Cleanup(api.Close)
	t.Cleanup(func() { close(release) })
	up, err := newUploader(api.URL, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	up.limits = testLimits
	up.wait = func(context.Context, time.Duration) error { return nil }
	return up
}

// holdOpen keeps a request open until the client leaves or the test ends.
func holdOpen(_ http.ResponseWriter, r *http.Request, release <-chan struct{}) {
	select {
	case <-r.Context().Done():
	case <-release:
	}
}

func TestUploadGivesUpOnAServerThatNeverAnswers(t *testing.T) {
	up := testUploader(t, holdOpen)
	start := time.Now()
	_, err := up.listSources(t.Context(), func(string) {})
	if err == nil || !strings.Contains(err.Error(), up.server.String()+" did not answer within") {
		t.Fatalf("err = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*testLimits.call {
		t.Errorf("gave up after %s", elapsed)
	}
}

func TestUploadGivesUpWhenSendingStalls(t *testing.T) {
	up := testUploader(t, holdOpen)
	_, err := up.upload(t.Context(), uuid.NewString(), openedScan(t, sizedScan(t, bigScan)),
		false, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "made no progress for") {
		t.Fatalf("err = %v", err)
	}
}

func TestUploadGivesUpWhenTheAnswerNeverComes(t *testing.T) {
	up := testUploader(t, func(w http.ResponseWriter, r *http.Request, release <-chan struct{}) {
		_, _ = io.Copy(io.Discard, r.Body)
		holdOpen(w, r, release)
	})
	_, err := up.upload(t.Context(), uuid.NewString(), openedScan(t, sizedScan(t, 10)),
		false, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "of receiving the whole scan") {
		t.Fatalf("err = %v", err)
	}
}

// A slow link that keeps sending is not cut off, even when the whole upload takes far
// longer than the idle limit.
func TestUploadKeepsASlowButSteadyUpload(t *testing.T) {
	up := testUploader(t, func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) {
		chunk := make([]byte, 1<<20)
		for {
			if _, err := io.ReadFull(r.Body, chunk); err != nil {
				break
			}
			time.Sleep(testLimits.idle / 10)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id": "r", "state": "complete"}`)
	})
	start := time.Now()
	run, err := up.upload(t.Context(), uuid.NewString(), openedScan(t, sizedScan(t, bigScan)),
		false, func(string) {})
	if err != nil || run.State != "complete" {
		t.Fatalf("run %+v, err %v", run, err)
	}
	if elapsed := time.Since(start); elapsed < 2*testLimits.idle {
		t.Errorf("the upload took %s, too fast to show the idle limit is per pause", elapsed)
	}
}

// The server imports the scan before it answers, which can take far longer than a pause in sending.
// The idle limit must not cut that off.
func TestUploadWaitsForAnImportLongerThanTheIdleLimit(t *testing.T) {
	up := testUploader(t, func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) {
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(testLimits.idle * 3 / 2)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id": "r", "state": "complete"}`)
	})
	run, err := up.upload(t.Context(), uuid.NewString(), openedScan(t, sizedScan(t, 10)),
		false, func(string) {})
	if err != nil || run.State != "complete" {
		t.Fatalf("run %+v, err %v", run, err)
	}
}

func TestUploadKeepsASuccessThatALateLimitFollows(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errNoAnswer)
	if err := uploadError(ctx, nil, "https://ilune.example.com", testLimits); err != nil {
		t.Errorf("uploadError = %v, want nil", err)
	}
}

// A stopped watch never cancels, even when its timer was already due.
func TestStoppedWatchNeverCancels(t *testing.T) {
	cancelled := make(chan error, 1)
	w := newWatchedBody(strings.NewReader("x"), limits{idle: time.Millisecond},
		func(cause error) { cancelled <- cause })
	w.stop()
	time.Sleep(20 * time.Millisecond)
	w.check()
	select {
	case cause := <-cancelled:
		t.Errorf("cancelled after stop: %v", cause)
	default:
	}
}
