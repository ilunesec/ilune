package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
)

// openedScan opens a scan file for uploader.upload, closing it when the test ends.
func openedScan(t *testing.T, path string) *os.File {
	t.Helper()
	file, err := os.Open(path) //nolint:gosec // G304: a file the test wrote.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return file
}

// actingWriter runs act once, when a write contains after, and keeps the text.
type actingWriter struct {
	after string
	act   func()
	once  sync.Once
	text  strings.Builder
}

func (w *actingWriter) Write(p []byte) (int, error) {
	w.text.Write(p)
	if strings.Contains(string(p), w.after) {
		w.once.Do(w.act)
	}
	return len(p), nil
}

// A file put in place of the scan's stream after the scan ends is not sent,
// even with a header that matches the source.
func TestScanUploadRefusesAFileReplacedAfterTheScan(t *testing.T) {
	replace := map[string]func(path, other string) error{
		"renamed over it": func(path, other string) error {
			return os.Rename(other, path)
		},
		"a link to another file": func(path, other string) error {
			if err := os.Remove(path); err != nil {
				return err
			}
			return os.Symlink(other, path)
		},
		"removed": func(path, _ string) error {
			return os.Remove(path)
		},
	}
	for name, change := range replace {
		t.Run(name, func(t *testing.T) {
			// The change runs in the scan's goroutine, where a skip cannot end the
			// test, so a missing symbolic link privilege is found here first.
			probe := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(t.TempDir(), probe); err != nil && name == "a link to another file" {
				t.Skipf("cannot make a symbolic link here: %v", err)
			}
			address, uploads := uploadServer(t, "test")
			config := scanUploadConfig(t, address)
			dir := t.TempDir()
			other := filepath.Join(t.TempDir(), "other.ndjson")
			if err := os.WriteFile(other, []byte(fakeHeader), 0o600); err != nil {
				t.Fatal(err)
			}
			var changeErr error
			stderr := &actingWriter{after: "test: Outcome: complete", act: func() {
				changeErr = change(filepath.Join(dir, "test.ndjson"), other)
			}}
			code := run(t.Context(), []string{"scan", "-c", config, "-o", dir, "--upload"},
				io.Discard, stderr)
			if changeErr != nil {
				t.Fatalf("replace the stream: %v", changeErr)
			}
			if code != cli.ExitFailed || uploads.Load() != 0 {
				t.Errorf("exit %d after %d uploads, want a failure and none: %s", code,
					uploads.Load(), stderr.text.String())
			}
			if !strings.Contains(stderr.text.String(), "was replaced or removed after") {
				t.Errorf("stderr = %q, want the replacement named", stderr.text.String())
			}
		})
	}
}

// Every attempt sends the file opened for the first, so a file put at its
// path between attempts is not what the retry sends.
func TestUploadRetriesSendTheFileFirstOpened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows refuses to replace a file while the upload holds it open")
	}
	path := headerFile(t)
	other := filepath.Join(t.TempDir(), "other.ndjson")
	if err := os.WriteFile(other, []byte(fakeHeader+"REPLACED\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	var bodies [][]byte
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, body)
		if attempts.Add(1) == 1 {
			if err := os.Rename(other, path); err != nil {
				t.Errorf("replace the file: %v", err)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id": "r", "state": "complete"}`)
	}))
	t.Cleanup(api.Close)
	up, err := newUploader(api.URL, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	recordWaits(up)
	if _, err := up.upload(t.Context(), fakeSourceID, openedScan(t, path), false,
		func(string) {}); err != nil {
		t.Fatalf("upload: %v", err)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], []byte(fakeHeader)) ||
		!bytes.Equal(bodies[1], []byte(fakeHeader)) {
		t.Errorf("bodies = %q, want the first file twice", bodies)
	}
}

// An attempt fails if the file cannot be read. It must not send an empty upload.
func TestUploadOfAClosedFileFails(t *testing.T) {
	up, attempts := retryServer(t, nil, http.StatusCreated)
	file := openedScan(t, headerFile(t))
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := up.upload(context.Background(), fakeSourceID, file, false, func(string) {})
	if err == nil || attempts.Load() != 0 {
		t.Errorf("upload = %v after %d attempts, want an error and none", err, attempts.Load())
	}
}
