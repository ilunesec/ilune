package ingest_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/ingest"
)

// useTempDir makes os.TempDir return dir on every platform.
func useTempDir(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
}

// writeSpool leaves a spool file behind, like an upload that never finished.
func writeSpool(t *testing.T, size int) string {
	t.Helper()
	file, err := os.CreateTemp("", "ilune-upload-*.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(bytes.Repeat([]byte("x"), size)); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return file.Name()
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func restrictDir(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()
	before, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, before.Mode().Perm()); err != nil {
			t.Error(err)
		}
	})
}

func removeStaleSpools(t *testing.T) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	ingest.RemoveStaleSpools(slog.New(slog.NewJSONHandler(&out, nil)))
	var records []map[string]any
	for line := range strings.Lines(out.String()) {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		records = append(records, record)
	}
	if len(records) == 0 {
		t.Fatal("the clean-up logged nothing")
	}
	return records
}

// summary returns the last log record, which holds the counts.
func summary(records []map[string]any) map[string]any { return records[len(records)-1] }

func wantCounts(t *testing.T, got map[string]any, want map[string]any) {
	t.Helper()
	for key, value := range want {
		if got[key] != value {
			t.Errorf("summary %s = %v, want %v (record %v)", key, got[key], value, got)
		}
	}
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// Spool files left by a stopped upload are removed, and the log gives their
// number and size.
func TestRemoveStaleSpoolsRemovesLeftSpools(t *testing.T) {
	dir := t.TempDir()
	useTempDir(t, dir)
	spools := []string{writeSpool(t, 3), writeSpool(t, 5)}
	got := removeStaleSpools(t)
	for _, path := range spools {
		if exists(t, path) {
			t.Errorf("%s is still there", path)
		}
	}
	wantCounts(t, summary(got), map[string]any{
		"level": "INFO", "directory": dir, "removed_files": 2.0, "removed_bytes": 8.0,
	})
}

// Only regular spool files are removed. A link is never followed.
func TestRemoveStaleSpoolsLeavesOtherFiles(t *testing.T) {
	dir := t.TempDir()
	useTempDir(t, dir)
	var kept []string
	for _, name := range []string{
		"ilune-upload-1.ndjson.bak", "ilune-upload-1.json", "ilune-uploads-1.ndjson",
		"xilune-upload-1.ndjson", "ilune-scan-1.ndjson", "upload-1.ndjson",
	} {
		writeFile(t, filepath.Join(dir, name))
		kept = append(kept, filepath.Join(dir, name))
	}
	for _, name := range []string{"ilune-upload-x", "ilune-upload-2.ndjson"} {
		inside := filepath.Join(dir, name)
		if err := os.Mkdir(inside, 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(inside, "ilune-upload-3.ndjson"))
		kept = append(kept, inside, filepath.Join(inside, "ilune-upload-3.ndjson"))
	}
	empty := filepath.Join(dir, "ilune-upload-6.ndjson")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	kept = append(kept, empty)
	outside := filepath.Join(t.TempDir(), "ilune-upload-4.ndjson")
	writeFile(t, outside)
	kept = append(kept, outside)
	link := filepath.Join(dir, "ilune-upload-5.ndjson")
	if err := os.Symlink(outside, link); err == nil {
		kept = append(kept, link)
	} else {
		t.Logf("no symbolic link on this platform: %v", err)
	}
	got := removeStaleSpools(t)
	for _, path := range kept {
		if !exists(t, path) {
			t.Errorf("%s was removed", path)
		}
	}
	wantCounts(t, summary(got), map[string]any{
		"level": "INFO", "removed_files": 0.0, "removed_bytes": 0.0,
	})
}

func TestRemoveStaleSpoolsInAnEmptyDirectory(t *testing.T) {
	useTempDir(t, t.TempDir())
	got := removeStaleSpools(t)
	if len(got) != 1 {
		t.Errorf("logged %v, want only the summary", got)
	}
	wantCounts(t, summary(got), map[string]any{
		"level": "INFO", "removed_files": 0.0, "removed_bytes": 0.0,
	})
}

// A file that cannot be removed is reported, and the clean-up continues.
func TestRemoveStaleSpoolsReportsAFileItCannotRemove(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a read-only directory does not stop removal on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can remove files from a read-only directory")
	}
	dir := t.TempDir()
	useTempDir(t, dir)
	stuck := writeSpool(t, 7)
	restrictDir(t, dir, 0o500)
	got := removeStaleSpools(t)
	if !exists(t, stuck) {
		t.Fatalf("%s was removed from a read-only directory", stuck)
	}
	if len(got) != 2 || got[0]["level"] != "WARN" || got[0]["path"] != stuck ||
		got[0]["error"] == nil {
		t.Errorf("logged %v, want a warning that names %s and the error", got, stuck)
	}
	wantCounts(t, summary(got), map[string]any{
		"level": "WARN", "removed_files": 0.0, "removed_bytes": 0.0,
		"left_files": 1.0, "left_bytes": 7.0, "listed_all": true,
	})
}

// A file of unknown size must not be counted as size zero.
func TestRemoveStaleSpoolsReportsAFileItCannotRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions do not stop reading a file's size on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read a file's size without search permission")
	}
	dir := t.TempDir()
	useTempDir(t, dir)
	unread := writeSpool(t, 7)
	restrictDir(t, dir, 0o400)
	got := removeStaleSpools(t)
	if len(got) != 2 || got[0]["level"] != "WARN" || got[0]["path"] != unread {
		t.Errorf("logged %v, want a warning that names %s", got, unread)
	}
	wantCounts(t, summary(got), map[string]any{
		"level": "WARN", "left_files": 1.0, "left_bytes": 0.0,
		"left_files_of_unknown_size": 1.0,
	})
}

// A directory that cannot be read must not be reported as empty.
func TestRemoveStaleSpoolsReportsADirectoryItCannotList(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	useTempDir(t, missing)
	got := removeStaleSpools(t)
	if len(got) != 2 || got[0]["level"] != "WARN" || got[0]["directory"] != missing {
		t.Errorf("logged %v, want a warning that names %s", got, missing)
	}
	wantCounts(t, summary(got), map[string]any{
		"level": "WARN", "listed_all": false, "left_files": 0.0,
	})
}
