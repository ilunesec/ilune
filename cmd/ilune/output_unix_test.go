//go:build unix

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
)

// If a source's output path leads to a device such as /dev/null, the scan is refused and the
// message suggests --output-dir -. Renaming the new file over that path would replace it.
func TestScanRefusesADeviceAsOutput(t *testing.T) {
	config := useFake(t, assertAll(nil))
	dir := t.TempDir()
	if err := os.Symlink(os.DevNull, filepath.Join(dir, "test.ndjson")); err != nil {
		t.Skipf("cannot make a symbolic link here: %v", err)
	}
	code, _, stderr := runCommand(t, context.Background(), "scan",
		"--source", "test", "--config", config, "--output-dir", dir)
	if code != cli.ExitUsage || !strings.Contains(stderr, "is not a regular file") ||
		!strings.Contains(stderr, "--output-dir - > ") {
		t.Errorf("exit code = %d, stderr = %s; want a usage error pointing to --output-dir -",
			code, stderr)
	}
}

// A named pipe is refused like a device and left in place.
func TestScanRefusesANamedPipeAsOutput(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "test.ndjson")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	config := useFake(t, assertAll(nil))
	code, _, stderr := runCommand(t, context.Background(), "scan",
		"--source", "test", "--config", config, "--output-dir", dir)
	if code != cli.ExitUsage || !strings.Contains(stderr, "is not a regular file") {
		t.Errorf("exit code = %d, stderr = %s; want a usage error refusing the pipe", code, stderr)
	}
	assertOnlyFile(t, dir, "test.ndjson")
	info, err := os.Lstat(pipe)
	if err != nil {
		t.Fatalf("test.ndjson after the scan: %v", err)
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		t.Errorf("scan.pipe has mode %v after the scan, want the named pipe kept", info.Mode())
	}
}

// A target that cannot be inspected, here a symlink loop, is an error, not a
// file to rename over.
func TestScanRefusesAnOutputItCannotInspect(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "test.ndjson"), filepath.Join(dir, "b")
	if err := errors.Join(os.Symlink(b, a), os.Symlink(a, b)); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	config := useFake(t, assertAll(nil))
	code, _, stderr := runCommand(t, context.Background(), "scan",
		"--source", "test", "--config", config, "--output-dir", dir)
	if code != cli.ExitUsage || !strings.Contains(stderr, "too many levels of symbolic links") {
		t.Errorf("exit code = %d, stderr = %s; want a usage error naming the loop", code, stderr)
	}
}
