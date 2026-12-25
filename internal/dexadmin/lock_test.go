package dexadmin

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// holdLock locks dir like another run would.
func holdLock(t *testing.T, dir string) func() error {
	t.Helper()
	unlock, err := lockDir(dir)
	if err != nil {
		t.Fatalf("lock %s: %v", dir, err)
	}
	return unlock
}

func TestASecondRunFailsWhileAnotherHoldsTheLock(t *testing.T) {
	dir := generate(t, time.Now().Add(-leafLifetime))
	leftover := filepath.Join(dir, DexKeyFile+"."+stagedTag+"123.tmp")
	if err := os.WriteFile(leftover, []byte("staged by the other run"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Windows cannot read the lock file while it is locked.
	before := snapshot(t, dir)
	unlock := holdLock(t, dir)
	reason, err := GenerateCertificates(dir, "dex", time.Now())
	if unlockErr := unlock(); unlockErr != nil {
		t.Fatal(unlockErr)
	}
	if !errors.Is(err, ErrLocked) || !strings.Contains(err.Error(), dir) || reason != "" {
		t.Fatalf("run while locked = %q, %v; want ErrLocked naming %s and no reason",
			reason, err, dir)
	}
	if after := snapshot(t, dir); !maps.Equal(before, after) {
		t.Errorf("files changed while locked: before %v, after %v", keys(before), keys(after))
	}
	if reason, err := GenerateCertificates(dir, "dex", time.Now()); err != nil || reason == "" {
		t.Fatalf("run after the lock was released = %q, %v; want a new set", reason, err)
	}
	requireUsableSet(t, dir, "dex")
}

func TestARunReleasesTheLock(t *testing.T) {
	cases := map[string]struct {
		prepare func(t *testing.T) string
		fails   bool
	}{
		"wrote a set": {prepare: func(t *testing.T) string {
			t.Helper()
			return t.TempDir()
		}},
		"nothing to do": {prepare: func(t *testing.T) string {
			t.Helper()
			return generate(t, time.Now())
		}},
		"refused an operator's partial set": {fails: true, prepare: func(t *testing.T) string {
			t.Helper()
			dir := generate(t, time.Now())
			for _, name := range []string{markerFile, ClientKeyFile} {
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			return dir
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := c.prepare(t)
			if _, err := GenerateCertificates(dir, "dex", time.Now()); (err != nil) != c.fails {
				t.Fatalf("run = %v; want failure %v", err, c.fails)
			}
			if err := holdLock(t, dir)(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Following the link, two runs could lock different files.
func TestALinkedLockFileIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs symbolic links and a folder its owner cannot write to")
	}
	for _, folder := range []string{"writable", "read-only"} {
		t.Run(folder, func(t *testing.T) {
			dir := generate(t, time.Now().Add(-leafLifetime))
			path := filepath.Join(dir, lockFile)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(markerFile, path); err != nil {
				t.Fatal(err)
			}
			if folder == "read-only" {
				readOnly(t, dir)
			}
			before := snapshot(t, dir)
			reason, err := GenerateCertificates(dir, "dex", time.Now())
			if err == nil || !strings.Contains(err.Error(), path) ||
				!strings.Contains(err.Error(), "is a symbolic link") || reason != "" {
				t.Fatalf("run with a linked lock file = %q, %v; want an error naming %s as a link",
					reason, err, path)
			}
			if after := snapshot(t, dir); !maps.Equal(before, after) {
				t.Errorf("files changed: before %v, after %v", keys(before), keys(after))
			}
		})
	}
}

func TestAnUnopenableLockFileStopsTheRun(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs symbolic links and a file its owner cannot read")
	}
	cases := map[string]func(t *testing.T, path string){
		"link out of the folder": func(t *testing.T, path string) {
			t.Helper()
			if err := os.Symlink(filepath.Join("..", "elsewhere"), path); err != nil {
				t.Fatal(err)
			}
		},
		"unreadable": func(t *testing.T, path string) {
			t.Helper()
			if err := os.WriteFile(path, nil, 0o200); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "certs")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			prepare(t, filepath.Join(dir, lockFile))
			_, err := GenerateCertificates(dir, "dex", time.Now())
			if err == nil || !strings.Contains(err.Error(), lockFile) {
				t.Fatalf("run = %v; want an error naming %s", err, lockFile)
			}
			if present, err := countPresent(dir); err != nil || present != 0 {
				t.Errorf("the run wrote %d certificate files, %v; want none", present, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, "..", "elsewhere")); err == nil {
				t.Error("the run created a file outside the folder")
			}
		})
	}
}

func TestAReadOnlyFolderIsCheckedWithoutTheLock(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder its owner cannot write to")
	}
	dir := t.TempDir()
	other := generate(t, time.Now())
	for _, name := range certificateFiles {
		copyFile(t, other, dir, name)
	}
	readOnly(t, dir)
	before := snapshot(t, dir)
	if reason, err := GenerateCertificates(dir, "dex", time.Now()); err != nil || reason != "" {
		t.Fatalf("operator's set in a read-only folder = %q, %v; want it left as it is",
			reason, err)
	}
	if after := snapshot(t, dir); !maps.Equal(before, after) {
		t.Errorf("files changed: before %v, after %v", keys(before), keys(after))
	}
}

func TestAReadOnlyLockFileIsStillLocked(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a file its owner cannot write")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, lockFile), nil, 0o400); err != nil {
		t.Fatal(err)
	}
	unlock := holdLock(t, dir)
	if _, err := GenerateCertificates(dir, "dex", time.Now()); !errors.Is(err, ErrLocked) {
		t.Fatalf("run while a read-only lock file is held = %v; want ErrLocked", err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	if reason, err := GenerateCertificates(dir, "dex", time.Now()); err != nil || reason == "" {
		t.Fatalf("run with a read-only lock file = %q, %v; want a new set", reason, err)
	}
	requireUsableSet(t, dir, "dex")
}
