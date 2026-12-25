package dexadmin

import (
	"errors"
	"fmt"
	"os"
)

// ErrLocked means another run holds the lock on the folder.
var ErrLocked = errors.New("another ilune-server dex-certs run is using the folder")

// A run holds lockFile locked while it checks and writes certificates, so that
// two runs cannot undo each other. The file is never removed, or another run
// could lock a new one.
const lockFile = ".ilune-dex-certs.lock"

func lockedError(dir string) error {
	return fmt.Errorf("%w %s: wait for it to finish, then run again", ErrLocked, dir)
}

// refuseIrregular fails if the lock file is not a regular file. Through a
// symbolic link, two runs could lock different files.
func refuseIrregular(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return irregularError(info.Mode())
	}
	return nil
}

func irregularError(mode os.FileMode) error {
	kind := "not a regular file"
	if mode&os.ModeSymlink != 0 {
		kind = "a symbolic link"
	}
	return fmt.Errorf("it is %s; remove it, and a run creates a new one", kind)
}
