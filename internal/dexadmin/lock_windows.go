package dexadmin

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// errSharingViolation means that another process has the file open without
// sharing it.
const errSharingViolation syscall.Errno = 32

// openFlags open a link itself, not its target, in case one appears after
// refuseIrregular checked the path.
const openFlags = syscall.FILE_ATTRIBUTE_NORMAL | syscall.FILE_FLAG_OPEN_REPARSE_POINT

// lockDir locks dir until the returned function is called or the process ends.
// It fails at once if another run holds the lock. It opens the lock file
// without sharing it, even if read-only.
//
// If there is no lock file and it cannot be created, as in a read-only folder,
// the run continues without a lock. It cannot write certificates there, but it
// can check certificates that an operator provides.
func lockDir(dir string) (func() error, error) {
	path := filepath.Join(dir, lockFile)
	if err := refuseIrregular(path); err != nil {
		return nil, fmt.Errorf("open the lock file %s: %w", path, err)
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("the lock file %s: %w", path, err)
	}
	handle, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, openFlags, 0)
	if errors.Is(err, fs.ErrPermission) {
		if _, statErr := os.Lstat(path); errors.Is(statErr, fs.ErrNotExist) {
			return func() error { return nil }, nil
		}
		handle, err = syscall.CreateFile(name, syscall.GENERIC_READ, 0, nil,
			syscall.OPEN_EXISTING, openFlags, 0)
	}
	if errors.Is(err, errSharingViolation) {
		return nil, lockedError(dir)
	}
	if err != nil {
		return nil, fmt.Errorf("open the lock file %s: %w", path, err)
	}
	return func() error { return syscall.CloseHandle(handle) }, nil
}
