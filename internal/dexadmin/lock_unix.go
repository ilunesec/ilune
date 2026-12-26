//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package dexadmin

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// lockDir locks dir until the returned function is called or the process ends.
// It fails at once if another run holds the lock. The file is opened for
// writing, which flock over NFS needs, or read-only if this run cannot write
// it.
//
// If there is no lock file and it cannot be created, as in a read-only folder,
// the run continues without a lock. It cannot write certificates there, but it
// can check certificates that an operator provides.
func lockDir(dir string) (func() error, error) {
	path := filepath.Join(dir, lockFile)
	file, err := openLockFile(path)
	if errors.Is(err, errCannotCreateLock) {
		return func() error { return nil }, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open the lock file %s: %w", path, err)
	}
	err = flock(file)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return nil, errors.Join(lockedError(dir), file.Close())
	}
	if errors.Is(err, syscall.EBADF) {
		return nil, errors.Join(fmt.Errorf("lock %s: this file system locks only a file this "+
			"run may write; let it write the file, or remove it: %w", path, err), file.Close())
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("lock %s: %w", path, err), file.Close())
	}
	return file.Close, nil
}

var errCannotCreateLock = errors.New("cannot create the lock file")

// noFollow stops open from following a link or waiting on a named pipe, in case
// one replaced the lock file after refuseIrregular checked it.
const noFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// Other users need to open the lock file, so that a run as another user can
// lock it. A strict umask can prevent this.
const lockMode = 0o644

// openLockFile opens or creates the lock file, read-only if this run cannot
// write it. It never follows a symbolic link.
func openLockFile(path string) (*os.File, error) {
	if err := refuseIrregular(path); err != nil {
		return nil, err
	}
	path = filepath.Clean(path)
	//nolint:gosec // G302: other users must be able to open the file, see lockMode.
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|noFollow, lockMode)
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS) {
		if _, statErr := os.Lstat(path); errors.Is(statErr, fs.ErrNotExist) {
			return nil, errCannotCreateLock
		}
		file, err = os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	}
	if err != nil {
		return nil, err
	}
	if err := requireRegular(file); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// requireRegular catches a lock file that was replaced after refuseIrregular
// checked it.
func requireRegular(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return irregularError(info.Mode())
	}
	return nil
}

func flock(file *os.File) error {
	connection, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var lockErr error
	err = connection.Control(func(fd uintptr) {
		lockErr = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB)
	})
	return errors.Join(err, lockErr)
}
