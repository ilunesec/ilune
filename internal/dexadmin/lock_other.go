//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package dexadmin

import (
	"fmt"
	"runtime"
)

// lockDir always fails here, because Ilune does not know how to lock a file on
// this system. Writing without a lock could undo another run.
func lockDir(dir string) (func() error, error) {
	return nil, fmt.Errorf("lock %s: dex-certs cannot lock a folder on %s", dir, runtime.GOOS)
}
