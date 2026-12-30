//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package vdrv

import (
	"path/filepath"
	"syscall"
	"testing"
)

// A process started by the application briefly shares its open files. Close
// must release the lock even then.
func TestCloseUnlocksSharedFile(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "disk.img")
	v, err := Create(p, 4*mib, testKey, nil)
	must(t, err)
	fd, err := syscall.Dup(int(v.io.s.(*fileStorage).f.Fd()))
	must(t, err)
	defer syscall.Close(fd)
	must(t, v.Close())
	v, err = Open(p, testKey, nil)
	must(t, err)
	must(t, v.Close())
}
