//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package vdrv

import "os"

// On these platforms the application is responsible for having a single owner.
func lockFile(*os.File, bool) error { return nil }

func unlockFile(*os.File) {}

func makeSparse(*os.File) {}
