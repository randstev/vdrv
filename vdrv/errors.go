package vdrv

import (
	"errors"
	"fmt"
	"io/fs"
)

// Library errors. Test for them with errors.Is.
var (
	ErrNotImage      = errors.New("vdrv: not a VDRV image")
	ErrUnsupported   = errors.New("vdrv: unsupported image version or feature")
	ErrWrongKey      = errors.New("vdrv: wrong password or key")
	ErrKDFLimit      = errors.New("vdrv: key derivation parameters exceed limits")
	ErrCorrupted     = errors.New("vdrv: image is corrupted")
	ErrNoSpace       = errors.New("vdrv: no space left in image")
	ErrLocked        = errors.New("vdrv: image is in use")
	ErrFailed        = errors.New("vdrv: image no longer accepts writes after an error, reopen it")
	ErrReadOnly      = fmt.Errorf("vdrv: image is read-only: %w", fs.ErrPermission)
	ErrNotEmpty      = errors.New("vdrv: directory not empty")
	ErrIsDir         = errors.New("vdrv: is a directory")
	ErrNotDir        = errors.New("vdrv: not a directory")
	ErrTooLarge      = errors.New("vdrv: file too large")
	ErrKeyExists     = errors.New("vdrv: key is already in use")
	ErrNoFreeSlot    = errors.New("vdrv: all key slots are in use")
	ErrLastKey       = errors.New("vdrv: cannot remove the last key")
	ErrInvalidKey    = errors.New("vdrv: invalid key")
	ErrRollback      = errors.New("vdrv: image is older than expected")
	ErrInUpdate      = errors.New("vdrv: image used inside its own Update, use the Tx")
	ErrImageTooLarge = errors.New("vdrv: image is larger than allowed")
	ErrInvalidOption = errors.New("vdrv: invalid option")
)

func corrupt(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrCorrupted, fmt.Sprintf(format, args...))
}
