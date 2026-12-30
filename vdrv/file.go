package vdrv

import (
	"errors"
	"io"
	"io/fs"
	"sync"
)

// File is an open file or directory. Its methods may be called from several goroutines.
type File struct {
	api  api
	name string
	ent  entry

	canRead, canWrite, append, sync bool
	replace                         bool // the content replaces name on close

	mu      sync.Mutex // guards the fields below; taken before Volume.mu
	off     int64
	changed bool
	closed  bool
	dir     []fs.DirEntry
	dirRead bool
}

// Name returns the path the file was opened with.
func (f *File) Name() string { return f.name }

func (f *File) lock(op string) error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return pathError(op, f.name, fs.ErrClosed)
	}
	return nil
}

func (f *File) readAt(p []byte, off int64) (n int, err error) {
	err = f.api.read("read", f.name, func() error {
		if !f.canRead {
			return fs.ErrPermission
		}
		if f.ent.typ == typeDir {
			return ErrIsDir
		}
		n, err = f.api.v.readFile(f.ent.ino, p, off)
		if err == io.EOF {
			return nil
		}
		return err
	})
	return n, err
}

// Read reads data from the current position.
func (f *File) Read(p []byte) (int, error) {
	if err := f.lock("read"); err != nil {
		return 0, err
	}
	defer f.mu.Unlock()
	n, err := f.readAt(p, f.off)
	f.off += int64(n)
	if n == 0 && err == nil && len(p) > 0 {
		err = io.EOF
	}
	return n, err
}

// ReadAt reads data at offset off without moving the position.
func (f *File) ReadAt(p []byte, off int64) (int, error) {
	if err := f.lock("read"); err != nil {
		return 0, err
	}
	f.mu.Unlock()
	n, err := f.readAt(p, off)
	if n < len(p) && err == nil {
		err = io.EOF
	}
	return n, err
}

func (f *File) writeAt(p []byte, off int64, appendTo bool) (n int, start int64, err error) {
	start = off
	err = f.api.write("write", f.name, f.sync, func() error {
		if !f.canWrite {
			return fs.ErrPermission
		}
		if len(p) == 0 {
			return nil
		}
		f.changed = true
		n, start, err = f.api.v.writeFile(f.ent.ino, p, off, appendTo)
		if err == nil && f.sync && f.api.tx == nil {
			err = f.api.v.commit()
		}
		return err
	})
	return n, start, err
}

// Write writes data at the current position, or at the end with O_APPEND.
func (f *File) Write(p []byte) (int, error) {
	if err := f.lock("write"); err != nil {
		return 0, err
	}
	defer f.mu.Unlock()
	n, start, err := f.writeAt(p, f.off, f.append)
	f.off = start + int64(n)
	return n, err
}

// WriteString works like Write.
func (f *File) WriteString(s string) (int, error) { return f.Write([]byte(s)) }

// WriteAt writes data at offset off without moving the position. For files
// opened with O_APPEND it returns an error, like os.File.
func (f *File) WriteAt(p []byte, off int64) (int, error) {
	if err := f.lock("write"); err != nil {
		return 0, err
	}
	defer f.mu.Unlock()
	if f.append {
		return 0, pathError("write", f.name, fs.ErrInvalid)
	}
	n, _, err := f.writeAt(p, off, false)
	return n, err
}

// Seek changes the position. The position of a directory can only be reset to the start.
func (f *File) Seek(offset int64, whence int) (int64, error) {
	if err := f.lock("seek"); err != nil {
		return 0, err
	}
	defer f.mu.Unlock()
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += f.off
	case io.SeekEnd:
		fi, err := f.stat()
		if err != nil {
			return 0, err
		}
		offset += fi.Size()
	default:
		return 0, pathError("seek", f.name, fs.ErrInvalid)
	}
	if offset < 0 || f.ent.typ == typeDir && offset != 0 {
		return 0, pathError("seek", f.name, fs.ErrInvalid)
	}
	f.off = offset
	f.dir, f.dirRead = nil, false
	return offset, nil
}

// Truncate changes the size of the file without moving the position.
func (f *File) Truncate(size int64) error {
	if err := f.lock("truncate"); err != nil {
		return err
	}
	defer f.mu.Unlock()
	return f.api.write("truncate", f.name, false, func() error {
		if !f.canWrite {
			return fs.ErrPermission
		}
		f.changed = true
		return f.api.v.truncateFile(f.ent.ino, size)
	})
}

// Sync durably saves all accumulated changes of the image, not only of this
// file. Inside a transaction it does nothing: finishing the transaction saves everything.
func (f *File) Sync() error {
	if err := f.lock("sync"); err != nil {
		return err
	}
	defer f.mu.Unlock()
	if f.api.tx != nil {
		return nil
	}
	return pathError("sync", f.name, f.api.v.Sync())
}

func (f *File) stat() (fi fs.FileInfo, err error) {
	err = f.api.read("stat", f.name, func() error {
		fi, err = f.api.v.stat(f.ent)
		return err
	})
	return fi, err
}

// Stat returns information about the file.
func (f *File) Stat() (fs.FileInfo, error) {
	if err := f.lock("stat"); err != nil {
		return nil, err
	}
	defer f.mu.Unlock()
	return f.stat()
}

// ReadDir reads the directory. n has the same meaning as in os.File.ReadDir.
// The list is remembered on the first call.
func (f *File) ReadDir(n int) ([]fs.DirEntry, error) {
	if err := f.lock("readdir"); err != nil {
		return nil, err
	}
	defer f.mu.Unlock()
	if !f.dirRead {
		err := f.api.read("readdir", f.name, func() (err error) {
			if f.ent.typ != typeDir {
				return ErrNotDir
			}
			f.dir, err = f.api.entries(f.ent.ino)
			return err
		})
		if err != nil {
			return nil, err
		}
		f.dirRead = true
	}
	if n <= 0 || n > len(f.dir) {
		if n > 0 && len(f.dir) == 0 {
			return nil, io.EOF
		}
		n = len(f.dir)
	}
	out := f.dir[:n:n]
	f.dir = f.dir[n:]
	return out, nil
}

// Close closes the file. In CommitOnClose mode the changes are durably saved
// once it returns without an error.
func (f *File) Close() error {
	if err := f.lock("close"); err != nil {
		return err
	}
	defer f.mu.Unlock()
	f.closed = true
	if !f.changed {
		return nil
	}
	err := f.api.write("close", f.name, true, func() error {
		if !f.replace {
			return nil
		}
		v := f.api.v
		err := v.adopt(f.ent.ino, f.name)
		if err != nil && v.failed == nil {
			err = errors.Join(err, v.dropOrphan(f.ent.ino))
		}
		return err
	})
	// Closed inside Update by mistake: nothing was done, it can be closed later.
	f.closed = !errors.Is(err, ErrInUpdate)
	return err
}

// Discard closes a file opened with Replace and keeps the previous content. For
// other files and after Close it returns an error and changes nothing.
func (f *File) Discard() error {
	if err := f.lock("discard"); err != nil {
		return err
	}
	defer f.mu.Unlock()
	if !f.replace {
		return pathError("discard", f.name, fs.ErrInvalid)
	}
	f.closed = true
	err := f.api.write("discard", f.name, true, func() error { return f.api.v.dropOrphan(f.ent.ino) })
	f.closed = !errors.Is(err, ErrInUpdate)
	return err
}

var (
	_ fs.ReadDirFile     = (*File)(nil)
	_ io.ReadWriteSeeker = (*File)(nil)
	_ io.ReaderAt        = (*File)(nil)
	_ io.WriterAt        = (*File)(nil)
)
