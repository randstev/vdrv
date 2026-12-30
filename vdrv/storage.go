package vdrv

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// Storage is where the image lives. The read and write methods may be called from
// several goroutines at once.
type Storage interface {
	io.ReaderAt
	io.WriterAt
	Size() (int64, error)
	Truncate(size int64) error
	// Sync returns only after all writes are durably stored.
	Sync() error
	Close() error
}

type fileStorage struct{ f *os.File }

func openFileStorage(path string, flag int, readOnly bool) (*fileStorage, error) {
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f, readOnly); err != nil {
		f.Close()
		return nil, err
	}
	return &fileStorage{f}, nil
}

// OpenFileStorage opens an existing image file and locks it.
func OpenFileStorage(path string, readOnly bool) (Storage, error) {
	flag := os.O_RDWR
	if readOnly {
		flag = os.O_RDONLY
	}
	s, err := openFileStorage(path, flag, readOnly)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// CreateFileStorage creates a new image file and locks it. If the file already
// exists, it returns an error.
func CreateFileStorage(path string) (Storage, error) {
	s, err := openFileStorage(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, false)
	if err != nil {
		return nil, err
	}
	makeSparse(s.f)
	return s, nil
}

func (s *fileStorage) ReadAt(p []byte, off int64) (int, error)  { return s.f.ReadAt(p, off) }
func (s *fileStorage) WriteAt(p []byte, off int64) (int, error) { return s.f.WriteAt(p, off) }
func (s *fileStorage) Truncate(size int64) error                { return s.f.Truncate(size) }
func (s *fileStorage) Sync() error                              { return s.f.Sync() }
func (s *fileStorage) Close() error {
	unlockFile(s.f)
	return s.f.Close()
}
func (s *fileStorage) Size() (int64, error) {
	fi, err := s.f.Stat()
	if err != nil {
		return 0, err
	}
	if !fi.Mode().IsRegular() {
		return 0, errors.New("vdrv: not a regular file")
	}
	return fi.Size(), nil
}

// syncDir makes the directory entry of a new file durable. Not every OS supports
// this, so an error is not considered important.
func syncDir(path string) {
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// MemStorage keeps an image in memory.
type MemStorage struct {
	mu   sync.RWMutex
	data []byte
}

// NewMemStorage creates a storage with the initial content data, which may be
// empty. The storage takes ownership of the slice.
func NewMemStorage(data []byte) *MemStorage { return &MemStorage{data: data} }

// Bytes returns a copy of the image.
func (m *MemStorage) Bytes() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]byte(nil), m.data...)
}

func (m *MemStorage) ReadAt(p []byte, off int64) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	if off >= int64(len(m.data)) {
		return 0, io.EOF
	}
	n := copy(p, m.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (m *MemStorage) WriteAt(p []byte, off int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if off < 0 || off+int64(len(p)) > int64(len(m.data)) {
		return 0, io.ErrShortWrite
	}
	return copy(m.data[off:], p), nil
}

func (m *MemStorage) Size() (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return int64(len(m.data)), nil
}

func (m *MemStorage) Truncate(size int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if size < 0 || int64(int(size)) != size {
		return fs.ErrInvalid
	}
	d := make([]byte, size)
	copy(d, m.data)
	m.data = d
	return nil
}

func (m *MemStorage) Sync() error  { return nil }
func (m *MemStorage) Close() error { return nil }
