package vdrv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"sync"
	"testing"
)

const mib = 1 << 20

var (
	fastKDF = KDFParams{Time: 1, Memory: 8, Threads: 1}
	testKey = RawKey(bytes.Repeat([]byte{7}, 32))
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error %v, want %v", err, want)
	}
}

func newMem(t testing.TB, size int64, opt *Options) (*Volume, *MemStorage) {
	t.Helper()
	s := NewMemStorage(nil)
	v, err := CreateStorage(s, size, testKey, opt)
	must(t, err)
	return v, s
}

func reopen(t testing.TB, v *Volume, s Storage, opt *Options) *Volume {
	t.Helper()
	must(t, v.Close())
	v, err := OpenStorage(s, testKey, opt)
	must(t, err)
	return v
}

func pattern(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	var seed [32]byte
	binary.LittleEndian.PutUint64(seed[:], r.Uint64())
	rand.NewChaCha8(seed).Read(b)
	return b
}

func newRand(seed uint64) *rand.Rand { return rand.New(rand.NewPCG(seed, 1)) }

// verify compares the image with a model: path to content, nil for directories.
func verify(v *Volume, model map[string][]byte) error {
	left := len(model)
	err := fs.WalkDir(v, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		want, ok := model[p]
		if !ok || d.IsDir() != (want == nil) {
			return errors.New("unexpected entry " + p)
		}
		left--
		if d.IsDir() {
			return nil
		}
		got, err := v.ReadFile(p)
		if err == nil && !bytes.Equal(got, want) {
			err = errors.New("content differs: " + p)
		}
		return err
	})
	if err == nil && left != 0 {
		err = errors.New("missing entries")
	}
	return err
}

// logStorage records the order of writes and Syncs.
type logStorage struct {
	*MemStorage
	mu     sync.Mutex
	events []event
}

type event struct {
	off  int64
	data []byte // nil means Sync
}

func (s *logStorage) WriteAt(p []byte, off int64) (int, error) {
	s.mu.Lock()
	s.events = append(s.events, event{off, bytes.Clone(p)})
	s.mu.Unlock()
	return s.MemStorage.WriteAt(p, off)
}

func (s *logStorage) Sync() error {
	s.mu.Lock()
	s.events = append(s.events, event{})
	s.mu.Unlock()
	return nil
}

// faultyStorage starts returning errors after a given number of operations.
type faultyStorage struct {
	*MemStorage
	left int
}

func (s *faultyStorage) step() error {
	if s.left--; s.left < 0 {
		return io.ErrClosedPipe
	}
	return nil
}

func (s *faultyStorage) WriteAt(p []byte, off int64) (int, error) {
	if err := s.step(); err != nil {
		return 0, err
	}
	return s.MemStorage.WriteAt(p, off)
}

func (s *faultyStorage) Sync() error { return s.step() }
