package vdrv

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

func TestFS(t *testing.T) {
	t.Parallel()
	v, _ := newMem(t, 8*mib, nil)
	must(t, v.MkdirAll("a/b/c", 0))
	files := []string{"top.txt", "a/one", "a/b/two", "a/b/c/three", "a/ünïcode"}
	for i, f := range files {
		must(t, v.WriteFile(f, bytes.Repeat([]byte{byte(i)}, i*3000), 0))
	}
	must(t, fstest.TestFS(v, files...))
	must(t, v.Update(func(tx *Tx) error { return fstest.TestFS(tx, files...) }))
}

func TestFileOps(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 8*mib, nil)
	f, err := v.OpenFile("log", os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0)
	must(t, err)
	for _, x := range []string{"one,", "two,", "three"} {
		must2(f.WriteString(x))
	}
	_, err = f.WriteAt([]byte("x"), 0)
	wantErr(t, err, fs.ErrInvalid)
	_, err = f.Read(make([]byte, 1))
	wantErr(t, err, fs.ErrPermission)
	must(t, f.Close())
	wantErr(t, f.Close(), fs.ErrClosed)
	if b := must2(v.ReadFile("log")); string(b) != "one,two,three" {
		t.Fatalf("%q", b)
	}

	f = must2(v.OpenFile("log", os.O_RDWR, 0))
	must2(f.Seek(-5, io.SeekEnd))
	if b := must2(io.ReadAll(f)); string(b) != "three" {
		t.Fatalf("%q", b)
	}
	must(t, v.Remove("log"))
	_, err = f.Write([]byte("x"))
	wantErr(t, err, fs.ErrNotExist)

	_, err = v.OpenFile("x", os.O_RDONLY, 0)
	wantErr(t, err, fs.ErrNotExist)
	must(t, v.WriteFile("x", nil, 0))
	_, err = v.OpenFile("x", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0)
	wantErr(t, err, fs.ErrExist)
	wantErr(t, v.Mkdir("x", 0), fs.ErrExist)
	wantErr(t, v.MkdirAll("x/y", 0), ErrNotDir)
	wantErr(t, v.WriteFile("/abs", nil, 0), fs.ErrInvalid)
	wantErr(t, v.WriteFile(strings.Repeat("n", 256), nil, 0), fs.ErrInvalid)
	must(t, v.WriteFile(strings.Repeat("n", 255), nil, 0))
	must(t, v.MkdirAll("d/e", 0))
	wantErr(t, v.Remove("d"), ErrNotEmpty)
	wantErr(t, v.Rename("d", "d/e/f"), fs.ErrInvalid)
	wantErr(t, v.Truncate("x", -1), fs.ErrInvalid)
	when := time.Date(2001, 2, 3, 4, 5, 6, 7, time.UTC)
	must(t, v.Chtimes("x", when, when))

	// A huge sparse file takes almost no space.
	must(t, v.Truncate("x", 1<<40))
	big := must2(v.OpenFile("x", os.O_RDWR, 0))
	must2(big.WriteAt([]byte("end"), 1<<40-3))
	must(t, big.Close())
	v = reopen(t, v, s, nil)
	big = must2(v.OpenFile("x", os.O_RDONLY, 0))
	b := make([]byte, 5)
	if n, err := big.ReadAt(b, 1<<40-5); n != 5 || err != nil || string(b) != "\x00\x00end" {
		t.Fatal(n, err, b)
	}
	must(t, v.Check())
	must(t, v.Close())
	_, err = v.ReadFile("x")
	wantErr(t, err, fs.ErrClosed)
}

func TestHandleAndTxOps(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, &Options{Commit: CommitOnSync})
	f := must2(v.Create("f"))
	must2(f.WriteString("0123456789"))
	must(t, f.Truncate(4))
	must2(f.WriteString("x"))
	must(t, f.Sync())
	d, err := OpenStorage(NewMemStorage(s.Bytes()), testKey, nil)
	must(t, err)
	must(t, verify(d, map[string][]byte{"f": []byte("0123\x00\x00\x00\x00\x00\x00x")}))

	when := time.Unix(1000, 5)
	must(t, v.Update(func(tx *Tx) error {
		g, err := tx.OpenFile("g", os.O_CREATE|os.O_RDWR, 0)
		must(t, err)
		must2(g.WriteString("abcdef"))
		must(t, g.Sync())
		must(t, g.Close())
		return errors.Join(tx.Truncate("g", 3), tx.Chtimes("g", when, when),
			tx.MkdirAll("a/b", 0), tx.WriteFile("a/b/c", []byte("c"), 0), tx.RemoveAll("a"))
	}))
	if m := must2(v.Stat("g")).ModTime(); !m.Equal(when) {
		t.Fatal(m)
	}
	must(t, v.Remove("f"))
	must(t, verify(v, map[string][]byte{"g": []byte("abc")}))
	must(t, v.Check())
}

func TestUnsupported(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	must(t, v.Close())
	image := s.Bytes()
	open := func(change func(h *header), readOnly bool) error {
		h := *v.hdr
		change(&h)
		keys, err := deriveWorkKeys(must2(sameMaster(&h)), h.uuid)
		must(t, err)
		st := NewMemStorage(bytes.Clone(image))
		must(t, writeHeader(st, h.encode(keys.header)))
		_, err = OpenStorage(st, testKey, &Options{ReadOnly: readOnly})
		return err
	}
	wantErr(t, open(func(h *header) { h.incompat = 1 }, true), ErrUnsupported)
	wantErr(t, open(func(h *header) { h.roCompat = 1 }, false), ErrUnsupported)
	must(t, open(func(h *header) { h.roCompat = 1 }, true))
	must(t, open(func(h *header) { h.compat = 1 }, false))
}

func sameMaster(h *header) ([]byte, error) {
	_, m, err := h.unlock(testKey, DefaultKDFLimit, 1<<40)
	return m, err
}

func TestCommitModes(t *testing.T) {
	t.Parallel()
	durable := func(s *MemStorage) bool {
		v, err := OpenStorage(NewMemStorage(s.Bytes()), testKey, nil)
		must(t, err)
		b, err := v.ReadFile("f")
		return err == nil && string(b) == "data"
	}
	for _, c := range []struct {
		mode                       CommitMode
		afterWrite, afterCloseFile bool
	}{{CommitOnSync, false, false}, {CommitOnClose, false, true}, {CommitEachWrite, true, true}} {
		v, s := newMem(t, 4*mib, &Options{Commit: c.mode})
		f := must2(v.Create("f"))
		must2(f.WriteString("data"))
		if durable(s) != c.afterWrite {
			t.Errorf("mode %d: wrong state after write", c.mode)
		}
		must(t, f.Close())
		if durable(s) != c.afterCloseFile {
			t.Errorf("mode %d: wrong state after close", c.mode)
		}
		must(t, v.Sync())
		if !durable(s) {
			t.Errorf("mode %d: not durable after sync", c.mode)
		}
	}
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 8*mib, &Options{Commit: CommitOnSync})
	must(t, v.WriteFile("keep", []byte("old"), 0)) // not committed yet
	var leaked *File
	func() {
		defer func() { recover() }()
		v.Update(func(tx *Tx) error {
			must(t, tx.WriteFile("keep", []byte("new"), 0))
			leaked = must2(tx.Create("lost"))
			panic("stop")
		})
	}()
	_, err := leaked.Write([]byte("x"))
	wantErr(t, err, fs.ErrClosed)
	must(t, verify(v, map[string][]byte{"keep": []byte("old")}))
	must(t, v.Update(func(tx *Tx) error {
		return errors.Join(tx.Rename("keep", "moved"), tx.Mkdir("dir", 0))
	}))
	v2, err := OpenStorage(NewMemStorage(s.Bytes()), testKey, nil)
	must(t, err)
	must(t, verify(v2, map[string][]byte{"moved": []byte("old"), "dir": nil}))
}

func TestKeys(t *testing.T) {
	t.Parallel()
	opt := &Options{KDF: fastKDF}
	s := NewMemStorage(nil)
	v, err := CreateStorage(s, 4*mib, Password("first"), opt)
	must(t, err)
	must(t, v.WriteFile("f", []byte("secret"), 0))
	oldHeader := must2(v.ExportHeader())
	before := s.Bytes()

	must(t, v.ChangePassword(Password("first"), Password("second")))
	wantErr(t, v.ChangePassword(Password("first"), Password("third")), ErrWrongKey)
	after := s.Bytes()
	for i := 0; i < len(before); i += blockSize {
		if a := uint64(i / blockSize); a != headerAddr[0] && a != headerAddr[1] && !bytes.Equal(before[i:i+blockSize], after[i:i+blockSize]) {
			t.Fatal("password change touched data")
		}
	}

	recovery, text := GenerateRecoveryKey()
	parsed, err := ParseRecoveryKey(strings.ToLower(text))
	must(t, err)
	if !bytes.Equal(parsed.secret, recovery.secret) {
		t.Fatal("recovery key text")
	}
	typo := []byte(text)
	typo[0] ^= 1
	_, err = ParseRecoveryKey(string(typo))
	wantErr(t, err, ErrInvalidKey)
	withFile, err := Password("pw").WithKeyFile(strings.NewReader("key file"))
	must(t, err)
	must2(v.AddKey(recovery))
	must2(v.AddKey(withFile))
	raw := must2(v.AddKey(testKey))
	_, err = v.AddKey(testKey)
	wantErr(t, err, ErrKeyExists)
	must(t, v.Close())

	open := func(k Key) error {
		v, err := OpenStorage(s, k, opt)
		if err != nil {
			return err
		}
		b, err := v.ReadFile("f")
		if err == nil && string(b) != "secret" {
			err = errors.New("wrong content")
		}
		return errors.Join(err, v.Close())
	}
	for _, k := range []Key{Password("second"), parsed, withFile, testKey} {
		must(t, open(k))
	}
	wantErr(t, open(Password("first")), ErrWrongKey)
	wantErr(t, open(Password("pw")), ErrWrongKey)
	wantErr(t, open(Password("")), ErrInvalidKey)

	v, err = OpenStorage(s, testKey, opt)
	must(t, err)
	must(t, v.RemoveKey(raw))
	for len(must2(v.Keys())) > 1 {
		must(t, v.RemoveKey(must2(v.Keys())[1].Slot))
	}
	wantErr(t, v.RemoveKey(must2(v.Keys())[0].Slot), ErrLastKey)
	must(t, v.Close())
	wantErr(t, open(testKey), ErrWrongKey)

	// The old header brings the old password back.
	must(t, RestoreHeader(s, oldHeader))
	must(t, open(Password("first")))
	other := NewMemStorage(nil)
	must2(CreateStorage(other, 4*mib, testKey, nil))
	wantErr(t, RestoreHeader(other, oldHeader), ErrInvalidOption)

	strict := &Options{KDFLimit: KDFParams{Time: 1, Memory: 7, Threads: 1}}
	_, err = OpenStorage(s, Password("first"), strict)
	wantErr(t, err, ErrKDFLimit)
}

func TestHeaderCopies(t *testing.T) {
	t.Parallel()
	opt := &Options{KDF: fastKDF}
	s := NewMemStorage(nil)
	v, err := CreateStorage(s, 4*mib, Password("old"), opt)
	must(t, err)
	oldImage := s.Bytes()
	must(t, v.ChangePassword(Password("old"), Password("new")))
	must(t, v.Close())
	image := s.Bytes()
	at := func(i int) int { return int(headerAddr[i]) * blockSize }

	// A password change was cut short between the copies: the old password no longer works.
	half := bytes.Clone(image)
	copy(half[at(1):at(1)+blockSize], oldImage[at(1):])
	hs := NewMemStorage(half)
	_, err = OpenStorage(hs, Password("old"), opt)
	wantErr(t, err, ErrWrongKey)
	v, err = OpenStorage(hs, Password("new"), opt)
	must(t, err)
	must(t, v.Close())
	if b := hs.Bytes(); !bytes.Equal(b[:blockSize], b[at(1):at(1)+blockSize]) {
		t.Fatal("second header copy was not repaired")
	}

	// Any single copy may be damaged.
	for i := range 2 {
		b := bytes.Clone(image)
		clear(b[at(i) : at(i)+blockSize])
		v, err := OpenStorage(NewMemStorage(b), Password("new"), opt)
		must(t, err)
		must(t, v.Close())
	}
	b := bytes.Clone(image)
	b[at(0)+100]++
	b[at(1)+100]++
	_, err = OpenStorage(NewMemStorage(b), Password("new"), opt)
	wantErr(t, err, ErrCorrupted)
	_, err = OpenStorage(NewMemStorage(make([]byte, 4*mib)), Password("new"), opt)
	wantErr(t, err, ErrNotImage)
	_, err = OpenStorage(NewMemStorage(image[:3*mib]), Password("new"), opt)
	wantErr(t, err, ErrCorrupted)
}

// TestTamper damages one used block at a time: Check must notice every one.
func TestTamper(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 8*mib, nil)
	r := newRand(5)
	for i := range 60 {
		must(t, v.WriteFile(fmt.Sprint("file", i), pattern(r, i*400), 0))
	}
	must(t, v.WriteFile("big", pattern(r, 1300<<10), 0))
	must(t, v.Close())
	image := s.Bytes()
	v, err := OpenStorage(NewMemStorage(bytes.Clone(image)), testKey, nil)
	must(t, err)
	tried, repaired := 0, 0
	for a := uint64(0); a < v.alloc.blocks; a++ {
		if v.alloc.used[a/16]>>(a%16)&1 == 0 || slices.Contains(reservedAddr[:], a) || r.IntN(4) != 0 {
			continue
		}
		tried++
		b := bytes.Clone(image)
		b[a*blockSize+uint64(r.IntN(blockSize))] ^= 1 << r.IntN(8)
		bad, err := OpenStorage(NewMemStorage(b), testKey, nil)
		if err == nil {
			err = bad.Check()
		}
		// Metadata is repaired from the second copy, data is not.
		if err == nil && must2(bad.Stats()).Repaired == 1 {
			must(t, bad.Close())
			if !bytes.Equal(bad.io.s.(*MemStorage).Bytes()[a*blockSize:(a+1)*blockSize], image[a*blockSize:(a+1)*blockSize]) {
				t.Fatalf("block %d repaired incorrectly", a)
			}
			repaired++
		} else if !errors.Is(err, ErrCorrupted) {
			t.Fatalf("block %d: %v", a, err)
		}
	}
	if tried < 50 || repaired == 0 || repaired == tried {
		t.Fatal("too few blocks tried")
	}
}

func TestSplitBlocks(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 8*mib, &Options{Commit: CommitOnSync})
	r := newRand(9)
	model := map[string][]byte{}
	var names []string
	for i := 0; ; i++ {
		name, b := fmt.Sprintf("s%04d", i), pattern(r, blockSize)
		if err := v.WriteFile(name, b, 0); errors.Is(err, ErrNoSpace) {
			v.Remove(name)
			break
		} else {
			must(t, err)
		}
		model[name] = b
		names = append(names, name)
	}
	must(t, v.Sync())
	for i, n := range names {
		if i%16 != 0 {
			must(t, v.Remove(n))
			delete(model, n)
		}
	}
	must(t, v.Sync())
	big := pattern(r, 3*mib)
	must(t, v.WriteFile("big", big, 0))
	must(t, v.Sync())
	split := 0
	st := must2(v.peek(must2(v.walk("big")).ino))
	for i := range uint64(3 * mib / largeBlockSize) {
		if must2(v.mapGet(&st.m, i)).typ == typeSplit {
			split++
		}
	}
	if split == 0 {
		t.Fatal("no split blocks, the test does not test anything")
	}
	v = reopen(t, v, s, nil)
	model["big"] = big
	must(t, v.Check())
	must(t, verify(v, model))
	must(t, v.Truncate("big", 2*mib+12345))
	model["big"] = big[:2*mib+12345]
	must(t, v.Check())
	must(t, verify(v, model))
	must(t, v.Remove("big"))
	must(t, v.Check())
}

// TestWriteErrors checks that a storage error does not damage what was written.
func TestWriteErrors(t *testing.T) {
	t.Parallel()
	for left := range 40 {
		v, s := newMem(t, 4*mib, nil)
		must(t, v.WriteFile("f", []byte("old"), 0))
		must(t, v.Close())
		fs := &faultyStorage{s, left}
		v, err := OpenStorage(fs, testKey, nil)
		if left < 6 {
			// Opening writes four blocks and calls Sync twice.
			wantErr(t, err, io.ErrClosedPipe)
		} else {
			must(t, err)
			err = v.WriteFile("f", make([]byte, 20_000), 0)
			if err != nil {
				err = v.Mkdir("d", 0)
				wantErr(t, err, ErrFailed)
				if _, err := v.ReadFile("f"); err != nil {
					t.Fatal("reads must keep working:", err)
				}
			}
			_ = v.Close()
		}
		v, err = OpenStorage(s, testKey, nil)
		must(t, err)
		must(t, v.Check())
		if b := must2(v.ReadFile("f")); string(b) != "old" && len(b) != 20_000 {
			t.Fatalf("left %d: %d bytes", left, len(b))
		}
	}
}

func TestFileStorage(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "disk.img")
	v, err := Create(p, 4*mib, testKey, &Options{Fill: FillRandom})
	must(t, err)
	must(t, v.WriteFile("f", []byte("data"), 0))
	_, err = Open(p, testKey, nil)
	wantErr(t, err, ErrLocked)
	_, err = Create(p, 4*mib, testKey, nil)
	wantErr(t, err, fs.ErrExist)
	must(t, v.Close())

	a, err := Open(p, testKey, &Options{ReadOnly: true})
	must(t, err)
	b, err := Open(p, testKey, &Options{ReadOnly: true})
	must(t, err)
	wantErr(t, a.WriteFile("g", nil, 0), ErrReadOnly)
	must(t, a.Check())
	must(t, verify(b, map[string][]byte{"f": []byte("data")}))
	must(t, a.Close())
	must(t, b.Close())
	bad := filepath.Join(t.TempDir(), "bad.img")
	_, err = Create(bad, 1000, testKey, nil)
	wantErr(t, err, ErrInvalidOption)
	if _, err := os.Stat(bad); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("failed Create left a file")
	}
}

func TestConcurrent(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 16*mib, &Options{Commit: CommitOnSync, CacheSize: 1 << 18})
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Go(func() {
			r := newRand(uint64(g))
			name := fmt.Sprint("f", g)
			for i := range 25 {
				b := pattern(r, r.IntN(100_000))
				if err := v.WriteFile(name, b, 0); err != nil {
					t.Error(err)
					return
				}
				got, err := v.ReadFile(name)
				if err != nil || !bytes.Equal(got, b) {
					t.Error("read back", err)
				}
				if _, err := v.ReadFile(fmt.Sprint("f", (g+1)%6)); err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Error(err)
				}
				if i%10 == g {
					err = v.Update(func(tx *Tx) error { return tx.WriteFile("shared", b, 0) })
					if err != nil {
						t.Error(err)
					}
				}
				if _, err := v.ReadDir("."); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	v = reopen(t, v, s, nil)
	must(t, v.Check())
}

func BenchmarkWrite(b *testing.B) {
	v, _ := newMem(b, 32*mib, &Options{Commit: CommitOnSync})
	data := make([]byte, 8*mib)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		must(b, v.WriteFile("f", data, 0))
	}
}

func BenchmarkRead(b *testing.B) {
	v, _ := newMem(b, 32*mib, &Options{CacheSize: -1})
	data := make([]byte, 8*mib)
	must(b, v.WriteFile("f", data, 0))
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		must2(v.ReadFile("f"))
	}
}

// The magic values are part of the format and do not follow the project name.
func TestMagic(t *testing.T) {
	t.Parallel()
	_, s := newMem(t, 4*mib, nil)
	b := s.Bytes()
	for _, a := range headerAddr {
		if got := string(b[a*blockSize:][:8]); got != "VDRV\x00\x00\x00\x00" {
			t.Errorf("header magic %q", got)
		}
	}
	for _, a := range superAddr[1] { // a new image has generation 1
		if got := string(b[a*blockSize:][:8]); got != "VDRVSUP\x00" {
			t.Errorf("superblock magic %q", got)
		}
	}
	b[0], b[headerAddr[1]*blockSize] = 'X', 'X'
	_, err := OpenStorage(NewMemStorage(b), testKey, nil)
	wantErr(t, err, ErrNotImage)
}
