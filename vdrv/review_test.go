package vdrv

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Tests for the bugs found while reviewing the architecture.

// The process died after writing the superblock but before Sync. The image was
// reopened while the OS cache was intact, writing began, and the power failed.
func TestReopenBeforeSync(t *testing.T) {
	t.Parallel()
	for seed := range uint64(10) {
		s := &logStorage{MemStorage: NewMemStorage(nil)}
		v, err := CreateStorage(s, 4*mib, testKey, nil)
		must(t, err)
		r := newRand(seed)
		for i := range 10 {
			must(t, v.WriteFile(fmt.Sprint(i), pattern(r, 9000), 0))
		}
		durable := s.Bytes()
		s.events = nil
		must(t, v.WriteFile("0", pattern(r, 9000), 0))
		// Neither copy of the superblock reached the disk.
		for _, e := range s.events {
			if e.data == nil {
				break
			}
			copy(durable[e.off:], e.data)
		}
		s2 := &logStorage{MemStorage: NewMemStorage(s.Bytes())}
		v2, err := OpenStorage(s2, testKey, nil)
		must(t, err)
		n := len(s2.events)
		if n == 0 || s2.events[n-1].data != nil {
			t.Fatal("open must sync before anything is written")
		}
		copy(durable, s.Bytes()) // the effect of that Sync
		must(t, v2.WriteFile("1", pattern(r, 9000), 0))
		for _, e := range s2.events[n:] {
			if e.data == nil {
				break
			}
			copy(durable[e.off:], e.data)
		}
		v3, err := OpenStorage(NewMemStorage(durable), testKey, nil)
		must(t, err)
		must(t, v3.Check())
	}
}

// Sync failed after a superblock or a header was written. The OS cache keeps the
// new data and considers it written, while the disk has the old. Opening the image
// again must put on the disk what it shows.
func TestReopenAfterFailedSync(t *testing.T) {
	t.Parallel()
	r := newRand(1)
	s := NewMemStorage(nil)
	v, err := CreateStorage(s, 4*mib, testKey, &Options{KDF: fastKDF})
	must(t, err)
	must2(v.AddKey(passwordN(0)))
	must(t, v.WriteFile("f", []byte("old"), 0))
	must(t, v.Close())
	for fail := 1; fail <= 2; fail++ {
		for name, change := range map[string]func(v *Volume) error{
			"commit":   func(v *Volume) error { return v.WriteFile("f", []byte("new"), 0) },
			"password": func(v *Volume) error { return v.ChangePassword(passwordN(0), passwordN(1)) },
		} {
			d := newCrashDisk(r, s.Bytes())
			v, err := OpenStorage(d, testKey, nil)
			must(t, err)
			disk := bytes.Clone(d.durable)
			d.failSync = fail
			wantErr(t, change(v), errDisk)
			if fail == 1 {
				d.durable = disk // nothing arrived
			} else {
				// Only what the first Sync covered arrived. For a commit that
				// is the data without the superblock.
				for _, a := range reservedAddr {
					if name == "commit" || a == headerAddr[1] {
						copy(d.durable[a*blockSize:], disk[a*blockSize:(a+1)*blockSize])
					}
				}
			}
			_ = v.Close()
			v, err = OpenStorage(d, testKey, nil)
			must(t, err)
			for _, img := range [][]byte{d.cache.Bytes(), d.durable} {
				if !bytes.Equal(img[:3*blockSize], d.durable[:3*blockSize]) ||
					!bytes.Equal(img[256*blockSize:259*blockSize], d.durable[256*blockSize:259*blockSize]) {
					t.Errorf("%s, Sync %d: the disk differs from what was opened", name, fail)
				}
			}
			must(t, v.Close())
		}
	}
}

func TestReplace(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 8*mib, nil)
	snapshot := func() map[string]string {
		d, err := OpenStorage(NewMemStorage(s.Bytes()), testKey, nil)
		must(t, err)
		must(t, d.Check())
		if n := len(must2(d.list(orphanIno))); n != 0 {
			t.Fatalf("%d orphans after open", n)
		}
		out := map[string]string{}
		for _, e := range must2(d.ReadDir(".")) {
			out[e.Name()] = string(must2(d.ReadFile(e.Name())))
		}
		return out
	}
	must(t, v.WriteFile("config", []byte("old"), 0))
	reader := must2(v.OpenFile("config", os.O_RDONLY, 0))
	f := must2(v.Replace("config"))
	must2(f.Write(make([]byte, 100_000)))
	must2(f.WriteString("new"))
	must(t, v.WriteFile("other", nil, 0)) // a commit in the middle of writing
	if got := snapshot(); len(got) != 2 || got["config"] != "old" {
		t.Fatal("half-written file is visible")
	}
	must(t, f.Close())
	if got := snapshot(); len(got["config"]) != 100_003 {
		t.Fatal("replacement is not durable")
	}
	b := make([]byte, 3)
	must2(reader.ReadAt(b, 100_000))
	if string(b) != "new" {
		t.Fatal("open handle does not see the new content")
	}

	f = must2(v.Replace("config"))
	must2(f.WriteString("unwanted"))
	must(t, f.Discard())
	wantErr(t, f.Close(), fs.ErrClosed)
	f = must2(v.Replace("fresh"))
	must2(f.WriteString("fresh"))
	must(t, f.Close())
	if got := snapshot(); len(got) != 3 || got["fresh"] != "fresh" || len(got["config"]) != 100_003 {
		t.Fatal("wrong content after discard")
	}
	must(t, v.Mkdir("dir", 0))
	wantErr(t, v.WriteFile("dir", nil, 0), ErrIsDir)
	// A directory appeared while the file was being written.
	f = must2(v.Replace("late"))
	must(t, v.Mkdir("late", 0))
	wantErr(t, f.Close(), ErrIsDir)
	wantErr(t, v.WriteFile("other", make([]byte, 8*mib), 0), ErrNoSpace)
	if b := must2(v.ReadFile("other")); len(b) != 0 {
		t.Fatal("failed replacement changed the file")
	}
	if n := len(must2(v.list(orphanIno))); n != 0 {
		t.Fatalf("%d orphans left", n)
	}
	must(t, v.Check())
}

// Many small files in one transaction must not run into the space estimate.
func TestBigUpdate(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	model := map[string][]byte{}
	must(t, v.Update(func(tx *Tx) error {
		for i := range 2000 {
			name := fmt.Sprintf("%04d", i)
			model[name] = bytes.Repeat([]byte{byte(i)}, 300)
			if err := tx.WriteFile(name, model[name], 0); err != nil {
				return fmt.Errorf("file %d: %w", i, err)
			}
		}
		return nil
	}))
	v = reopen(t, v, s, nil)
	must(t, v.Check())
	must(t, verify(v, model))
	wantErr(t, v.Update(func(tx *Tx) error {
		if err := tx.RemoveAll("0001"); err != nil {
			return err
		}
		return tx.WriteFile("big", make([]byte, 4*mib), 0)
	}), ErrNoSpace)
	must(t, v.Check())
	must(t, verify(v, model))
}

func TestReadFileLimit(t *testing.T) {
	t.Parallel()
	v, _ := newMem(t, 4*mib, nil)
	must(t, v.WriteFile("h", nil, 0))
	must(t, v.Truncate("h", 1<<59))
	_, err := v.ReadFile("h")
	wantErr(t, err, ErrTooLarge)
}

// TestLoseCopies destroys one copy of every metadata block and superblock.
func TestLoseCopies(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 8*mib, nil)
	r := newRand(3)
	model := map[string][]byte{"big": pattern(r, 2*mib)}
	for i := range 200 {
		model[fmt.Sprint("file", i)] = pattern(r, i*50)
	}
	must(t, v.Update(func(tx *Tx) error {
		for n, b := range model {
			if err := tx.WriteFile(n, b, 0); err != nil {
				return err
			}
		}
		return nil
	}))
	var refs []ref
	near := 0
	must(t, v.check(func(r ref, typ blockType) {
		if typ == typeData {
			return
		}
		refs = append(refs, r)
		if d := int64(r.addr) - int64(r.mirror); d < mirrorDistance && d > -mirrorDistance {
			near++
		}
	}))
	if len(refs) < 5 || near > 0 {
		t.Fatalf("%d metadata blocks, %d with copies too close", len(refs), near)
	}
	must(t, v.Close())
	image := s.Bytes()
	for which := range 3 { // first copy, second copy, random
		b := bytes.Clone(image)
		kill := func(a uint64) { rand.NewChaCha8([32]byte{1}).Read(b[a*blockSize : (a+1)*blockSize]) }
		pick := func(x, y uint64) {
			if which == 0 || which == 2 && r.IntN(2) == 0 {
				kill(x)
			} else {
				kill(y)
			}
		}
		for _, x := range refs {
			pick(x.addr, x.mirror)
		}
		pick(superAddr[0][0], superAddr[0][1])
		pick(superAddr[1][0], superAddr[1][1])
		pick(headerAddr[0], headerAddr[1])
		ro, err := OpenStorage(NewMemStorage(bytes.Clone(b)), testKey, &Options{ReadOnly: true})
		must(t, err)
		must(t, verify(ro, model))
		wantErr(t, ro.Check(), ErrCorrupted)

		ms := NewMemStorage(b)
		d, err := OpenStorage(ms, testKey, nil)
		must(t, err)
		must(t, d.Check())
		if n := must2(d.Stats()).Repaired; n != int64(len(refs)) {
			t.Fatalf("repaired %d of %d", n, len(refs))
		}
		must(t, verify(d, model))
		must(t, d.Close())
		d, err = OpenStorage(ms, testKey, nil)
		must(t, err)
		must(t, d.Check())
		if must2(d.Stats()).Repaired != 0 {
			t.Fatal("repair did not last")
		}
	}
}

func TestBackupAndGeneration(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, &Options{Commit: CommitOnSync})
	must(t, v.WriteFile("f", []byte("one"), 0))
	must(t, v.Sync())
	old, oldGen := s.Bytes(), v.Generation()

	// The backup is taken while another goroutine writes.
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				if err := v.WriteFile("busy", bytes.Repeat([]byte{byte(i)}, 9000), 0); err != nil {
					t.Error(err)
					return
				}
				if i%3 == 0 {
					must2(0, v.Sync())
				}
			}
		}
	}()
	p := filepath.Join(t.TempDir(), "backup.img")
	for range 10 {
		var buf bytes.Buffer
		must(t, v.BackupTo(&buf))
		d, err := OpenStorage(NewMemStorage(buf.Bytes()), testKey, nil)
		must(t, err)
		must(t, d.Check())
	}
	must(t, v.Backup(p))
	close(stop)
	<-done
	wantErr(t, v.Backup(p), fs.ErrExist)
	d, err := Open(p, testKey, nil)
	must(t, err)
	must(t, d.Check())
	if b := must2(d.ReadFile("f")); string(b) != "one" {
		t.Fatalf("%q", b)
	}
	must(t, d.Close())

	gen := v.Generation()
	if gen <= oldGen {
		t.Fatal("generation did not grow")
	}
	must(t, v.Close())
	_, err = OpenStorage(NewMemStorage(old), testKey, &Options{MinGeneration: gen})
	wantErr(t, err, ErrRollback)
	_, err = OpenStorage(s, testKey, &Options{MinGeneration: gen})
	must(t, err)
}

// evilAEAD damages metadata before encryption: this is what an image built by an
// attacker who knows the key looks like.
type evilAEAD struct {
	cipher.AEAD
	r *rand.Rand
}

func (e evilAEAD) Seal(dst, nonce, plain, aad []byte) []byte {
	if blockType(aad[16+14]) != typeData && e.r.IntN(6) == 0 {
		plain = bytes.Clone(plain)
		for range 1 + e.r.IntN(4) {
			i := e.r.IntN(len(plain))
			for plain[i] == 0 && e.r.IntN(50) != 0 { // mostly damage bytes that are in use
				i = e.r.IntN(len(plain))
			}
			plain[i] = byte(e.r.Uint32())
		}
	}
	return e.AEAD.Seal(dst, nonce, plain, aad)
}

func TestHostileImage(t *testing.T) {
	for shard := range uint64(4) {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			t.Parallel()
			hostileImages(t, shard*1000, 40)
		})
	}
}

func hostileImages(t *testing.T, first, count uint64) {
	opened, broken := 0, 0
	for seed := first; seed < first+count; seed++ {
		r := newRand(seed)
		v, s := newMem(t, 4*mib, &Options{CacheSize: -1, Commit: CommitOnSync})
		for i := range 60 {
			must(t, v.MkdirAll(fmt.Sprintf("d%d/e", i%7), 0))
			must(t, v.WriteFile(fmt.Sprintf("d%d/%d", i%7, i), pattern(r, i*100), 0))
		}
		must(t, v.WriteFile("big", pattern(r, 1100<<10), 0))
		v.io.aead = evilAEAD{v.io.aead, r}
		_ = v.Close()

		finished := make(chan struct{})
		timer := time.AfterFunc(20*time.Second, func() {
			select {
			case <-finished:
			default:
				panic(fmt.Sprint("hang on seed ", seed))
			}
		})
		d, err := OpenStorage(s, testKey, nil)
		if err == nil {
			opened++
			if d.Check() != nil {
				broken++
			}
			n := 0
			_ = fs.WalkDir(d, ".", func(p string, e fs.DirEntry, err error) error {
				if n++; n > 500 {
					return fs.SkipAll
				}
				if err == nil && !e.IsDir() {
					_, _ = d.ReadFile(p)
				}
				return nil
			})
			for i := range 60 {
				p := fmt.Sprintf("d%d/%d", i%7, i)
				switch i % 5 {
				case 0:
					_ = d.Remove(p)
				case 1:
					_ = d.Truncate(p, int64(r.IntN(9000)))
				case 2:
					_ = d.WriteFile(p, make([]byte, 5000), 0)
				case 3:
					_ = d.Rename(p, fmt.Sprintf("d%d/e/x", i%6))
				default:
					_ = d.Update(func(tx *Tx) error { return errors.Join(tx.Remove(p), io.EOF) })
				}
			}
			_ = d.Truncate("big", 70_000)
			for i := range 7 {
				_ = d.RemoveAll(fmt.Sprint("d", i))
			}
			_ = d.Close()
		}
		close(finished)
		timer.Stop()
	}
	if opened < 5 || broken < 5 {
		t.Fatalf("opened %d, broken %d: the test is too weak", opened, broken)
	}
}

// A reference with an invalid address gives an error when the file is removed,
// and the state on disk stays as it was.
func TestInvalidReference(t *testing.T) {
	t.Parallel()
	for _, r := range []ref{
		{addr: 1 << 40, size: blockSize, typ: typeData},                 // past the end of the image
		{addr: 1023, size: largeBlockSize, typ: typeData},               // not a multiple of 16
		{addr: headerAddr[1], size: blockSize, typ: typeData},           // header
		{addr: 500, size: 0, typ: typeData},                             // unknown size
		{addr: 1 << 40, mirror: 1 << 41, size: blockSize, typ: typeMap}, // wrong type
	} {
		v, s := newMem(t, 4*mib, nil)
		must(t, v.WriteFile("f", make([]byte, 5000), 0))
		e := must2(v.walk("f"))
		n := must2(v.inode(e.ino))
		r.key, r.gen = currentKeyID, 1
		n.root, n.height = r, 0
		must(t, v.setInode(e.ino, n))
		must(t, v.commit())
		wantErr(t, v.Remove("f"), ErrCorrupted)
		wantErr(t, v.Mkdir("d", 0), ErrFailed)
		_ = v.Close()
		v, err := OpenStorage(s, testKey, nil)
		must(t, err)
		if _, err := v.Stat("f"); err != nil {
			t.Fatal(err)
		}
	}
}
