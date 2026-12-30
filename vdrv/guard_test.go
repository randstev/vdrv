package vdrv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// TestKDFTotal checks the limit on the work for all slots together.
func TestKDFTotal(t *testing.T) {
	t.Parallel()
	own := &Options{KDF: KDFParams{1, 64, 1}, KDFLimit: KDFParams{1, 64, 1}}
	s := NewMemStorage(nil)
	v, err := CreateStorage(s, 4*mib, passwordN(0), own)
	must(t, err)
	for i := 1; i < 7; i++ {
		must2(v.AddKey(passwordN(i)))
	}
	must2(v.AddKey(testKey))
	must(t, v.Close())
	open := func(k Key, o *Options) error {
		v, err := OpenStorage(s, k, o)
		if err == nil {
			err = v.Close()
		}
		return err
	}
	// The options an image was made with always open all of its slots.
	for i := range 7 {
		must(t, open(passwordN(i), own))
	}
	wantErr(t, open(passwordN(9), own), ErrWrongKey)
	// Others allow four slots of this cost.
	other := &Options{KDF: fastKDF, KDFLimit: KDFParams{4, 64, 1}}
	for i := range 7 {
		if err := open(passwordN(i), other); i < 4 {
			must(t, err)
		} else {
			wantErr(t, err, ErrKDFLimit)
		}
	}
	wantErr(t, open(passwordN(9), other), ErrKDFLimit)
	must(t, open(testKey, other)) // costs nothing

	// A key that these options would later skip is refused.
	v, err = CreateStorage(NewMemStorage(nil), 4*mib, passwordN(0), own)
	must(t, err)
	for i := 1; i < 4; i++ {
		must2(v.AddKey(passwordN(i)))
	}
	v.opt.KDF, v.opt.KDFLimit = fastKDF, KDFParams{4, 64, 1}
	wantErr(t, second(v.AddKey(passwordN(4))), ErrKDFLimit)
	must(t, v.RemoveKey(3))
	must2(v.AddKey(passwordN(4)))

	if w := (&Options{KDF: DefaultKDF, KDFLimit: DefaultKDFLimit}).kdfWork(); w < slotCount*DefaultKDF.work() || w > 16*1024*1024 {
		t.Errorf("default limit is %d", w)
	}
}

func TestMaxSize(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 8*mib, nil)
	must(t, v.Close())
	for size, want := range map[int64]error{0: nil, 8 * mib: nil, 9 * mib: nil, 8*mib - 1: ErrImageTooLarge, 1: ErrImageTooLarge, -1: ErrInvalidOption} {
		_, err := OpenStorage(s, testKey, &Options{MaxSize: size, ReadOnly: true})
		if !errors.Is(err, want) {
			t.Errorf("limit %d: %v", size, err)
		}
	}
	wantErr(t, second(OpenStorage(s, RawKey(make([]byte, keySize)), &Options{MaxSize: 1})), ErrWrongKey)
}

// TestMasterKeyNumber opens a slot that holds a master key of a later version.
func TestMasterKeyNumber(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	h := *v.hdr
	slot := &h.slots[0]
	binary.LittleEndian.PutUint16(slot[2:], currentKeyID+1)
	aead := must2(chacha20poly1305.NewX(must2(slot.deriveKey(testKey))))
	copy(slot.box(), aead.Seal(nil, slot.nonce(), v.master, slot.aad(h.uuid, 0)))
	must(t, writeHeader(s, h.encode(v.keys.header)))
	wantErr(t, second(OpenStorage(s, testKey, nil)), ErrUnsupported)
}

// TestInsideUpdate uses the image inside its own transaction. Every method must
// return an error at once instead of waiting forever.
func TestInsideUpdate(t *testing.T) {
	t.Parallel()
	v, _ := newMem(t, 4*mib, nil)
	other, _ := newMem(t, 4*mib, nil)
	must(t, v.WriteFile("f", []byte("text"), 0))
	f := must2(v.Create("open"))
	r := must2(v.Replace("f"))
	must2(r.Write([]byte("new")))
	path := filepath.Join(t.TempDir(), "backup.img")
	err := v.Update(func(tx *Tx) error {
		gen := v.Generation()
		for name, err := range map[string]error{
			"ReadFile": second(v.ReadFile("f")), "WriteFile": v.WriteFile("f", nil, 0), "Open": second(v.Open("f")),
			"Create": second(v.Create("x")), "Replace": second(v.Replace("x")), "Stat": second(v.Stat("f")),
			"ReadDir": second(v.ReadDir(".")), "Mkdir": v.Mkdir("d", 0), "MkdirAll": v.MkdirAll("d", 0),
			"Remove": v.Remove("f"), "RemoveAll": v.RemoveAll("f"), "Rename": v.Rename("f", "g"),
			"Truncate": v.Truncate("f", 0), "Chtimes": v.Chtimes("f", time.Now(), time.Now()),
			"Sync": v.Sync(), "Close": v.Close(), "Check": v.Check(), "Stats": second(v.Stats()), "Keys": second(v.Keys()),
			"AddKey": second(v.AddKey(passwordN(1))), "ExportHeader": second(v.ExportHeader()),
			"BackupTo": v.BackupTo(io.Discard), "Backup": v.Backup(path),
			"CopyTo": v.CopyTo(other), "CopyTo from another": other.CopyTo(v),
			"Update":     v.Update(func(*Tx) error { return nil }),
			"File.Read":  second(f.Read(make([]byte, 1))),
			"File.Write": second(f.Write([]byte("x"))), "File.Stat": second(f.Stat()), "File.Sync": f.Sync(),
			"File.Truncate": f.Truncate(0), "File.Close": f.Close(), "Discard": r.Discard(), "Replace.Close": r.Close(),
		} {
			if !errors.Is(err, ErrInUpdate) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if gen == 0 {
			t.Error("no generation")
		}
		// Another goroutine just waits for its turn.
		go func() { _ = v.Mkdir("waited", 0) }()
		return tx.WriteFile("tx", []byte("tx"), 0)
	})
	must(t, err)
	for range 1000 {
		if _, err = v.Stat("waited"); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	must(t, err)
	// Nothing was done, so everything still works.
	must2(f.Write([]byte("x")))
	must(t, f.Close())
	must(t, r.Close())
	if b := must2(v.ReadFile("f")); string(b) != "new" {
		t.Errorf("%q", b)
	}
	must(t, v.Check())

	// The mark is removed even if the function panics or fails.
	func() {
		defer func() { _ = recover() }()
		_ = v.Update(func(*Tx) error { panic("x") })
	}()
	must(t, v.Mkdir("after panic", 0))
}

// Many goroutines compete for the image while transactions run: nobody may get
// ErrInUpdate by mistake.
func TestNoFalseInUpdate(t *testing.T) {
	t.Parallel()
	v, _ := newMem(t, 4*mib, &Options{Commit: CommitOnSync})
	must(t, v.WriteFile("f", []byte("text"), 0))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 300 {
				var err error
				switch (i + j) % 4 {
				case 0:
					err = v.Update(func(tx *Tx) error { return tx.WriteFile(fmt.Sprint(i), []byte("x"), 0) })
				case 1:
					err = v.WriteFile(fmt.Sprint(i), []byte("y"), 0)
				default:
					_, err = v.ReadFile("f")
				}
				if err != nil {
					t.Errorf("%d, %d: %v", i, j, err)
					return
				}
			}
		})
	}
	wg.Wait()
	must(t, v.Check())
}

func TestCopyTo(t *testing.T) {
	t.Parallel()
	for seed := range uint64(6) {
		opt := &Options{Commit: CommitOnSync}
		v, s := newMem(t, 24*mib, opt)
		w := &world{r: newRand(seed), v: v, model: map[string][]byte{}, maxSize: 1500 << 10}
		for range 150 {
			must(t, w.step())
		}
		when := time.Unix(1_000_000_000, 5)
		must(t, v.Mkdir("dated", 0))
		must(t, v.WriteFile("dated/file", []byte("x"), 0))
		must(t, v.Chtimes("dated/file", when, when))
		must(t, v.Chtimes("dated", when, when))
		w.model["dated"], w.model["dated/file"] = nil, []byte("x")
		must(t, v.WriteFile("sparse", nil, 0))
		must(t, v.Truncate("sparse", 1<<45))
		f := must2(v.OpenFile("sparse", 1, 0))
		must2(f.WriteAt([]byte("middle"), 1<<40+77))
		must(t, f.Close())
		unfinished := must2(v.Replace("unfinished"))
		must2(unfinished.Write([]byte("x")))
		if seed%2 == 0 { // otherwise the source has uncommitted changes
			v = reopen(t, v, s, opt)
		}

		// Another size, also smaller.
		dst, d := newMem(t, []int64{20, 40}[seed%2]*mib, nil)
		must(t, v.CopyTo(dst))
		wantErr(t, v.CopyTo(dst), ErrNotEmpty)
		dst = reopen(t, dst, d, nil)
		must(t, dst.Check())
		g := must2(dst.OpenFile("sparse", 0, 0))
		b := make([]byte, 8)
		must2(g.ReadAt(b, 1<<40+76))
		if n := must2(g.Stat()).Size(); n != 1<<45 || string(b) != "\x00middle\x00" {
			t.Errorf("sparse file: size %d, %q", n, b)
		}
		must(t, g.Close())
		for _, n := range []string{"dated", "dated/file"} {
			if m := must2(dst.Stat(n)).ModTime(); !m.Equal(when) {
				t.Errorf("%s: %v", n, m)
			}
		}
		if len(must2(dst.list(orphanIno))) != 0 {
			t.Error("an unfinished file was copied")
		}
		if bytes.Equal(dst.master, v.master) {
			t.Error("the master key is the same")
		}
		for _, x := range []*Volume{v, dst} {
			must(t, x.Remove("sparse"))
			must(t, verify(x, w.model))
		}
	}
}

func TestCopyToErrors(t *testing.T) {
	t.Parallel()
	v, _ := newMem(t, 16*mib, nil)
	must(t, v.MkdirAll("a/b", 0))
	must(t, v.WriteFile("a/b/big", pattern(newRand(1), 8*mib), 0))
	wantErr(t, v.CopyTo(v), ErrInvalidOption)

	// Too small: nothing is left behind.
	small, _ := newMem(t, 6*mib, nil)
	used := must2(small.Stats()).Used
	wantErr(t, v.CopyTo(small), ErrNoSpace)
	must(t, small.Check())
	if len(must2(small.ReadDir("."))) != 0 || must2(small.Stats()).Used != used {
		t.Error("a failed copy left something")
	}
	must(t, small.WriteFile("still", []byte("works"), 0))

	dst, s := newMem(t, 16*mib, nil)
	must(t, dst.Close())
	wantErr(t, v.CopyTo(dst), fs.ErrClosed)
	dst = must2(OpenStorage(s, testKey, &Options{ReadOnly: true}))
	wantErr(t, v.CopyTo(dst), ErrReadOnly)
	dst, _ = newMem(t, 16*mib, nil)
	must(t, v.Close())
	wantErr(t, v.CopyTo(dst), fs.ErrClosed)
}

// TestReferenceBomb builds images where one node is referenced many times at
// every level. Walking all paths would take longer than the universe exists.
func TestReferenceBomb(t *testing.T) {
	t.Parallel()
	mapBomb := func(v *Volume) {
		leaf := new(mapNode)
		r := must2(v.writeSmall(typeMap, leaf.encode()))
		for range maxMapHeight - 1 {
			n := new(mapNode)
			for i := range n.refs {
				n.refs[i] = r
			}
			r = must2(v.writeSmall(typeMap, n.encode()))
		}
		must(t, v.WriteFile("bomb", nil, 0))
		ino := must2(v.walk("bomb")).ino
		n := inode{typ: typeFile, place: placeLarge, height: maxMapHeight, size: maxFileSize, parent: rootIno, root: r}
		must(t, v.treePut(inodeKey(ino), n.encode()))
	}
	treeBomb := func(v *Volume) {
		must(t, v.spill())
		r := v.tree.r
		for level := range uint8(12) {
			n := &node{level: level + 1}
			for i := range 40 {
				n.keys = append(n.keys, metaKey(1, 0, string([]byte{level, byte(i)})))
				n.kids = append(n.kids, child{r: r})
			}
			r = must2(v.writeSmall(typeTree, n.encode()))
		}
		v.tree = child{r: r}
	}
	for name, c := range map[string]struct {
		bomb func(v *Volume)
		do   func(v *Volume) error
	}{
		"remove":   {mapBomb, func(v *Volume) error { return v.Remove("bomb") }},
		"truncate": {mapBomb, func(v *Volume) error { return v.Truncate("bomb", 0) }},
		"shrink":   {mapBomb, func(v *Volume) error { return v.Truncate("bomb", 1<<30) }},
		"copy": {mapBomb, func(v *Volume) error {
			dst, _ := newMem(t, 4*mib, nil)
			return v.CopyTo(dst)
		}},
		"check map":  {mapBomb, func(v *Volume) error { return v.Check() }},
		"list":       {treeBomb, func(v *Volume) error { return second(v.list(2)) }},
		"check tree": {treeBomb, func(v *Volume) error { return v.Check() }},
	} {
		v, _ := newMem(t, 4*mib, &Options{Commit: CommitOnSync})
		c.bomb(v)
		done := make(chan error, 1)
		go func() { done <- c.do(v) }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrCorrupted) {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s does not end", name)
		}
	}
}

// TestAutoCommit checks that many small changes do not pile up in memory.
func TestAutoCommit(t *testing.T) {
	t.Parallel()
	// On a smaller image a lack of space would free the memory earlier.
	v, _ := newMem(t, 160*mib, &Options{Commit: CommitOnSync})
	write := func(open func(name string) (*File, error), i int) {
		f := must2(open(fmt.Sprint(i)))
		must2(f.Write([]byte("x")))
		must(t, f.Close())
		if len(v.files) > autoCommitFiles {
			t.Fatalf("%d modified files in memory", len(v.files))
		}
	}
	gen := v.Generation()
	for i := range autoCommitFiles + 10 {
		write(v.Create, i)
	}
	if v.Generation() == gen {
		t.Error("no automatic commit")
	}
	must(t, v.Sync())
	gen = v.Generation()
	stop := errors.New("stop")
	wantErr(t, v.Update(func(tx *Tx) error {
		for i := range autoCommitFiles + 10 {
			write(tx.Create, i)
		}
		if v.last.gen != gen {
			t.Error("commit inside a transaction")
		}
		return stop
	}), stop)
	must(t, v.Check())
}
