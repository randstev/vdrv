package vdrv

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"fmt"
	"hash/maphash"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"testing"
)

// crashDisk is a disk behind an OS cache. Reads see the cache; a power failure
// leaves the durable content plus any part of the writes made since Sync.
type crashDisk struct {
	r       *rand.Rand
	cache   *MemStorage
	durable []byte
	pending []diskOp
	// before is called before every write and Sync.
	before func(op diskOp)
	// failSync makes the Sync that brings it to zero fail. As on Linux, the
	// cache then keeps the data but considers it written, so a later Sync
	// succeeds without writing it.
	failSync int
}

type diskOp struct {
	kind byte // 'w' write, 't' truncate, 's' sync
	off  int64
	data []byte
}

var errDisk = errors.New("simulated disk error")

func newCrashDisk(r *rand.Rand, image []byte) *crashDisk {
	return &crashDisk{r: r, cache: NewMemStorage(bytes.Clone(image)), durable: bytes.Clone(image)}
}

func (d *crashDisk) event(op diskOp) {
	if d.before != nil {
		d.before(op)
	}
}

func (d *crashDisk) ReadAt(p []byte, off int64) (int, error) { return d.cache.ReadAt(p, off) }
func (d *crashDisk) Size() (int64, error)                    { return d.cache.Size() }
func (d *crashDisk) Close() error                            { return nil }

func (d *crashDisk) WriteAt(p []byte, off int64) (int, error) {
	op := diskOp{'w', off, bytes.Clone(p)}
	d.event(op)
	d.pending = append(d.pending, op)
	return d.cache.WriteAt(p, off)
}

func (d *crashDisk) Truncate(size int64) error {
	op := diskOp{kind: 't', off: size}
	d.event(op)
	d.pending = append(d.pending, op)
	return d.cache.Truncate(size)
}

func (d *crashDisk) Sync() error {
	d.event(diskOp{kind: 's'})
	if d.failSync > 0 {
		if d.failSync--; d.failSync == 0 {
			d.durable, d.pending = d.crash(), nil
			return errDisk
		}
	}
	for _, op := range d.pending {
		d.durable = op.apply(d.durable, nil, 0)
	}
	d.pending = nil
	return nil
}

func grow(img []byte, size int64) []byte {
	return append(img, make([]byte, max(0, size-int64(len(img))))...)
}

// apply performs the operation on img. With r, the write is torn: sectors are
// written, lost or, with garbage, filled with random bytes. Writing a sector
// again with the content it already has does not damage it.
func (op *diskOp) apply(img []byte, r *rand.Rand, garbage int) []byte {
	if op.kind == 't' {
		return grow(img, op.off)[:op.off]
	}
	img = grow(img, op.off+int64(len(op.data)))
	if r == nil {
		copy(img[op.off:], op.data)
		return img
	}
	for o := 0; o < len(op.data); o += 512 {
		dst, src := img[op.off+int64(o):], op.data[o:min(o+512, len(op.data))]
		if bytes.Equal(dst[:len(src)], src) {
			continue
		}
		switch r.IntN(2 + garbage) {
		case 0:
			copy(dst, src)
		case 2:
			copy(dst, pattern(r, len(src)))
		}
	}
	return img
}

// crash returns what may be on the disk after a power failure right now.
func (d *crashDisk) crash() []byte {
	img := bytes.Clone(d.durable)
	kept, garbage := d.r.IntN(5), d.r.IntN(2) // out of 4: how many writes survive
	for i := range d.pending {
		switch {
		case d.r.IntN(4) < kept:
			img = d.pending[i].apply(img, nil, 0)
		case d.pending[i].kind == 'w' && d.r.IntN(2) == 0:
			img = d.pending[i].apply(img, d.r, garbage)
		}
	}
	return img
}

// contents summarizes all files and directories, leaving the image unchanged. If
// the image does not open at all, gen is 0.
func contents(image []byte) (gen uint64, sum string, err error) {
	v, err := OpenStorage(NewMemStorage(image), testKey, &Options{ReadOnly: true})
	if err != nil {
		return 0, "", err
	}
	model, err := readAll(v)
	return v.last.gen, digest(model), err
}

func readAll(v *Volume) (map[string][]byte, error) {
	model := map[string][]byte{}
	return model, fs.WalkDir(v, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		model[p] = nil
		if !d.IsDir() {
			b, err := v.ReadFile(p)
			model[p] = append([]byte{}, b...)
			return err
		}
		return nil
	})
}

var digestSeed = maphash.MakeSeed()

func digest(model map[string][]byte) string {
	var out []byte
	for _, p := range slices.Sorted(maps.Keys(model)) {
		out = fmt.Appendf(out, "%q %t %x\n", p, model[p] == nil, maphash.Bytes(digestSeed, model[p]))
	}
	return string(out)
}

// crashTest checks at many moments what a power failure would leave behind.
type crashTest struct {
	t    *testing.T
	r    *rand.Rand
	disk *crashDisk
	v    *Volume // nil while the image is being opened

	// The last commit that is certainly durable, and its content.
	gen uint64
	sum string
	// Which passwords open the image before and after the current key operation.
	keys, newKeys []int
	issued        int

	depth  int
	rare   int // checks one of so many ordinary writes
	probes *int
	// power, if not zero, counts checks down to a real power failure.
	power int
}

type powerFailure struct{ image []byte }

func passwordN(n int) Key { return Password("password " + strconv.Itoa(n)) }

// opening returns which of the passwords issued so far open the image.
func (c *crashTest) opening(s Storage) []int {
	h, err := readHeader(s)
	must(c.t, err)
	var out []int
	for n := range c.issued {
		if _, _, err := h.unlock(passwordN(n), DefaultKDFLimit, 1<<40); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func (c *crashTest) before(op diskOp) {
	if c.v != nil && c.v.last.gen != c.gen {
		// First event after a commit: the cache holds exactly that commit.
		gen, sum, err := contents(c.disk.cache.data)
		must(c.t, err)
		if gen != c.v.last.gen {
			c.t.Fatalf("generation %d in the image, %d in memory", gen, c.v.last.gen)
		}
		c.gen, c.sum = gen, sum
	}
	// Events around Sync and at the fixed addresses matter most.
	important := op.kind == 's' || op.off <= int64(superAddr[1][0])*blockSize && op.off < 16*blockSize ||
		len(op.data) == blockSize && slices.Contains(reservedAddr[:], uint64(op.off/blockSize))
	if important && c.r.IntN(5) == 0 || !important && c.r.IntN(c.rare) == 0 {
		img := c.probe()
		if c.power > 0 {
			if c.power--; c.power == 0 {
				panic(powerFailure{img})
			}
		}
	}
}

func (c *crashTest) probe() []byte {
	*c.probes++
	img := c.disk.crash()
	gen, sum, err := contents(img)
	if err != nil {
		c.t.Fatalf("depth %d, after generation %d: %v", c.depth, c.gen, err)
	}
	want := c.sum
	if gen != c.gen {
		// Only the commit in progress may appear instead, and only as a whole.
		var g uint64
		g, want, err = contents(c.disk.cache.data)
		must(c.t, err)
		if gen != g || gen != c.gen+1 {
			c.t.Fatalf("depth %d: generation %d, committed %d", c.depth, gen, c.gen)
		}
	}
	if sum != want {
		c.t.Fatalf("depth %d: wrong content in generation %d", c.depth, gen)
	}
	keys := c.opening(NewMemStorage(img))
	if !slices.Equal(keys, c.keys) && !slices.Equal(keys, c.newKeys) {
		c.t.Fatalf("depth %d: passwords %v open the image, want %v or %v", c.depth, keys, c.keys, c.newKeys)
	}
	if c.depth < 2 && c.r.IntN(3) == 0 {
		c.recovery(img, gen, sum, keys)
	}
	return img
}

// recovery opens an image after a crash, with more crashes on the way.
func (c *crashTest) recovery(img []byte, gen uint64, sum string, keys []int) {
	n := &crashTest{t: c.t, r: c.r, disk: newCrashDisk(c.r, img), gen: gen, sum: sum,
		keys: keys, newKeys: keys, issued: c.issued, depth: c.depth + 1, rare: 20, probes: c.probes}
	n.open(&Options{Commit: CommitOnSync})
	must(c.t, n.v.Check())
	_, err := n.v.Stat("after")
	if err != nil {
		wantErr(c.t, err, fs.ErrNotExist)
	}
	if err := n.v.WriteFile("after", pattern(c.r, 150_000), 0); !errors.Is(err, ErrNoSpace) {
		must(c.t, err)
	}
	must(c.t, n.v.Sync())
	must(c.t, n.v.Check())
}

// open opens the image as it is seen through the cache. From then on that state
// must survive a power failure.
func (c *crashTest) open(opt *Options) {
	c.t.Helper()
	c.v = nil
	c.disk.before = c.before
	v, err := OpenStorage(c.disk, testKey, opt)
	must(c.t, err)
	before := c.gen
	c.gen, c.sum, err = contents(c.disk.cache.data)
	must(c.t, err)
	if c.gen != before && c.gen != before+1 {
		c.t.Fatalf("opened generation %d after %d", c.gen, before)
	}
	c.keys = c.opening(c.disk.cache)
	c.newKeys = c.keys
	c.v = v
	c.probe()
}

// changeKeys performs a random operation on passwords.
func (c *crashTest) changeKeys() error {
	next := slices.Clone(c.keys)
	i := c.r.IntN(len(next))
	n := c.issued
	var do func() error
	switch k := c.r.IntN(4); {
	case k == 0 && len(next) < 4:
		next = append(next, n)
		c.issued++
		do = func() error { return second(c.v.AddKey(passwordN(n))) }
	case k == 1 && len(next) > 1:
		slot, _, err := c.v.hdr.unlock(passwordN(next[i]), DefaultKDFLimit, 1<<40)
		must(c.t, err)
		next = slices.Delete(next, i, i+1)
		do = func() error { return c.v.RemoveKey(slot) }
	default:
		old := next[i]
		next = append(slices.Delete(next, i, i+1), n)
		c.issued++
		do = func() error { return c.v.ChangePassword(passwordN(old), passwordN(n)) }
	}
	c.newKeys = next
	if err := do(); err != nil {
		return err
	}
	c.keys = next
	c.probe()
	return nil
}

// countSplit counts split blocks written.
type countSplit struct {
	cipher.AEAD
	n *int
}

func (a countSplit) Seal(dst, nonce, plain, aad []byte) []byte {
	if len(aad) > 16+14 && blockType(aad[16+14]) == typeSplit {
		*a.n++
	}
	return a.AEAD.Seal(dst, nonce, plain, aad)
}

// crashRounds makes the crash tests longer: VDRV_CRASHES multiplies the number
// of random histories.
func crashRounds(n uint64) uint64 {
	if m, err := strconv.ParseUint(os.Getenv("VDRV_CRASHES"), 10, 32); err == nil && m > 0 {
		return n * m
	}
	return n
}

// TestCrashHistories runs long histories with large files, split blocks, changes
// of passwords and unfinished files. They are interrupted by power failures, also
// during recovery, by deaths of the process and by failed Syncs.
func TestCrashHistories(t *testing.T) {
	for seed := range crashRounds(6) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			crashHistory(t, seed)
		})
	}
}

func crashHistory(t *testing.T, seed uint64) {
	r := newRand(seed + 1000)
	opt := &Options{Commit: CommitMode(seed % 2), KDF: fastKDF}
	const size = 12 * mib
	s := NewMemStorage(nil)
	v, err := CreateStorage(s, size, testKey, &Options{Commit: CommitOnSync, KDF: fastKDF})
	must(t, err)
	must2(v.AddKey(passwordN(0)))
	model := map[string][]byte{}
	if seed%3 != 2 {
		// Leave no room for whole large blocks.
		must(t, v.Update(func(tx *Tx) error {
			for i := range 2640 {
				b := pattern(r, blockSize)
				if err := tx.WriteFile(fmt.Sprintf("s%04d", i), b, 0); err != nil {
					return err
				}
				if i%14 == 0 {
					model[fmt.Sprintf("s%04d", i)] = b
				}
			}
			return nil
		}))
		for i := range 2640 {
			if i%14 != 0 {
				must(t, v.Remove(fmt.Sprintf("s%04d", i)))
			}
		}
	}
	must(t, v.Sync())
	gen := v.last.gen
	must(t, v.Close())

	probes, splits := 0, 0
	incidents := map[string]int{}
	c := &crashTest{t: t, r: r, disk: newCrashDisk(r, s.Bytes()), gen: gen, sum: digest(model),
		keys: []int{0}, newKeys: []int{0}, issued: 1, rare: 150, probes: &probes}
	w := &world{r: r, model: model, maxSize: 1500 << 10}
	var unfinished []*File
	open := func() {
		c.open(opt)
		c.v.io.aead = countSplit{c.v.io.aead, &splits}
		w.v, unfinished = c.v, nil
		w.model = must2(readAll(c.v))
	}
	open()

	step := func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				f, ok := p.(powerFailure)
				if !ok {
					panic(p)
				}
				incidents["power"]++
				c.disk = newCrashDisk(r, f.image)
				c.gen, c.sum, err = contents(f.image)
				must(t, err)
				c.keys = c.opening(c.disk.cache)
				c.newKeys = c.keys
				open()
			}
		}()
		switch r.IntN(12) {
		case 0, 1:
			return c.changeKeys()
		case 2:
			f, err := w.v.Replace(w.newName())
			if err != nil {
				if errors.Is(err, ErrNoSpace) || errors.Is(err, ErrFailed) || errors.Is(err, errDisk) {
					return err
				}
				return nil // the name is a directory
			}
			_, err = f.Write(pattern(r, 100_000))
			unfinished = append(unfinished, f)
			return err
		case 3, 4, 5:
			if err := w.v.Sync(); err != nil {
				return err
			}
			if _, sum, err := contents(c.disk.cache.data); err != nil || sum != digest(w.model) {
				t.Fatalf("content differs from the model: %v", err)
			}
			return nil
		}
		return w.step()
	}
	if _, busy := w.model["big"]; !busy {
		b := pattern(r, 5*mib/2)
		must(t, w.v.WriteFile("big", b, 0))
		w.model["big"] = b
	}
	for i := range 50 {
		if i%7 == 6 && c.power == 0 && c.disk.failSync == 0 {
			switch r.IntN(3) {
			case 0:
				c.power = 1 + r.IntN(4)
			case 1:
				c.disk.failSync = 1 + r.IntN(4)
			case 2:
				// The process dies, the cache stays.
				incidents["process"]++
				open()
			}
		}
		if err := step(); err != nil && !errors.Is(err, ErrNoSpace) {
			if !errors.Is(err, errDisk) {
				t.Fatalf("step %d: %v", i, err)
			}
			incidents["sync"]++
			if c.v.failed == nil {
				t.Fatal("writing continues after a failed Sync")
			}
			c.probe()
			open()
		}
	}
	c.power, c.disk.failSync = 0, 0
	must(t, w.v.Check())
	t.Logf("%d crashes checked, %d split blocks, incidents %v", probes, splits, incidents)
	if probes < 50 {
		t.Error("too few crashes")
	}
	if seed%3 != 2 && splits == 0 {
		t.Error("no split blocks")
	}
}

// TestCrashNewImage interrupts creating an image and a backup. The result either
// does not open or is complete.
func TestCrashNewImage(t *testing.T) {
	t.Parallel()
	r := newRand(5)
	src, _ := newMem(t, 4*mib, nil)
	must(t, src.WriteFile("file", pattern(r, 700_000), 0))
	want := digest(must2(readAll(src)))
	for name, c := range map[string]struct {
		sum string
		do  func(s Storage) error
	}{
		"sparse": {digest(nil), func(s Storage) error { return second(CreateStorage(s, 4*mib, testKey, nil)) }},
		"random": {digest(nil), func(s Storage) error {
			return second(CreateStorage(s, 4*mib, testKey, &Options{Fill: FillRandom}))
		}},
		"backup": {want, func(s Storage) error { return src.backupStorage(s) }},
	} {
		opened, refused := 0, 0
		for range crashRounds(10) {
			d := newCrashDisk(r, nil)
			check := func(finished bool) {
				gen, sum, err := contents(d.crash())
				switch {
				case err != nil && finished:
					t.Fatalf("%s: finished, but does not open: %v", name, err)
				case err != nil && gen != 0:
					t.Fatalf("%s: incomplete image opens: %v", name, err)
				case err != nil:
					refused++
				case sum != c.sum:
					t.Fatalf("%s: incomplete image opens", name)
				default:
					opened++
				}
			}
			d.before = func(diskOp) { check(false) }
			must(t, c.do(d))
			check(true)
		}
		if opened == 0 || refused == 0 {
			t.Errorf("%s: %d opened, %d refused", name, opened, refused)
		}
	}
}

// TestCrashRestoreHeader interrupts restoring a header backup.
func TestCrashRestoreHeader(t *testing.T) {
	t.Parallel()
	r := newRand(6)
	s := NewMemStorage(nil)
	v, err := CreateStorage(s, 4*mib, testKey, &Options{KDF: fastKDF})
	must(t, err)
	must2(v.AddKey(passwordN(0)))
	backup := must2(v.ExportHeader())
	must(t, v.ChangePassword(passwordN(0), passwordN(1)))
	must(t, v.Close())
	for range crashRounds(40) {
		d := newCrashDisk(r, s.Bytes())
		c := &crashTest{t: t, r: r, disk: d, issued: 2}
		check := func(want ...int) {
			img := NewMemStorage(d.crash())
			got := c.opening(img)
			if len(got) != 1 || !slices.Contains(want, got[0]) {
				t.Fatalf("passwords %v open the image, want one of %v", got, want)
			}
			v, err := OpenStorage(img, testKey, nil)
			must(t, err)
			if after := c.opening(img); !slices.Equal(got, after) {
				t.Fatalf("passwords changed from %v to %v by opening", got, after)
			}
			must(t, v.Close())
		}
		d.before = func(diskOp) { check(0, 1) }
		must(t, RestoreHeader(d, backup))
		check(0)
	}
}
