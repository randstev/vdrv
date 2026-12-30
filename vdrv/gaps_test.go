package vdrv

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Tests for the gaps found by making deliberate errors in the code one by one and
// looking for those that no test noticed.

// badDisk fails several reads in a row and single writes now and then.
type badDisk struct {
	*MemStorage
	r    *rand.Rand
	on   bool
	left int
}

func (s *badDisk) ReadAt(p []byte, off int64) (int, error) {
	if s.on && s.left == 0 && s.r.IntN(60) == 0 {
		s.left = 1 + s.r.IntN(4)
	}
	if s.left > 0 {
		s.left--
		return 0, errDisk
	}
	return s.MemStorage.ReadAt(p, off)
}

func (s *badDisk) WriteAt(p []byte, off int64) (int, error) {
	if s.on && s.r.IntN(400) == 0 {
		return 0, errDisk
	}
	return s.MemStorage.WriteAt(p, off)
}

// TestDiskErrors checks that a passing disk error never turns into wrong content
// or lost data: an operation either succeeds, or changes nothing, or stops all
// writing.
func TestDiskErrors(t *testing.T) {
	for seed := range uint64(6) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			opt := &Options{Commit: CommitOnSync, CacheSize: -1}
			r := newRand(seed)
			s := &badDisk{MemStorage: NewMemStorage(nil), r: r}
			v, err := CreateStorage(s, 24*mib, testKey, opt)
			must(t, err)
			w := &world{r: r, v: v, model: map[string][]byte{}, maxSize: 200_000, tolerate: errDisk,
				heal: func() { s.on, s.left = false, 0 }}
			saved, gen := maps.Clone(w.model), v.last.gen
			stopped, read := 0, 0
			for i := range 700 {
				s.on = true
				var err error
				switch name := w.pick(false); {
				case i%4 == 0 && name != "":
					var b []byte
					if b, err = w.v.ReadFile(name); err == nil && !bytes.Equal(b, w.model[name]) {
						t.Fatalf("step %d: wrong content of %s", i, name)
					} else if err != nil {
						wantErr(t, err, errDisk)
						read++
					}
				case i%10 == 1:
					if err = w.v.Sync(); err != nil {
						wantErr(t, err, errDisk)
					}
				default:
					if err = w.step(); err != nil && w.v.failed == nil {
						t.Fatalf("step %d: %v", i, err)
					}
				}
				s.on, s.left = false, 0
				if w.v.failed != nil {
					stopped++
					wantErr(t, w.v.Mkdir("never", 0), ErrFailed)
					wantErr(t, w.v.Close(), ErrFailed)
					w.v, err = OpenStorage(s, testKey, opt)
					must(t, err)
					if w.v.last.gen == gen {
						w.model = maps.Clone(saved)
					} else {
						// One copy of the superblock was written: the commit is there.
						saved = maps.Clone(w.model)
					}
				} else if w.v.last.gen != gen {
					saved = maps.Clone(w.model)
				}
				gen = w.v.last.gen
				if i%20 == 0 {
					must(t, verify(w.v, w.model))
				}
			}
			must(t, w.v.Check())
			must(t, verify(w.v, w.model))
			if stopped == 0 || read == 0 || w.tolerated == 0 {
				t.Errorf("%d stops, %d failed reads, %d failed operations", stopped, read, w.tolerated)
			}
		})
	}
}

// countDirty counts the modified nodes that dirtyNodes is an account of. If it
// were too low, a commit could run out of space halfway.
func countDirty(v *Volume) int {
	var tree func(c *child) int
	tree = func(c *child) int {
		if c.n == nil {
			return 0
		}
		n := 1
		for i := range c.n.kids {
			n += tree(&c.n.kids[i])
		}
		return n
	}
	var blocks func(m *mapNode) int
	blocks = func(m *mapNode) int {
		if m == nil {
			return 0
		}
		n := 1
		for _, k := range m.kids {
			n += blocks(k)
		}
		return n
	}
	n := tree(&v.tree) + blocks(v.bitmap.n)
	for _, st := range v.files {
		n += blocks(st.m.n)
	}
	return n
}

// checkTree verifies separators and node sizes and returns the number of levels.
func checkTree(t *testing.T, v *Volume, c *child, low, high []byte) int {
	n := must2(v.loadNode(c))
	if n.size() > blockSize {
		t.Fatal("node does not fit into a block")
	}
	for i, k := range n.keys {
		if low != nil && bytes.Compare(k, low) < 0 || high != nil && bytes.Compare(k, high) >= 0 {
			t.Fatalf("key %x outside its node", k)
		}
		if n.level > 0 {
			h := high
			if i+1 < len(n.keys) {
				h = n.keys[i+1]
			}
			if d := checkTree(t, v, &n.kids[i], k, h); d != int(n.level) {
				t.Fatalf("%d levels below level %d", d, n.level)
			}
		}
	}
	return int(n.level) + 1
}

// TestTree compares a deep metadata tree with a sorted map. Whole ranges are
// removed and filled again, so nodes at every level empty, merge and split.
func TestTree(t *testing.T) {
	t.Parallel()
	for seed := range uint64(3) {
		v, _ := newMem(t, 32*mib, &Options{Commit: CommitOnSync})
		r := newRand(seed)
		pad := bytes.Repeat([]byte{'k'}, 200)
		key := func(i int) []byte { return metaKey(1<<40+uint64(i), kindEntry, string(pad)) }
		model := map[string][]byte{}
		base := 0
		must(t, v.treeScan(nil, func(_, _ []byte) bool { base++; return true }))
		levels := 0
		for round := range 40 {
			from := r.IntN(6000)
			n := r.IntN(2500)
			order := r.Perm(n)
			if r.IntN(2) == 0 {
				slices.Sort(order)
			}
			remove := round%2 == 1
			for _, i := range order {
				k := key(from + i)
				if remove {
					must(t, v.treeDelete(k))
					delete(model, string(k))
				} else {
					val := pattern(r, 1+r.IntN(30))
					must(t, v.treePut(k, val))
					model[string(k)] = val
				}
			}
			if a, b := countDirty(v), v.dirtyNodes; a != b {
				t.Fatalf("round %d: %d modified nodes, counted %d", round, a, b)
			}
			levels = max(levels, checkTree(t, v, &v.tree, nil, nil))
			if r.IntN(2) == 0 {
				must(t, v.spill())
			}
			if r.IntN(3) == 0 {
				must(t, v.commit())
			}
			want := slices.Sorted(maps.Keys(model))
			i := 0
			must(t, v.treeScan(key(0), func(k, val []byte) bool {
				if i >= len(want) || string(k) != want[i] || !bytes.Equal(val, model[want[i]]) {
					t.Fatalf("round %d: entry %d differs", round, i)
				}
				i++
				return true
			}))
			if i != len(want) {
				t.Fatalf("round %d: %d entries, want %d", round, i, len(want))
			}
			for range 50 {
				k := key(r.IntN(9000))
				got, ok, err := v.treeGet(k)
				must(t, err)
				if val, exists := model[string(k)]; ok != exists || !bytes.Equal(got, val) {
					t.Fatalf("round %d: lookup differs", round)
				}
			}
		}
		if levels < 4 {
			t.Errorf("only %d levels", levels)
		}
		for k := range model {
			must(t, v.treeDelete([]byte(k)))
		}
		must(t, v.commit())
		must(t, v.Check())
		if used := must2(v.Stats()).Used; used > 12*blockSize {
			t.Errorf("%d blocks used by an empty image", used/blockSize)
		}
	}
}

// TestSparseFile writes, truncates and reads at distances that need every level
// of the block map.
func TestSparseFile(t *testing.T) {
	for seed := range uint64(3) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			opt := &Options{Commit: CommitOnSync}
			v, s := newMem(t, 32*mib, opt)
			r := newRand(seed)
			must(t, v.WriteFile("f", nil, 0))
			model := map[int64]byte{} // offset: byte that is not zero
			size := int64(0)
			offset := func() int64 {
				if len(model) > 0 && r.IntN(3) == 0 { // next to existing data
					known := slices.Sorted(maps.Keys(model))
					return max(0, known[r.IntN(len(known))]+int64(r.IntN(5))-2)
				}
				if len(model) > 0 && r.IntN(2) == 0 { // or not far from it
					known := slices.Sorted(maps.Keys(model))
					d := r.Int64N(1 << (10 + r.IntN(30)))
					return max(0, known[r.IntN(len(known))]+d*int64(r.IntN(3)-1))
				}
				o := r.Int64N(1 << (10 + r.IntN(36)))
				if r.IntN(3) == 0 {
					o &^= largeBlockSize<<(mapBits*r.IntN(5)) - 1
				}
				return o
			}
			for i := range 500 {
				off := offset()
				if r.IntN(4) == 0 {
					must(t, v.Truncate("f", off))
					size = off
					maps.DeleteFunc(model, func(o int64, _ byte) bool { return o >= off })
				} else {
					x := byte(1 + r.IntN(255))
					f := must2(v.OpenFile("f", os.O_RDWR, 0))
					must2(f.WriteAt([]byte{x}, off))
					must(t, f.Close())
					model[off] = x
					size = max(size, off+1)
				}
				if a, b := countDirty(v), v.dirtyNodes; a != b {
					t.Fatalf("step %d: %d modified nodes, counted %d", i, a, b)
				}
				if i%25 != 24 {
					continue
				}
				if r.IntN(2) == 0 {
					v = reopen(t, v, s, opt)
				}
				must(t, v.Check())
				f := must2(v.OpenFile("f", os.O_RDONLY, 0))
				if n := must2(f.Stat()).Size(); n != size {
					t.Fatalf("step %d: size %d, want %d", i, n, size)
				}
				for o, x := range model {
					b := make([]byte, 3)
					n, err := f.ReadAt(b, max(o-1, 0))
					if err != nil && err != io.EOF {
						t.Fatal(err)
					}
					for j := range n {
						if p := max(o-1, 0) + int64(j); b[j] != model[p] {
							t.Fatalf("step %d: byte %d is %d, want %d (near %d)", i, p, b[j], model[p], x)
						}
					}
				}
				must(t, f.Close())
			}
		})
	}
}

// TestImageSizes uses sizes that do not end at a group of 16 blocks, and an image
// whose bitmap has several leaves.
func TestImageSizes(t *testing.T) {
	t.Parallel()
	opt := &Options{Commit: CommitOnSync}
	for _, blocks := range []int64{1024 + 1, 1024 + 7, 1024 + 15} {
		v, s := newMem(t, blocks*blockSize, opt)
		model := map[string][]byte{}
		r := newRand(uint64(blocks))
		for i := 0; ; i++ {
			name, b := fmt.Sprint(i), pattern(r, 3*blockSize)
			err := v.WriteFile(name, b, 0)
			if errors.Is(err, ErrNoSpace) {
				break
			}
			must(t, err)
			model[name] = b
		}
		// A file takes 5 blocks: 3 of data and 2 copies of its map.
		if len(model) < 175 {
			t.Errorf("%d blocks: only %d files fit", blocks, len(model))
		}
		v = reopen(t, v, s, opt)
		must(t, v.Check())
		must(t, verify(v, model))
	}

	const blocks = 2*bitmapLeafBlocks + 7000
	v, s := newMem(t, blocks*blockSize, opt)
	must(t, v.Sync())
	for i := range 6 {
		must(t, v.WriteFile(fmt.Sprint("f", i%4), make([]byte, 50_000*i+1), 0))
		v = reopen(t, v, s, opt)
		must(t, v.Check())
	}
	far := false
	for _, w := range v.alloc.used[bitmapLeafGroups : 2*bitmapLeafGroups] {
		far = far || w != 0
	}
	if !far {
		t.Error("the second bitmap leaf is not used")
	}
}

// TestWholeLargeBlocks checks that blocks are split only when there is no room.
func TestWholeLargeBlocks(t *testing.T) {
	t.Parallel()
	v, _ := newMem(t, 8*mib, &Options{Commit: CommitOnSync})
	must(t, v.WriteFile("big", pattern(newRand(1), 3*mib), 0))
	must(t, v.Sync())
	st := must2(v.peek(must2(v.walk("big")).ino))
	for i := range uint64(3 * mib / largeBlockSize) {
		if r := must2(v.mapGet(&st.m, i)); r.typ != typeData || r.size != largeBlockSize {
			t.Fatalf("block %d has type %d and size %d", i, r.typ, r.size)
		}
	}
}

// TestCheckFinds makes one mistake at a time in the metadata, all of it properly
// encrypted, and expects Check to notice.
func TestCheckFinds(t *testing.T) {
	t.Parallel()
	ino := func(v *Volume, name string) uint64 { return must2(v.walk(name)).ino }
	edit := func(name string, change func(v *Volume, n *inode)) func(v *Volume) error {
		return func(v *Volume) error {
			n := must2(v.inode(ino(v, name)))
			change(v, &n)
			return v.treePut(inodeKey(ino(v, name)), n.encode())
		}
	}
	entryIn := func(dir uint64, name string, e entry) func(v *Volume) error {
		return func(v *Volume) error { return v.treePut(metaKey(dir, kindEntry, name), e.encode()) }
	}
	cases := map[string]func(v *Volume) error{
		"none": func(v *Volume) error { return nil },
		"inode number too high": func(v *Volume) error {
			v.nextIno = ino(v, "last")
			return nil
		},
		"directory with a block map": edit("dir", func(v *Volume, n *inode) { n.root = must2(v.inode(ino(v, "small"))).root }),
		"entry without inode":        entryIn(rootIno, "ghost", entry{"ghost", 999, typeFile}),
		"inode without entry":        func(v *Volume) error { return v.treeDelete(metaKey(rootIno, kindEntry, "small")) },
		"two names": func(v *Volume) error {
			return entryIn(rootIno, "twin", entry{"twin", ino(v, "small"), typeFile})(v)
		},
		"wrong type in entry": func(v *Volume) error {
			return entryIn(rootIno, "small", entry{"small", ino(v, "small"), typeDir})(v)
		},
		"wrong parent": edit("small", func(v *Volume, n *inode) { n.parent = ino(v, "dir") }),
		"file as directory": func(v *Volume) error {
			i := ino(v, "small")
			return errors.Join(v.treeDelete(metaKey(rootIno, kindEntry, "inline")),
				entryIn(i, "inline", entry{"inline", i + 1, typeFile})(v),
				v.treePut(inodeKey(i+1), (&inode{typ: typeFile, parent: i}).encode()))
		},
		"directory cycle": func(v *Volume) error {
			a, b := ino(v, "dir"), ino(v, "dir/sub")
			return errors.Join(v.treeDelete(metaKey(rootIno, kindEntry, "dir")),
				entryIn(b, "dir", entry{"dir", a, typeDir})(v),
				v.treePut(inodeKey(a), (&inode{typ: typeDir, parent: b}).encode()))
		},
		"inline size": edit("inline", func(_ *Volume, n *inode) { n.size++ }),
		"inline content without file": func(v *Volume) error {
			return v.treePut(metaKey(ino(v, "dir"), kindInline, ""), []byte("x"))
		},
		"unknown record": func(v *Volume) error { return v.treePut(metaKey(ino(v, "dir"), 9, ""), []byte("x")) },
		"short key":      func(v *Volume) error { return v.treePut([]byte{0, 0, 0, 0, 0, 0, 0, 5}, []byte("x")) },
		"no root":        func(v *Volume) error { return v.treeDelete(inodeKey(orphanIno)) },
		"data after end": edit("small", func(_ *Volume, n *inode) { n.size-- }),
		"data after end of a large file": edit("large", func(_ *Volume, n *inode) {
			n.size--
		}),
		"block after end":             edit("small", func(_ *Volume, n *inode) { n.size = 2 * blockSize }),
		"block after end, large file": edit("large", func(_ *Volume, n *inode) { n.size -= largeBlockSize }),
		"small blocks in a large file": edit("small", func(_ *Volume, n *inode) {
			n.place = placeLarge
		}),
		"block used twice": func(v *Volume) error {
			return edit("other", func(v *Volume, n *inode) {
				o := must2(v.inode(ino(v, "small")))
				n.root, n.height, n.size, n.place = o.root, o.height, o.size, o.place
			})(v)
		},
		"empty block after end": edit("zeros", func(_ *Volume, n *inode) { n.size = 2 * blockSize }),
		"split block with 17 parts": edit("other", func(v *Volume, n *inode) {
			var m mapNode
			m.refs[largeBlocks] = must2(v.writeSmall(typeData, make([]byte, blockSize)))
			n.root, n.place, n.size = must2(v.writeSmall(typeSplit, m.encode())), placeLarge, largeBlockSize
		}),
		"unreadable split block": edit("other", func(v *Volume, n *inode) {
			n.root = must2(v.writeSmall(typeSplit, new(mapNode).encode()))
			n.root.tag[0] ^= 1
			n.place, n.size = placeLarge, largeBlockSize
		}),
		"leaked block": func(v *Volume) error { v.alloc.small(); return nil },
		"used block marked free": func(v *Volume) error {
			r := must2(v.inode(ino(v, "tiny"))).root
			v.alloc.release(extent{r.addr, 1}, false)
			return nil
		},
		"separator above keys": func(v *Volume) error {
			n := must2(v.dirtyNode(&v.tree))
			kid := must2(v.loadNode(&n.kids[1]))
			n.keys[1] = append(slices.Clone(kid.keys[0]), 0)
			return nil
		},
		"separator below keys": func(v *Volume) error {
			n := must2(v.dirtyNode(&v.tree))
			kid := must2(v.loadNode(&n.kids[0]))
			n.keys[1] = slices.Clone(kid.keys[len(kid.keys)-1])
			return nil
		},
		"levels": func(v *Volume) error {
			n := must2(v.dirtyNode(&v.tree))
			n.level++
			return nil
		},
	}
	base, s := newMem(t, 8*mib, &Options{Commit: CommitOnSync})
	r := newRand(3)
	must(t, base.MkdirAll("dir/sub", 0))
	must(t, base.WriteFile("inline", []byte("inline"), 0))
	must(t, base.WriteFile("tiny", bytes.Repeat([]byte{1}, blockSize), 0))
	must(t, base.WriteFile("small", bytes.Repeat([]byte{1}, 3*blockSize), 0))
	must(t, base.WriteFile("zeros", make([]byte, 3*blockSize), 0))
	must(t, base.WriteFile("other", nil, 0))
	must(t, base.WriteFile("large", bytes.Repeat([]byte{1}, 2*mib), 0))
	for i := range 60 {
		must(t, base.WriteFile(fmt.Sprint("dir/", i), pattern(r, 300), 0))
	}
	must(t, base.WriteFile("last", nil, 0))
	must(t, base.Close())
	for name, damage := range cases {
		v, err := OpenStorage(NewMemStorage(s.Bytes()), testKey, &Options{Commit: CommitOnSync})
		must(t, err)
		must(t, damage(v))
		if v.tree.n == nil { // make sure there is something to commit
			must2(v.dirtyNode(&v.tree))
		}
		err = v.Check()
		if name == "none" {
			must(t, err)
		} else if !errors.Is(err, ErrCorrupted) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDecodeInodeLimits(t *testing.T) {
	t.Parallel()
	good := inode{typ: typeFile, place: placeLarge, height: maxMapHeight, size: maxFileSize}
	must(t, second(decodeInode(good.encode())))
	for i, change := range []func(n *inode){
		func(n *inode) { n.typ = 0 }, func(n *inode) { n.typ = 3 }, func(n *inode) { n.place = placeLarge + 1 },
		func(n *inode) { n.height++ }, func(n *inode) { n.size++ }, func(n *inode) { n.size = -1 },
	} {
		n := good
		change(&n)
		if _, err := decodeInode(n.encode()); !errors.Is(err, ErrCorrupted) {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

// TestFileContract checks details that package io and package os promise.
func TestFileContract(t *testing.T) {
	t.Parallel()
	v, _ := newMem(t, 4*mib, nil)
	must(t, v.MkdirAll("dir/sub", 0))
	for _, size := range []int{10, 5000, 1500 << 10} {
		data := pattern(newRand(1), size)
		must(t, v.WriteFile("f", data, 0))
		f := must2(v.OpenFile("f", os.O_RDWR, 0))
		b := make([]byte, 20)
		if n, err := f.ReadAt(b, int64(size)-4); n != 4 || err != io.EOF || !bytes.Equal(b[:4], data[size-4:]) {
			t.Errorf("size %d: short read: %d, %v", size, n, err)
		}
		if n, err := v.readFile(f.ent.ino, b, int64(size)-4); n != 4 || err != io.EOF {
			t.Errorf("size %d: short internal read: %d, %v", size, n, err)
		}
		if n, err := f.ReadAt(b, int64(size)); n != 0 || err != io.EOF {
			t.Errorf("size %d: read at the end: %d, %v", size, n, err)
		}
		wantErr(t, second(f.ReadAt(b, -1)), fs.ErrInvalid)
		wantErr(t, second(f.WriteAt(b, -1)), fs.ErrInvalid)
		wantErr(t, second(f.WriteAt(b, maxFileSize-19)), ErrTooLarge)
		wantErr(t, f.Truncate(maxFileSize+1), ErrTooLarge)
		must(t, f.Close())
		for name, err := range map[string]error{
			"Read": second(f.Read(b)), "ReadAt": second(f.ReadAt(b, 0)), "Write": second(f.Write(b)),
			"WriteAt": second(f.WriteAt(b, 0)), "Seek": second(f.Seek(0, 0)), "Stat": second(f.Stat()),
			"Truncate": f.Truncate(0), "Sync": f.Sync(), "Discard": f.Discard(), "ReadDir": second(f.ReadDir(0)),
		} {
			if !errors.Is(err, fs.ErrClosed) {
				t.Errorf("%s on a closed file: %v", name, err)
			}
		}
		if !bytes.Equal(must2(v.ReadFile("f")), data) {
			t.Error("rejected operations changed the file")
		}
	}

	for name, err := range map[string]error{
		"Replace":   second(v.Replace("dir")),
		"WriteFile": v.WriteFile("dir", nil, 0),
		"ReadFile":  second(v.ReadFile("dir")),
		"Truncate":  v.Truncate("dir", 0),
		"RDWR":      second(v.OpenFile("dir", os.O_RDWR, 0)),
		"CREATE":    second(v.OpenFile("dir", os.O_CREATE, 0)),
		"TRUNC":     second(v.OpenFile("dir", os.O_TRUNC, 0)),
		"Rename":    v.Rename("f", "dir"),
	} {
		if !errors.Is(err, ErrIsDir) {
			t.Errorf("%s on a directory: %v", name, err)
		}
	}
	wantErr(t, v.Rename("dir", "f"), ErrNotDir)
	wantErr(t, v.Rename("dir/sub", "dir"), ErrNotEmpty)
	wantErr(t, v.Mkdir("none/x", 0), fs.ErrNotExist)
	wantErr(t, v.Mkdir("f/x", 0), ErrNotDir)
	wantErr(t, v.MkdirAll("../x", 0), fs.ErrInvalid)
	wantErr(t, v.MkdirAll("dir//x", 0), fs.ErrInvalid)
	wantErr(t, second(v.ReadDir("f")), ErrNotDir)

	// Changing names moves the time of the directory, changing content does not.
	old := must2(v.Stat("dir")).ModTime()
	waitClock(old)
	must(t, v.WriteFile("dir/new", nil, 0))
	created := must2(v.Stat("dir")).ModTime()
	must(t, v.WriteFile("dir/new", []byte("x"), 0))
	if !created.After(old) || !must2(v.Stat("dir")).ModTime().Equal(created) {
		t.Error("modification time of a directory")
	}

	// A write that does nothing or fails leaves the position alone.
	f := must2(v.OpenFile("f", os.O_RDWR, 0))
	must2(f.Seek(100, io.SeekStart))
	must2(f.Write(nil))
	if off := must2(f.Seek(0, io.SeekCurrent)); off != 100 {
		t.Errorf("position %d after an empty write", off)
	}
	must(t, f.Close())

	// Closing a file that was only read commits nothing.
	gen := v.Generation()
	must(t, must2(v.OpenFile("f", os.O_RDWR, 0)).Close())
	if v.Generation() != gen {
		t.Error("reading caused a commit")
	}
	must(t, v.Close())
	wantErr(t, second(v.ExportHeader()), fs.ErrClosed)
	wantErr(t, second(v.Keys()), fs.ErrClosed)
}

// TestAllocator compares the allocator with a plain list of blocks.
func TestAllocator(t *testing.T) {
	t.Parallel()
	const blocks = 2*bitmapLeafBlocks + 37
	a := newAllocator(blocks)
	a.format()
	a.committed()
	r := newRand(1)
	used := map[uint64]bool{} // block: handed out since the last commit
	for _, x := range reservedAddr {
		used[x] = false
	}
	var held, before []extent
	freed := map[uint64]bool{} // released, but the last commit refers to them
	saved := maps.Clone(used)
	take := func(addr uint64, n uint8) {
		e := extent{addr, n}
		if !e.valid(blocks) {
			t.Fatalf("invalid extent %v", e)
		}
		for x := addr; x < addr+uint64(n); x++ {
			if _, busy := used[x]; busy || freed[x] {
				t.Fatalf("block %d handed out while in use", x)
			}
			used[x] = true
		}
		if _, ok := a.dirty[addr/bitmapLeafBlocks]; !ok {
			t.Fatal("bitmap leaf not marked as modified")
		}
		held = append(held, e)
	}
	for i := range 20_000 {
		// Look for space all over the image.
		if i%50 == 0 {
			a.curSmall, a.curLarge, a.curMirror = r.IntN(len(a.busy)), r.IntN(len(a.busy)), r.IntN(len(a.busy))
		}
		switch k := r.IntN(100); {
		case k < 30:
			first, ok := a.small()
			if !ok {
				t.Fatal("no space")
			}
			take(first, 1)
			second, ok := a.mirror(first)
			if d := int64(second) - int64(first); !ok || max(d, -d) < mirrorDistance-largeBlocks {
				t.Fatalf("copies at %d and %d", first, second)
			}
			take(second, 1)
		case k < 40:
			if addr, ok := a.large(); ok {
				take(addr, largeBlocks)
			}
		case k < 98:
			if len(held) > 0 {
				j := r.IntN(len(held))
				e := held[j]
				held = slices.Delete(held, j, j+1)
				fresh := used[e.addr]
				a.release(e, fresh)
				for x := e.addr; x < e.addr+uint64(e.n); x++ {
					delete(used, x)
					if !fresh {
						freed[x] = true
					}
				}
			}
		case k == 98:
			a.committed()
			clear(freed)
			for x := range used {
				used[x] = false
			}
			saved, before = maps.Clone(used), slices.Clone(held)
		default:
			a.rollback()
			clear(freed)
			used, held = maps.Clone(saved), slices.Clone(before)
		}
		if a.broken || a.usedN != int64(len(used)) || a.free != int64(blocks-len(used)-len(freed)) {
			t.Fatalf("step %d: %d used and %d free, want %d and %d", i, a.usedN, a.free, len(used), blocks-len(used)-len(freed))
		}
	}
	groups := 0
	for _, w := range a.busy {
		if w == 0 {
			groups++
		}
	}
	if groups != a.freeGroups {
		t.Errorf("%d free groups, counted %d", groups, a.freeGroups)
	}
	for _, e := range []extent{{0, 1}, {257, 1}, {blocks, 1}, {8, largeBlocks}, {blocks - 5, largeBlocks}, {100, 0}, {100, 2}} {
		if e.valid(blocks) {
			t.Errorf("%v is considered valid", e)
		}
	}
}

func TestBlockType(t *testing.T) {
	t.Parallel()
	v, _ := newMem(t, 4*mib, nil)
	r := must2(v.writeSmall(typeMap, make([]byte, blockSize)))
	must2(v.io.read(r, typeMap))
	wantErr(t, second(v.io.read(r, typeTree)), ErrCorrupted)
	wantErr(t, second(v.io.read(r, typeData)), ErrCorrupted)
}

// A failed write of either header copy must not look like success.
func TestHeaderWriteError(t *testing.T) {
	t.Parallel()
	for fail := range 4 {
		s := &failOnce{MemStorage: NewMemStorage(nil), left: -1}
		v, err := CreateStorage(s, 4*mib, testKey, &Options{KDF: fastKDF})
		must(t, err)
		s.left = fail // write A, Sync, write B, Sync
		wantErr(t, second(v.AddKey(passwordN(1))), errDisk)
		wantErr(t, v.Mkdir("d", 0), ErrFailed)
	}
}

type failOnce struct {
	*MemStorage
	left int
}

func (s *failOnce) step() error {
	s.left--
	if s.left == -1 {
		return errDisk
	}
	return nil
}

func (s *failOnce) WriteAt(p []byte, off int64) (int, error) {
	if err := s.step(); err != nil {
		return 0, err
	}
	return s.MemStorage.WriteAt(p, off)
}

func (s *failOnce) Sync() error { return s.step() }

// TestReadOnlyFile opens an image whose file may not be written.
func TestReadOnlyFile(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "ro.img")
	v, err := Create(p, 4*mib, testKey, nil)
	must(t, err)
	must(t, v.WriteFile("f", []byte("x"), 0))
	must(t, v.Close())
	must(t, os.Chmod(p, 0o400))
	v, err = Open(p, testKey, &Options{ReadOnly: true})
	must(t, err)
	f := must2(v.OpenFile("f", os.O_RDONLY, 0))
	if b := must2(io.ReadAll(f)); string(b) != "x" {
		t.Errorf("%q", b)
	}
	must(t, f.Close())
	wantErr(t, v.Mkdir("d", 0), ErrReadOnly)
	must(t, v.Check())
	must(t, v.Close())
}

// TestSuperblockNonce: all superblocks are encrypted with one key, so a repeated
// nonce would reveal their content.
func TestSuperblockNonce(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	seen := map[string]bool{}
	for i := range 20 {
		must(t, v.Mkdir(fmt.Sprint(i), 0))
		a := superAddr[v.last.gen%2][0] * blockSize
		nonce := string(s.Bytes()[a+superNonce : a+superBox])
		if seen[nonce] || nonce == string(make([]byte, nonceSize)) {
			t.Fatalf("commit %d: nonce %x is not new", i, nonce)
		}
		seen[nonce] = true
	}
}

// A newer header copy that was written only in part must be ignored.
func TestTornHeader(t *testing.T) {
	t.Parallel()
	s := NewMemStorage(nil)
	v, err := CreateStorage(s, 4*mib, testKey, &Options{KDF: fastKDF})
	must(t, err)
	old := s.Bytes()
	must2(v.AddKey(passwordN(1)))
	must(t, v.Close())
	img := s.Bytes()
	// Copy A got its first sectors, copy B nothing.
	copy(img[512:blockSize], old[512:blockSize])
	copy(img[headerAddr[1]*blockSize:], old[headerAddr[1]*blockSize:(headerAddr[1]+1)*blockSize])
	v, err = OpenStorage(NewMemStorage(img), testKey, nil)
	must(t, err)
	if n := len(must2(v.Keys())); n != 1 {
		t.Errorf("%d keys", n)
	}
	must(t, v.Check())
}

func TestKeyFilesAndRecoveryText(t *testing.T) {
	t.Parallel()
	files := func(names ...string) Key {
		k := Password("p")
		for _, n := range names {
			k = must2(k.WithKeyFile(strings.NewReader(n)))
		}
		return k
	}
	s := NewMemStorage(nil)
	v, err := CreateStorage(s, 4*mib, files("a", "b", "c"), &Options{KDF: fastKDF})
	must(t, err)
	must(t, v.Close())
	for _, names := range [][]string{{"a", "b", "c"}, {"c", "a", "b"}, {"b", "c", "a"}} {
		v, err := OpenStorage(s, files(names...), nil)
		must(t, err)
		must(t, v.Close())
	}
	for _, names := range [][]string{{}, {"a", "b"}, {"a", "b", "d"}, {"a", "b", "c", "c"}} {
		wantErr(t, second(OpenStorage(s, files(names...), nil)), ErrWrongKey)
	}

	// A wrong letter is noticed at any place.
	for i, c := range goldenRecovery {
		if c == '-' {
			continue
		}
		for _, x := range "AZ27" {
			if x == c || i == len(goldenRecovery)-1 {
				continue // the last letter also holds unused bits
			}
			typo := goldenRecovery[:i] + string(x) + goldenRecovery[i+1:]
			wantErr(t, second(ParseRecoveryKey(typo)), ErrInvalidKey)
		}
	}
}

func TestDecodeEntry(t *testing.T) {
	t.Parallel()
	good := (&entry{"x", 5, typeFile}).encode()
	must(t, second(decodeEntry("x", good)))
	for i, b := range [][]byte{nil, good[:8], append(slices.Clone(good), 0), append(slices.Clone(good[:8]), 0), append(slices.Clone(good[:8]), 3)} {
		if _, err := decodeEntry("x", b); !errors.Is(err, ErrCorrupted) {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

// TestCreateErrors fails every write and Sync of creating an image in turn.
func TestCreateErrors(t *testing.T) {
	t.Parallel()
	for fail := 0; ; fail++ {
		s := &failOnce{MemStorage: NewMemStorage(nil), left: fail}
		_, err := CreateStorage(s, 4*mib, testKey, &Options{Fill: FillZero})
		if s.left >= 0 { // nothing left to fail
			must(t, err)
			if fail < 15 {
				t.Errorf("only %d operations", fail)
			}
			return
		}
		wantErr(t, err, errDisk)
	}
}

func TestFillRandom(t *testing.T) {
	t.Parallel()
	_, s := newMem(t, 4*mib, &Options{Fill: FillRandom})
	b := s.Bytes()
	for a := 0; a < len(b); a += blockSize {
		if len(bytes.TrimLeft(b[a:a+blockSize], "\x00")) < blockSize-10 {
			t.Fatalf("block %d is recognizable as unused", a/blockSize)
		}
	}
	wantErr(t, second(CreateStorage(NewMemStorage(nil), 4*mib, testKey, &Options{ReadOnly: true})), ErrInvalidOption)
}

// waitClock returns when the clock shows more than old: on Windows it moves in
// steps, and two operations in a row may get the same time.
func waitClock(old time.Time) {
	for !time.Now().After(old) {
		time.Sleep(time.Millisecond)
	}
}

// TestSmallPromises checks behaviour stated in comments.
func TestSmallPromises(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, &Options{Commit: CommitOnSync})
	must(t, v.WriteFile("f", []byte("text"), 0))
	old := must2(v.Stat("f")).ModTime()
	waitClock(old)
	must(t, v.Truncate("f", 2))
	if !must2(v.Stat("f")).ModTime().After(old) {
		t.Error("Truncate did not change the modification time")
	}
	wantErr(t, second(v.ReadFile("f/x/y")), ErrNotDir)
	var link *os.LinkError
	if err := v.Rename("none", "x"); !errors.As(err, &link) || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Rename: %v", err)
	}

	// With O_SYNC a write is durable at once.
	f := must2(v.OpenFile("f", os.O_WRONLY|os.O_SYNC, 0))
	must2(f.Write([]byte("new")))
	d, err := OpenStorage(NewMemStorage(s.Bytes()), testKey, nil)
	must(t, err)
	if b := must2(d.ReadFile("f")); string(b) != "new" {
		t.Errorf("O_SYNC: %q", b)
	}

	st := must2(v.Stats())
	if st.Available <= 0 || st.Available > st.Size-st.Used {
		t.Errorf("available %d of %d, used %d", st.Available, st.Size, st.Used)
	}

	// Files left without a name stay when the image is opened read-only.
	must2(must2(v.Replace("g")).Write([]byte("unfinished")))
	must(t, v.Sync())
	d, err = OpenStorage(NewMemStorage(s.Bytes()), testKey, &Options{ReadOnly: true})
	must(t, err)
	if d.isDirty() || len(must2(d.list(orphanIno))) != 1 {
		t.Error("opening read-only changed something")
	}
	must(t, d.Check())
	nothing := func(*Tx) error { t.Error("transaction was run"); return nil }
	wantErr(t, d.Update(nothing), ErrReadOnly)
	must(t, d.Close())
	wantErr(t, d.Update(nothing), fs.ErrClosed)

	// Content that does not match its inode is an error, not a short file.
	ino := must2(v.walk("f")).ino
	must(t, v.treePut(metaKey(ino, kindInline, ""), []byte("too long")))
	wantErr(t, second(v.ReadFile("f")), ErrCorrupted)
}

// A failed Open must leave the image file unlocked.
func TestFailedOpenUnlocks(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "x.img")
	v, err := Create(p, 4*mib, testKey, nil)
	must(t, err)
	must(t, v.Close())
	wrong := RawKey(make([]byte, keySize))
	for range 3 {
		wantErr(t, second(Open(p, wrong, nil)), ErrWrongKey)
	}
	v, err = Open(p, testKey, nil)
	must(t, err)
	must(t, v.Close())
}

func TestInvalidArguments(t *testing.T) {
	t.Parallel()
	for _, size := range []int64{0, 4*mib - blockSize, 4*mib + 1, maxBlocks*blockSize + blockSize} {
		s := NewMemStorage(nil)
		wantErr(t, second(CreateStorage(s, size, testKey, nil)), ErrInvalidOption)
		if n := must2(s.Size()); n != 0 {
			t.Errorf("size %d: storage was changed", size)
		}
	}
	for _, k := range []KDFParams{{0, 64, 1}, {1, 64, 0}, {1, 31, 4}} {
		wantErr(t, second(CreateStorage(NewMemStorage(nil), 4*mib, testKey, &Options{KDF: k})), ErrInvalidOption)
	}
	v, s := newMem(t, 4*mib, nil)
	for _, i := range []int{-1, 1, slotCount} {
		wantErr(t, v.RemoveKey(i), ErrInvalidKey)
	}
	wantErr(t, second(v.AddKey(RawKey([]byte("short")))), ErrInvalidKey)
	must(t, v.Close())

	wantErr(t, second(s.WriteAt(make([]byte, 2), 4*mib-1)), io.ErrShortWrite)
	if n, err := s.ReadAt(make([]byte, 5), 4*mib-3); n != 3 || err != io.EOF {
		t.Error(n, err)
	}
	must(t, s.Truncate(5*mib))
	must(t, second(OpenStorage(s, testKey, nil)))

	_, text := GenerateRecoveryKey()
	must(t, second(ParseRecoveryKey(" "+text[:9]+"\r\n\t"+text[9:]+"\n")))
	for _, bad := range []string{"", text[:len(text)-3], text + "AAAAAAAA", "!" + text[1:]} {
		wantErr(t, second(ParseRecoveryKey(bad)), ErrInvalidKey)
	}
}
