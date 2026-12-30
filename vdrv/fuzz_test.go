package vdrv

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io/fs"
	"math/rand/v2"
	"os"
	"slices"
	"testing"
	"time"
)

// Fuzz targets. An ordinary test run only executes the seeds; to search for
// new failures run, for example:
//
//	go test -run '^$' -fuzz FuzzHostileImage -fuzztime 5m -fuzzminimizetime 20x ./vdrv
//
// Without the limit on minimization the slower targets hardly make progress.

// FuzzNode checks that a decoded tree node survives encoding, and that no
// input makes the decoder panic.
func FuzzNode(f *testing.F) {
	leaf := &node{keys: [][]byte{inodeKey(1), metaKey(1, kindEntry, "a")}, vals: [][]byte{make([]byte, inodeSize), make([]byte, 9)}}
	f.Add(leaf.encode())
	inner := &node{level: 1, keys: [][]byte{inodeKey(1), inodeKey(5)}, kids: make([]child, 2)}
	f.Add(inner.encode())
	badSize := inner.encode()
	badSize[blockSize-refSize+15] = 2
	f.Add(badSize)
	io := &blockIO{blocks: 1 << 20}
	f.Fuzz(func(t *testing.T, b []byte) {
		b = append(b, make([]byte, blockSize)...)[:blockSize:blockSize]
		n, err := decodeNode(b)
		if err != nil {
			wantErr(t, err, ErrCorrupted)
			return
		}
		if !slices.IsSortedFunc(n.keys, bytes.Compare) {
			t.Fatal("keys out of order")
		}
		if n.size() > blockSize {
			return // entries overlap: possible only in a forged node
		}
		again, err := decodeNode(n.encode())
		must(t, err)
		if again.level != n.level || len(again.keys) != len(n.keys) {
			t.Fatal("node changed")
		}
		for i := range n.keys {
			if n.level > 0 && n.kids[i].r.size == 0 {
				// Encoding loses an unknown size, so such a reference must
				// never be usable.
				r := n.kids[i].r
				for typ := typeTree; typ <= typeSplit; typ++ {
					wantErr(t, io.validate(&r, typ), ErrCorrupted)
				}
				again.kids[i].r.size = 0
			}
			if !bytes.Equal(n.keys[i], again.keys[i]) || n.level == 0 && !bytes.Equal(n.vals[i], again.vals[i]) ||
				n.level > 0 && n.kids[i].r != again.kids[i].r {
				t.Fatalf("entry %d changed", i)
			}
		}
	})
}

// FuzzHeader plays an attacker without the key who rewrites the header.
func FuzzHeader(f *testing.F) {
	// The image must be the same in every fuzzing process: a header from an
	// image with another UUID would never get as far as the HMAC.
	image := goldenImage(f)
	keys := []Key{testKey, goldenPassword(f)}
	genuine := image[:blockSize]
	f.Add(genuine[:headerSumOff], true)
	f.Add(genuine[:200], false)
	limit := &Options{KDFLimit: KDFParams{Time: 2, Memory: 64, Threads: 4}}
	f.Fuzz(func(t *testing.T, b []byte, second bool) {
		h := bytes.Clone(genuine)
		copy(h[:headerSumOff], b)
		resum(h)
		img := withHeader(image, h)
		if second { // the other copy stays genuine
			copy(img[headerAddr[1]*blockSize:], genuine)
		}
		for _, k := range keys {
			v, err := OpenStorage(NewMemStorage(bytes.Clone(img)), k, limit)
			if err != nil {
				continue
			}
			if v.hdr.raw != [blockSize]byte(genuine) {
				t.Fatal("a forged header was accepted")
			}
			must(t, v.Check())
		}
	})
}

// byteSource feeds the random choices of a test from the fuzz input, so the
// fuzzer controls every decision. When the input ends it continues with a
// fixed generator.
type byteSource struct {
	b    []byte
	rest rand.Source
}

func (s *byteSource) Uint64() uint64 {
	if len(s.b) == 0 {
		return s.rest.Uint64()
	}
	var x [8]byte
	n := copy(x[:], s.b[:min(3, len(s.b))])
	s.b = s.b[n:]
	// rand.Rand takes small numbers from the high bits of either half.
	v := uint64(binary.LittleEndian.Uint32(x[:]))<<8 | uint64(x[0])
	return v<<32 | v
}

// FuzzOperations compares the image with a model after arbitrary operations.
func FuzzOperations(f *testing.F) {
	for seed := range byte(6) {
		b := make([]byte, 300)
		rand.NewChaCha8([32]byte{seed}).Read(b)
		f.Add(b, seed)
	}
	f.Fuzz(func(t *testing.T, b []byte, mode byte) {
		src := &byteSource{b, rand.NewPCG(1, 2)}
		opt := &Options{Commit: CommitMode(mode % 3)}
		if mode&8 != 0 {
			opt.CacheSize = -1
		}
		v, s := newMem(t, 4*mib, opt)
		w := &world{r: rand.New(src), v: v, model: map[string][]byte{}, maxSize: 1200 << 10}
		if mode&16 != 0 {
			w.maxSize = 3000
		}
		for i := 0; len(src.b) > 0 && i < 150; i++ {
			must(t, w.step())
			if i%16 == 15 {
				w.v = reopen(t, w.v, s, opt)
			}
		}
		must(t, w.v.Check())
		w.v = reopen(t, w.v, s, opt)
		must(t, w.v.Check())
		must(t, verify(w.v, w.model))
		must(t, w.v.Close())
	})
}

// editAEAD changes metadata before encryption as the fuzz input says: each
// 5 bytes are a block number, an offset and a new value.
type editAEAD struct {
	cipher.AEAD
	edits []byte
	n     *int
}

func (e editAEAD) Seal(dst, nonce, plain, aad []byte) []byte {
	if blockType(aad[16+14]) != typeData {
		plain = bytes.Clone(plain)
		for i := 0; i+5 <= len(e.edits); i += 5 {
			if int(e.edits[i]) == *e.n {
				off := int(binary.LittleEndian.Uint16(e.edits[i+1:])) % len(plain)
				binary.LittleEndian.PutUint16(plain[min(off, len(plain)-2):], binary.LittleEndian.Uint16(e.edits[i+3:]))
			}
		}
		*e.n++
	}
	return e.AEAD.Seal(dst, nonce, plain, aad)
}

// FuzzHostileImage opens images made by an attacker who knows the key. Errors
// are expected; panics and hangs are not.
func FuzzHostileImage(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 0})
	f.Add([]byte{0, 16, 0, 255, 255, 1, 4, 0, 9, 9})
	f.Add([]byte{2, 0, 15, 5, 0, 3, 14, 0, 5, 0, 1, 100, 15, 2, 2})
	f.Fuzz(func(t *testing.T, edits []byte) {
		if len(edits) > 200 {
			return
		}
		v, s := newMem(t, 4*mib, &Options{CacheSize: -1, Commit: CommitOnSync})
		for _, d := range []string{"a/b", "c"} {
			must(t, v.MkdirAll(d, 0))
		}
		for i, n := range []string{"a/x", "a/b/y", "c/z", "w"} {
			must(t, v.WriteFile(n, make([]byte, i*900), 0))
		}
		for i := range 30 {
			must(t, v.WriteFile("c/"+string(rune('A'+i)), make([]byte, 300), 0))
		}
		big := must2(v.Create("big"))
		must2(big.WriteAt([]byte("x"), 3*mib))
		must2(big.WriteAt([]byte("x"), 9*mib))
		must(t, big.Close())
		n := 0
		v.io.aead = editAEAD{v.io.aead, edits, &n}
		_ = v.Close()

		start := time.Now()
		d, err := OpenStorage(s, testKey, nil)
		if err != nil {
			return
		}
		_ = d.Check()
		count := 0
		_ = fs.WalkDir(d, ".", func(p string, e fs.DirEntry, err error) error {
			if count++; count > 200 {
				return fs.SkipAll
			}
			if err == nil && !validName(e.Name()) && p != "." {
				t.Fatalf("bad name %q", e.Name())
			}
			if err == nil && !e.IsDir() {
				if f, err := d.OpenFile(p, os.O_RDONLY, 0); err == nil {
					_, _ = f.ReadAt(make([]byte, 10_000), 0)
					_, _ = f.ReadAt(make([]byte, 100), 9*mib)
					_ = f.Close()
				}
			}
			return nil
		})
		_ = d.WriteFile("a/x", make([]byte, 5000), 0)
		_ = d.Rename("a/b", "c/b")
		_ = d.Truncate("big", 4*mib)
		_ = d.Truncate("w", 10*mib)
		_ = d.Update(func(tx *Tx) error { return errors.Join(tx.RemoveAll("c"), errors.New("undo")) })
		for _, n := range []string{"a", "c", "big", "w"} {
			_ = d.RemoveAll(n)
		}
		_ = d.Close()
		if time.Since(start) > 10*time.Second {
			t.Fatal("took too long")
		}
	})
}
