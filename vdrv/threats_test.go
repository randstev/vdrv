package vdrv

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// Tests for the threat matrix in docs/threats.md.

// TestThreatMatrix keeps the matrix honest: every test it names must exist.
func TestThreatMatrix(t *testing.T) {
	t.Parallel()
	doc, err := os.ReadFile("../docs/threats.md")
	must(t, err)
	var src []byte
	for _, p := range must2(filepath.Glob("*_test.go")) {
		src = append(src, must2(os.ReadFile(p))...)
	}
	names := regexp.MustCompile("`((?:Test|Fuzz)\\w+)`").FindAllSubmatch(doc, -1)
	if len(names) < 20 {
		t.Fatalf("only %d tests in the matrix", len(names))
	}
	for _, m := range names {
		if !bytes.Contains(src, []byte("func "+string(m[1])+"(t *testing.T)")) &&
			!bytes.Contains(src, []byte("func "+string(m[1])+"(f *testing.F)")) {
			t.Errorf("no such test: %s", m[1])
		}
	}
}

// resum makes a modified header pass the unkeyed checksum, as an attacker would.
func resum(b []byte) []byte {
	sum := sha256.Sum256(b[:headerSumOff])
	copy(b[headerSumOff:], sum[:])
	return b
}

// withHeader returns a copy of the image with both header copies replaced.
func withHeader(image, h []byte) []byte {
	b := bytes.Clone(image)
	for _, a := range headerAddr {
		copy(b[a*blockSize:], h)
	}
	return b
}

func TestNoPlaintextInImage(t *testing.T) {
	t.Parallel()
	s := NewMemStorage(nil)
	v, err := CreateStorage(s, 4*mib, Password("PASSWORD-marker"), &Options{KDF: fastKDF})
	must(t, err)
	must(t, v.Mkdir("DIRNAME-marker", 0))
	must(t, v.WriteFile("DIRNAME-marker/FILENAME-marker", []byte("INLINE-marker"), 0))
	must(t, v.WriteFile("small", bytes.Repeat([]byte("SMALL-marker"), 1000), 0))
	must(t, v.WriteFile("large", bytes.Repeat([]byte("LARGE-marker"), 100_000), 0))
	must(t, v.Remove("small"))
	master := bytes.Clone(v.master)
	raw := s.Bytes()
	for _, m := range []string{"PASSWORD-marker", "DIRNAME-marker", "FILENAME-marker", "INLINE-marker", "SMALL-marker", "LARGE-marker", string(master)} {
		if bytes.Contains(raw, []byte(m)) {
			t.Errorf("%q is visible in the image", m)
		}
	}
	keys := v.keys
	must(t, v.Close())
	for _, k := range [][]byte{v.master, keys.header, keys.super, keys.block} {
		if !bytes.Equal(k, make([]byte, keySize)) {
			t.Error("a key was not wiped by Close")
		}
	}
}

// nonceAEAD remembers which plaintext each nonce was used for.
type nonceAEAD struct {
	cipher.AEAD
	seen map[string][32]byte
	t    *testing.T
}

func (n nonceAEAD) Seal(dst, nonce, plain, aad []byte) []byte {
	sum := sha256.Sum256(append(bytes.Clone(plain), aad...))
	if old, ok := n.seen[string(nonce)]; ok && old != sum {
		n.t.Error("nonce reused for different content")
	}
	n.seen[string(nonce)] = sum
	return n.AEAD.Seal(dst, nonce, plain, aad)
}

// Two copies of one image share the key and are written independently.
func TestNonceNeverRepeats(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	must(t, v.WriteFile("f", make([]byte, 5000), 0))
	must(t, v.Close())
	seen := map[string][32]byte{}
	for copyNo := range 2 {
		c, err := OpenStorage(NewMemStorage(s.Bytes()), testKey, nil)
		must(t, err)
		c.io.aead = nonceAEAD{c.io.aead, seen, t}
		for i := range 50 {
			must(t, c.WriteFile(fmt.Sprint(i%5), bytes.Repeat([]byte{byte(copyNo)}, i*200), 0))
		}
	}
	if len(seen) < 200 {
		t.Fatalf("only %d nonces seen", len(seen))
	}
}

func TestEqualContentLooksDifferent(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	must(t, v.WriteFile("a", bytes.Repeat([]byte{1}, 40*blockSize), 0))
	seen := map[[32]byte]uint64{}
	raw := s.Bytes()
	must(t, v.check(func(r ref, typ blockType) {
		sum := sha256.Sum256(raw[r.addr*blockSize : (r.addr+1)*blockSize])
		if other, ok := seen[sum]; ok {
			t.Errorf("blocks %d and %d look the same", other, r.addr)
		}
		seen[sum] = r.addr
	}))
}

func TestImageFileIsPrivate(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("no Unix permissions")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "disk.img")
	v, err := Create(p, 4*mib, testKey, nil)
	must(t, err)
	b := filepath.Join(dir, "backup.img")
	must(t, v.Backup(b))
	must(t, v.Close())
	for _, p := range []string{p, b} {
		if m := must2(os.Stat(p)).Mode().Perm(); m&0o077 != 0 {
			t.Errorf("%s has mode %v", filepath.Base(p), m)
		}
	}
}

// A removed or replaced key must leave no usable slot behind in the image.
func TestRemovedKeyLeavesNoSlot(t *testing.T) {
	t.Parallel()
	opt := &Options{KDF: fastKDF}
	v, s := newMem(t, 4*mib, opt)
	i := must2(v.AddKey(Password("one")))
	first := v.hdr.slots[i]
	must(t, v.ChangePassword(Password("one"), Password("two")))
	second := v.hdr.slots[i]
	must(t, v.RemoveKey(i))
	for _, old := range []slot{first, second} {
		if bytes.Contains(s.Bytes(), old.box()) {
			t.Error("an old wrapped key is still in the image")
		}
	}
}

// Any change to the header by someone without the key must be noticed.
func TestHeaderTampering(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	must(t, v.Close())
	image := s.Bytes()
	for off := 0; off < blockSize; off++ {
		if off >= 400 && off < headerSumOff-8 && off%37 != 0 {
			continue // empty slots and reserved bytes are sampled
		}
		h := bytes.Clone(image[:blockSize])
		h[off] ^= 0x01
		if off < headerSumOff {
			resum(h)
		}
		if _, err := OpenStorage(NewMemStorage(withHeader(image, h)), testKey, nil); err == nil {
			t.Fatalf("header byte %d can be changed unnoticed", off)
		}
	}
}

// hugeStorage claims to be enormous, like a sparse file can be.
type hugeStorage struct{ *MemStorage }

func (hugeStorage) Size() (int64, error) { return 1 << 62, nil }

// The size in the header must not be trusted before the header is
// authenticated: it determines how much memory is allocated.
func TestForgedSizeDoesNotExhaustMemory(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	must(t, v.Close())
	image := s.Bytes()
	h := bytes.Clone(image[:blockSize])
	h[46] = 1 // 2^48 blocks
	h[40], h[41] = 0, 0
	_, err := OpenStorage(hugeStorage{NewMemStorage(withHeader(image, resum(h)))}, testKey, nil)
	wantErr(t, err, ErrCorrupted)
}

// Blocks are valid on their own, but not in another place, at another time or
// in another image.
func TestMovedBlocks(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, &Options{CacheSize: -1})
	addr := func(name string) uint64 {
		st := must2(v.peek(must2(v.walk(name)).ino))
		return must2(v.mapGet(&st.m, 0)).addr
	}
	must(t, v.WriteFile("a", bytes.Repeat([]byte("a"), 4096), 0))
	must(t, v.WriteFile("b", bytes.Repeat([]byte("b"), 4096), 0))
	block := func(image []byte, a uint64) []byte { return bytes.Clone(image[a*blockSize : (a+1)*blockSize]) }
	a, b := addr("a"), addr("b")
	old := s.Bytes()

	// Swapped while the image is open.
	must2(s.WriteAt(block(old, b), int64(a)*blockSize))
	must2(s.WriteAt(block(old, a), int64(b)*blockSize))
	for _, n := range []string{"a", "b"} {
		_, err := v.ReadFile(n)
		wantErr(t, err, ErrCorrupted)
	}
	must2(s.WriteAt(block(old, a), int64(a)*blockSize))
	must2(s.WriteAt(block(old, b), int64(b)*blockSize))
	must2(v.ReadFile("a"))

	// An older version of a block put back at the same address.
	before := map[uint64][]byte{}
	for i := 0; ; i++ {
		must(t, v.WriteFile("a", bytes.Repeat([]byte{byte(i)}, 4096), 0))
		a = addr("a")
		if before[a] != nil {
			break
		}
		if i > 2000 {
			t.Fatal("no address was reused")
		}
		before[a] = block(s.Bytes(), a)
	}
	must2(s.WriteAt(before[a], int64(a)*blockSize))
	_, err := v.ReadFile("a")
	wantErr(t, err, ErrCorrupted)
}

// Parts of two images with the same password do not mix.
func TestMixedImages(t *testing.T) {
	t.Parallel()
	a, as := newMem(t, 4*mib, nil)
	b, bs := newMem(t, 4*mib, nil)
	must(t, errors.Join(a.Close(), b.Close()))
	mixed := withHeader(as.Bytes(), bs.Bytes()[:blockSize])
	_, err := OpenStorage(NewMemStorage(mixed), testKey, nil)
	wantErr(t, err, ErrCorrupted)
}

// Destroying the newest superblock rolls the image back by one generation.
// Only the generation number kept by the application reveals that.
func TestSuperblockRollback(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	must(t, v.WriteFile("f", nil, 0))
	gen := v.Generation()
	must(t, v.Close())
	image := s.Bytes()
	for _, a := range superAddr[gen%2] {
		clear(image[a*blockSize : (a+1)*blockSize])
	}
	_, err := OpenStorage(NewMemStorage(bytes.Clone(image)), testKey, &Options{MinGeneration: gen})
	wantErr(t, err, ErrRollback)
	for _, a := range superAddr[1-gen%2] {
		clear(image[a*blockSize : (a+1)*blockSize])
	}
	_, err = OpenStorage(NewMemStorage(image), testKey, nil)
	wantErr(t, err, ErrCorrupted)
}

// An image may come from someone else. Names in it must not lead a program
// that extracts files out of its directory.
func TestHostileNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"..", ".", "", "../../etc/passwd", "a/b", "/abs", "nul\x00", "\xff\xfe", strings.Repeat("x", 256)} {
		v, s := newMem(t, 4*mib, nil)
		must(t, v.WriteFile("f", nil, 0))
		e := must2(v.lookup(rootIno, "f"))
		must(t, v.unlink(rootIno, "f"))
		e.name = name
		must(t, v.link(rootIno, e))
		must(t, v.Close())
		v, err := OpenStorage(s, testKey, nil)
		must(t, err)
		if list, err := v.ReadDir("."); !errors.Is(err, ErrCorrupted) || len(list) > 0 {
			t.Errorf("name %q was returned: %v", name, err)
		}
		wantErr(t, v.Check(), ErrCorrupted)
	}
}

func TestDefaultsAreStrong(t *testing.T) {
	t.Parallel()
	if min := (KDFParams{Time: 3, Memory: 64 * 1024, Threads: 4}); !min.within(DefaultKDF) || !DefaultKDF.within(DefaultKDFLimit) {
		t.Error("default password hashing is weaker than RFC 9106 recommends")
	}
	for _, k := range []Key{{}, Password(""), RawKey(nil), RawKey(make([]byte, 16))} {
		_, err := CreateStorage(NewMemStorage(nil), 4*mib, k, nil)
		wantErr(t, err, ErrInvalidKey)
	}
}

// One damaged data block costs one file, which can still be removed.
func TestDamageStaysLocal(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, &Options{CacheSize: -1})
	for i := range 10 {
		must(t, v.WriteFile(fmt.Sprint(i), bytes.Repeat([]byte{byte(i)}, 9000), 0))
	}
	st := must2(v.peek(must2(v.walk("3")).ino))
	must2(s.WriteAt(make([]byte, 100), int64(must2(v.mapGet(&st.m, 1)).addr)*blockSize))
	for i := range 10 {
		_, err := v.ReadFile(fmt.Sprint(i))
		if i == 3 {
			wantErr(t, err, ErrCorrupted)
		} else {
			must(t, err)
		}
	}
	must(t, v.Remove("3"))
	must(t, v.Check())
}

// badSectors fails to read some addresses, like a dying disk.
type badSectors struct {
	*MemStorage
	bad map[int64]bool
}

func (b *badSectors) ReadAt(p []byte, off int64) (int, error) {
	if b.bad[off/blockSize] {
		return 0, io.ErrNoProgress
	}
	return b.MemStorage.ReadAt(p, off)
}

func TestUnreadableSectors(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	want := map[string][]byte{"f": bytes.Repeat([]byte{1}, 9000), "g": []byte("inline")}
	for n, b := range want {
		must(t, v.WriteFile(n, b, 0))
	}
	bad := map[int64]bool{int64(headerAddr[0]): true, int64(superAddr[0][0]): true, int64(superAddr[1][0]): true}
	must(t, v.check(func(r ref, typ blockType) {
		if typ != typeData {
			bad[int64(r.addr)] = true
		}
	}))
	must(t, v.Close())
	v, err := OpenStorage(&badSectors{s, bad}, testKey, nil)
	must(t, err)
	must(t, verify(v, want))
}

func TestImageFileSizeChanged(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 4*mib, nil)
	must(t, v.WriteFile("f", []byte("x"), 0))
	must(t, v.Close())
	image := s.Bytes()
	for _, n := range []int{0, 100, blockSize, 2 * mib, 4*mib - 1} {
		_, err := OpenStorage(NewMemStorage(bytes.Clone(image[:n])), testKey, nil)
		if !errors.Is(err, ErrCorrupted) && !errors.Is(err, ErrNotImage) {
			t.Errorf("image cut to %d bytes: %v", n, err)
		}
	}
	v, err := OpenStorage(NewMemStorage(append(bytes.Clone(image), "garbage"...)), testKey, nil)
	must(t, err)
	must(t, v.Check())
}

func TestPathsStayInside(t *testing.T) {
	t.Parallel()
	v, _ := newMem(t, 4*mib, nil)
	for _, p := range []string{"", "/", "/a", "../a", "a/../b", "a//b", "a/", "./a", "a\x00", "\xff"} {
		wantErr(t, v.WriteFile(p, nil, 0), fs.ErrInvalid)
		wantErr(t, v.Mkdir(p, 0), fs.ErrInvalid)
	}
}
