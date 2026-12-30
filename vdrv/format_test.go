package vdrv

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests hold the library to docs/format.md: a reader written separately
// in another language must see the same files, and images made by earlier
// versions must keep opening.

const goldenPath = "testdata/golden-v1.img.gz"

// goldenRecovery is the text form of the bytes 0 to 31, computed separately.
const goldenRecovery = "AAAQEA-YEAUDA-OCAJBI-FQYDIO-B4IBCE-QTCQKR-MFYYDE-NBWHA5-DYPWGD-ONFE"

// readerKey describes a key for testdata/read_image.py.
type readerKey struct {
	kind  string
	key   []byte
	files []string
}

// needReader skips the test where the independent reader cannot run.
func needReader(t *testing.T) {
	t.Helper()
	if os.Getenv("VDRV_READER") == "require" {
		return
	}
	if err := exec.Command("python3", "-c", "import cryptography").Run(); err != nil {
		t.Skip("python3 with the cryptography package is not available")
	}
	if err := exec.Command("openssl", "kdf", "-keylen", "32", "-kdfopt", "pass:x", "-kdfopt", "salt:12345678",
		"-kdfopt", "iter:1", "-kdfopt", "memcost:8", "-kdfopt", "lanes:1", "ARGON2ID").Run(); err != nil {
		t.Skip("openssl 3.2 or newer is not available")
	}
}

// independent reads the image with the Python reader and compares the result
// with what the library sees.
func independent(t *testing.T, path string, k readerKey, v *Volume) {
	t.Helper()
	args := append([]string{"testdata/read_image.py", path, k.kind, hex.EncodeToString(k.key)}, k.files...)
	cmd := exec.Command("python3", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("independent reader: %v\n%s", err, stderr.String())
	}
	got := map[string][4]any{}
	d := json.NewDecoder(bytes.NewReader(out))
	d.UseNumber()
	must(t, d.Decode(&got))
	n := 0
	must(t, fs.WalkDir(v, ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		n++
		fi, err := e.Info()
		if err != nil {
			return err
		}
		want := [4]string{"dir", "0", "", fmt.Sprint(fi.ModTime().UnixNano())}
		if !e.IsDir() {
			b, err := v.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			want = [4]string{"file", fmt.Sprint(len(b)), hex.EncodeToString(sum[:]), want[3]}
		}
		if g := fmt.Sprint(got[p]); g != fmt.Sprint(want) {
			return fmt.Errorf("%s: independent reader sees %s, library sees %s", p, g, want)
		}
		return nil
	}))
	if n != len(got) {
		t.Fatalf("independent reader sees %d entries, library sees %d", len(got), n)
	}
}

func TestIndependentReader(t *testing.T) {
	t.Parallel()
	needReader(t)
	raw := readerKey{kind: "raw", key: testKey.secret}

	t.Run("random", func(t *testing.T) {
		for seed := range uint64(3) {
			t.Run(fmt.Sprint(seed), func(t *testing.T) {
				t.Parallel()
				p := filepath.Join(t.TempDir(), "disk.img")
				v, err := Create(p, 16*mib, testKey, &Options{Commit: CommitOnSync})
				must(t, err)
				w := &world{r: newRand(seed + 500), v: v, model: map[string][]byte{}, maxSize: 1500 << 10}
				for range 250 {
					must(t, w.step())
					if w.r.IntN(9) == 0 {
						must(t, v.Sync())
					}
				}
				must(t, v.Sync())
				must(t, verify(v, w.model))
				independent(t, p, raw, v)
				must(t, v.Close())
			})
		}
	})

	// Split blocks, a file with a map of height 2 or more, and many tree levels.
	t.Run("structures", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "disk.img")
		v, err := Create(p, 8*mib, testKey, &Options{Commit: CommitOnSync})
		must(t, err)
		n := 0
		for ; ; n++ {
			if err := v.WriteFile(fmt.Sprint("s", n), pattern(newRand(uint64(n)), blockSize), 0); errors.Is(err, ErrNoSpace) {
				break
			} else {
				must(t, err)
			}
		}
		must(t, v.Sync())
		for i := range n {
			if i%16 != 0 {
				must(t, v.Remove(fmt.Sprint("s", i)))
			}
		}
		must(t, v.Sync())
		must(t, v.WriteFile("split", pattern(newRand(1), 2*mib), 0))
		must(t, v.WriteFile("sparse", []byte("start"), 0))
		must(t, v.Truncate("sparse", 20*mib))
		f := must2(v.OpenFile("sparse", os.O_RDWR, 0))
		must2(f.WriteAt([]byte("end"), 20*mib-3))
		must(t, f.Close())
		for i := range 300 {
			must(t, v.WriteFile(fmt.Sprintf("%0200d", i), []byte{byte(i)}, 0))
		}
		must(t, v.Sync())
		types := map[blockType]int{}
		must(t, v.check(func(_ ref, typ blockType) { types[typ]++ }))
		if types[typeSplit] == 0 || types[typeMap] < 4 {
			t.Fatalf("structures are missing: %v", types)
		}
		independent(t, p, raw, v)
		must(t, v.Close())
	})

	// More than 128 MiB, so the bitmap has several blocks and its own map.
	t.Run("keys and large bitmap", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p, kf1, kf2 := filepath.Join(dir, "disk.img"), filepath.Join(dir, "k1"), filepath.Join(dir, "k2")
		must(t, os.WriteFile(kf1, []byte("key file one"), 0o600))
		must(t, os.WriteFile(kf2, []byte("key file two"), 0o600))
		both, err := Password("p\u00e4ssw\u00f6rd").WithKeyFile(strings.NewReader("key file two"))
		must(t, err)
		both, err = both.WithKeyFile(strings.NewReader("key file one"))
		must(t, err)
		v, err := Create(p, 300*mib+blockSize*5, Password("first"), &Options{KDF: KDFParams{Time: 2, Memory: 1024, Threads: 3}})
		must(t, err)
		recovery, _ := GenerateRecoveryKey()
		must2(v.AddKey(both))
		must2(v.AddKey(recovery))
		must2(v.AddKey(testKey))
		must(t, v.ChangePassword(Password("first"), Password("second")))
		must(t, v.WriteFile("f", []byte("data"), 0))
		for _, k := range []readerKey{
			raw,
			{kind: "password", key: []byte("second")},
			{kind: "password", key: []byte("p\u00e4ssw\u00f6rd"), files: []string{kf1, kf2}},
			{kind: "recovery", key: recovery.secret},
		} {
			independent(t, p, k, v)
		}
		must(t, v.Close())
	})
}

// goldenImage returns the image stored in the repository.
func goldenImage(t testing.TB) []byte {
	z, err := gzip.NewReader(bytes.NewReader(must2(os.ReadFile(goldenPath))))
	must(t, err)
	var img bytes.Buffer
	must2(img.ReadFrom(z))
	return img.Bytes()
}

// goldenPassword needs a key file as well.
func goldenPassword(t testing.TB) Key {
	k, err := Password("golden password").WithKeyFile(strings.NewReader("golden key file"))
	must(t, err)
	return k
}

// TestGoldenImage opens an image stored in the repository. If it fails, the
// format has changed: images of existing users would stop opening too.
// VDRV_UPDATE_GOLDEN=1 replaces the image after a deliberate change.
func TestGoldenImage(t *testing.T) {
	t.Parallel()
	when := time.Unix(1_000_000_000, 123456789)
	model := map[string][]byte{
		"dir": nil, "dir/sub": nil, "empty": {},
		"dir/inline":    []byte("a small file"),
		"dir/sub/small": pattern(newRand(1), 10_000),
		"large":         make([]byte, 5*mib),
	}
	copy(model["large"][3*mib:], pattern(newRand(2), 70_000))
	recovery, err := ParseRecoveryKey(goldenRecovery)
	must(t, err)
	password := goldenPassword(t)

	if os.Getenv("VDRV_UPDATE_GOLDEN") != "" {
		v, s := newMem(t, 4*mib, nil)
		must2(v.AddKey(password))
		must2(v.AddKey(recovery))
		must(t, v.Update(func(tx *Tx) error {
			must(t, tx.MkdirAll("dir/sub", 0))
			for _, n := range []string{"empty", "dir/inline", "dir/sub/small"} {
				must(t, tx.WriteFile(n, model[n], 0))
			}
			f := must2(tx.Create("large"))
			must2(f.WriteAt(model["large"][3*mib:3*mib+70_000], 3*mib))
			return errors.Join(f.Truncate(5*mib), f.Close(), tx.Chtimes("dir/inline", when, when))
		}))
		must(t, v.Close())
		var buf bytes.Buffer
		z := must2(gzip.NewWriterLevel(&buf, gzip.BestCompression))
		must2(z.Write(s.Bytes()))
		must(t, z.Close())
		must(t, os.WriteFile(goldenPath, buf.Bytes(), 0o644))
	}

	img := goldenImage(t)
	for _, k := range []Key{testKey, password, recovery} {
		v, err := OpenStorage(NewMemStorage(bytes.Clone(img)), k, nil)
		must(t, err)
		must(t, v.Check())
		must(t, verify(v, model))
		if m := must2(v.Stat("dir/inline")).ModTime(); !m.Equal(when) {
			t.Errorf("mtime %v", m)
		}
		must(t, v.WriteFile("new", []byte("still writable"), 0))
		must(t, v.Close())
	}
}
