package vdrv

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// Tests for helpers.go.

func TestOpenOrCreate(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "x.img")
	wantErr(t, second(OpenOrCreate(p, 4*mib, testKey, &Options{ReadOnly: true})), fs.ErrNotExist)
	v, err := OpenOrCreate(p, 4*mib, testKey, nil)
	must(t, err)
	must(t, v.Put("f", []byte("kept")))
	wantErr(t, second(OpenOrCreate(p, 4*mib, testKey, nil)), ErrLocked)
	must(t, v.Close())
	wantErr(t, second(OpenOrCreate(p, 4*mib, RawKey(make([]byte, keySize)), nil)), ErrWrongKey)
	v, err = OpenOrCreate(p, 8*mib, testKey, nil)
	must(t, err)
	if string(must2(v.ReadFile("f"))) != "kept" || must2(v.Stats()).Size != 4*mib {
		t.Error("an existing image was changed")
	}
	must(t, v.Close())

	// What is not an image is never replaced.
	must(t, os.WriteFile(p, []byte("something else"), 0o600))
	wantErr(t, second(OpenOrCreate(p, 4*mib, testKey, nil)), ErrNotImage)
	if string(must2(os.ReadFile(p))) != "something else" {
		t.Error("a foreign file was overwritten")
	}
}

// helpers are the methods common to Volume and Tx.
type helpers interface {
	Put(string, []byte) error
	PutFrom(string, io.Reader) error
	PutJSON(string, any) error
	GetJSON(string, any) error
	Append(string, []byte) error
	Exists(string) (bool, error)
	Copy(string, string) error
	Import(string, string) error
	Export(string, string) error
	ReadFile(string) ([]byte, error)
	Mkdir(string, fs.FileMode) error
}

func TestHelpers(t *testing.T) {
	t.Parallel()
	big := pattern(newRand(1), 700_000)
	var model map[string][]byte
	use := func(h helpers) {
		must(t, h.Put("a/b/c", []byte("1")))
		must(t, h.Put("a/b/c", []byte("2")))
		must(t, h.PutFrom("x/big", bytes.NewReader(big)))
		must(t, h.Copy("x/big", "y/copy"))
		must(t, h.Copy("x/big", "x/big"))
		must(t, h.Append("log/today", []byte("one")))
		must(t, h.Append("log/today", []byte(" two")))
		must(t, h.Append("log/today", nil))
		must(t, h.PutJSON("j/s", map[string]int{"n": 5}))
		got := map[string]int{}
		must(t, h.GetJSON("j/s", &got))
		if got["n"] != 5 {
			t.Errorf("JSON: %v", got)
		}
		for name, want := range map[string]bool{".": true, "a/b": true, "a/b/c": true, "none": false, "none/x": false, "a/b/c/x": false} {
			if ok, err := h.Exists(name); ok != want || err != nil {
				t.Errorf("Exists(%q): %v, %v", name, ok, err)
			}
		}

		wantErr(t, second(h.Exists("../x")), fs.ErrInvalid)
		wantErr(t, h.Put("a/b", nil), ErrIsDir)
		wantErr(t, h.Put("a/b/c/d", nil), ErrNotDir)
		wantErr(t, h.Put("../x", nil), fs.ErrInvalid)
		wantErr(t, h.Put(".", nil), fs.ErrInvalid)
		wantErr(t, h.PutFrom("a/b", strings.NewReader("")), ErrIsDir)
		wantErr(t, h.Append("a/b", nil), ErrIsDir)
		wantErr(t, h.Copy("a", "z"), ErrIsDir)
		wantErr(t, h.Copy("none", "z"), fs.ErrNotExist)
		wantErr(t, h.GetJSON("none", &got), fs.ErrNotExist)
		if h.GetJSON("a/b", &got) == nil || h.GetJSON("x/big", &got) == nil || h.PutJSON("a/b/c", make(chan int)) == nil {
			t.Error("bad JSON was accepted")
		}
		// A failed source leaves the previous content.
		broken := io.MultiReader(bytes.NewReader(big), iotest.ErrReader(io.ErrClosedPipe))
		wantErr(t, h.PutFrom("a/b/c", broken), io.ErrClosedPipe)
		model = map[string][]byte{"a": nil, "a/b": nil, "a/b/c": []byte("2"), "x": nil, "x/big": big, "y": nil, "y/copy": big,
			"log": nil, "log/today": []byte("one two"), "j": nil, "j/s": []byte(`{"n":5}`)}
	}
	check := func(v *Volume, s *MemStorage) {
		must(t, verify(v, model))
		must(t, v.Check())
		if n := len(must2(v.list(orphanIno))); n != 0 {
			t.Errorf("%d unnamed files left", n)
		}
		// The default mode saves after every call, without Close.
		d, err := OpenStorage(NewMemStorage(s.Bytes()), testKey, nil)
		must(t, err)
		must(t, verify(d, model))
	}
	v, s := newMem(t, 16*mib, nil)
	use(v)
	check(v, s)
	v, s = newMem(t, 16*mib, nil)
	must(t, v.Update(func(tx *Tx) error {
		use(tx)
		wantErr(t, v.Put("q", nil), ErrInUpdate)
		wantErr(t, v.Import(t.TempDir(), "q"), ErrInUpdate)
		wantErr(t, v.Export(".", filepath.Join(t.TempDir(), "q")), ErrInUpdate)
		return nil
	}))
	check(v, s)
	r, err := OpenStorage(s, testKey, &Options{ReadOnly: true})
	must(t, err)
	wantErr(t, r.Append("log/today", []byte("x")), ErrReadOnly)
	wantErr(t, r.Import(t.TempDir(), "q"), ErrReadOnly)
}

func TestAppendNoSpace(t *testing.T) {
	t.Parallel()
	v, s := newMem(t, 8*mib, nil)
	must(t, v.Append("f", []byte("start")))
	wantErr(t, v.Append("f", make([]byte, 20*mib)), ErrNoSpace)
	if b := must2(v.ReadFile("f")); string(b) != "start" {
		t.Errorf("%d bytes after a failed append", len(b))
	}
	must(t, v.Append("f", []byte(" end")))
	// The default mode saves an append at once.
	d, err := OpenStorage(NewMemStorage(s.Bytes()), testKey, nil)
	must(t, err)
	must(t, verify(d, map[string][]byte{"f": []byte("start end")}))
	must(t, v.Check())
}

func TestImport(t *testing.T) {
	t.Parallel()
	host := t.TempDir()
	when := time.Unix(1_600_000_000, 0)
	big := pattern(newRand(2), 300_000)
	must(t, os.MkdirAll(filepath.Join(host, "sub", "empty"), 0o700))
	must(t, os.WriteFile(filepath.Join(host, "sub", "big"), big, 0o600))
	must(t, os.WriteFile(filepath.Join(host, "f"), []byte("new"), 0o600))
	for _, p := range []string{"f", "sub"} {
		must(t, os.Chtimes(filepath.Join(host, p), when, when))
	}
	v, _ := newMem(t, 8*mib, nil)
	must(t, v.Put("in/f", []byte("old")))
	must(t, v.Put("in/other", []byte("stays")))
	must(t, v.Import(host, "in"))
	model := map[string][]byte{"in": nil, "in/f": []byte("new"), "in/other": []byte("stays"),
		"in/sub": nil, "in/sub/empty": nil, "in/sub/big": big}
	must(t, verify(v, model))
	for _, p := range []string{"in/f", "in/sub"} {
		if m := must2(v.Stat(p)).ModTime(); !m.Equal(when) {
			t.Errorf("%s: time %v", p, m)
		}
	}
	must(t, v.Import(filepath.Join(host, "f"), "one/f"))
	must(t, v.Import(host, "."))
	for k, b := range map[string][]byte{"one": nil, "one/f": []byte("new"), "f": []byte("new"), "sub": nil, "sub/empty": nil, "sub/big": big} {
		model[k] = b
	}
	must(t, verify(v, model))

	// All or nothing.
	wantErr(t, v.Import(filepath.Join(host, "none"), "z"), fs.ErrNotExist)
	must(t, os.WriteFile(filepath.Join(host, "zz"), make([]byte, 20*mib), 0o600))
	wantErr(t, v.Import(host, "z"), ErrNoSpace)
	must(t, os.Remove(filepath.Join(host, "zz")))
	link := filepath.Join(host, "zlink")
	if os.Symlink("f", link) == nil {
		// Wine shows its links as ordinary files.
		if must2(os.Lstat(link)).Mode()&fs.ModeSymlink != 0 {
			wantErr(t, v.Import(host, "z"), fs.ErrInvalid)
		} else {
			t.Log("links are not visible here")
		}
	}
	must(t, verify(v, model))
	must(t, v.Check())
}

func TestImportItself(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	v, err := Create(filepath.Join(dir, "x.img"), 4*mib, testKey, nil)
	must(t, err)
	defer v.Close()
	wantErr(t, v.Import(dir, "all"), fs.ErrInvalid)
	must(t, verify(v, nil))
}

func TestExport(t *testing.T) {
	t.Parallel()
	v, _ := newMem(t, 8*mib, nil)
	big := pattern(newRand(3), 700_000)
	when := time.Unix(1_600_000_000, 0)
	must(t, v.Put("d/sub/big", big))
	must(t, v.Put("d/f", []byte("text")))
	must(t, v.Mkdir("d/empty", 0))
	must(t, v.Truncate("d/f", 5000)) // a hole at the end
	must(t, v.Chtimes("d/f", when, when))
	must(t, v.Chtimes("d", when, when))
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	must(t, v.Export("d", out))

	back, _ := newMem(t, 8*mib, nil)
	must(t, back.Import(out, "."))
	must(t, verify(back, map[string][]byte{"sub": nil, "sub/big": big, "empty": nil,
		"f": append([]byte("text"), make([]byte, 4996)...)}))
	for _, p := range []string{out, filepath.Join(out, "f")} {
		fi := must2(os.Stat(p))
		if !fi.ModTime().Equal(when) {
			t.Errorf("%s: time %v", p, fi.ModTime())
		}
		if runtime.GOOS != "windows" && runtime.GOOS != "plan9" && fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: others may read it: %v", p, fi.Mode())
		}
	}
	must(t, v.Export("d/f", filepath.Join(dir, "single")))
	must(t, v.Export(".", filepath.Join(dir, "all")))

	// Nothing on the host is overwritten.
	wantErr(t, v.Export("d", out), fs.ErrExist)
	wantErr(t, v.Export("d/f", filepath.Join(dir, "single")), fs.ErrExist)
	must2(os.Stat(filepath.Join(out, "sub", "big")))
	wantErr(t, v.Export("none", filepath.Join(dir, "none")), fs.ErrNotExist)

	// A name that this OS does not allow, or takes for another one.
	if runtime.GOOS == "windows" {
		for _, name := range []string{`a\b`, "CON", "a:b", "F"} {
			must(t, v.Put("bad/f", nil))
			must(t, v.Put("bad/"+name, nil))
			if v.Export("bad", filepath.Join(dir, "bad")) == nil {
				t.Errorf("%q was exported", name)
			}
			if _, err := os.Lstat(filepath.Join(dir, "bad")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%q left files: %v", name, err)
			}
			must(t, v.RemoveAll("bad"))
		}
	}
}

// A damaged or hostile image gives an error and leaves nothing on the host.
func TestExportHostile(t *testing.T) {
	t.Parallel()
	for name, spoil := range map[string]func(v *Volume, s *MemStorage){
		"cycle": func(v *Volume, _ *MemStorage) {
			d := must2(v.walk("d"))
			must(t, v.link(d.ino, entry{"z", d.ino, typeDir}))
		},
		"two names": func(v *Volume, _ *MemStorage) {
			d := must2(v.walk("d"))
			must(t, v.link(d.ino, entry{"z", must2(v.walk("d/f")).ino, typeFile}))
		},
		"data": func(v *Volume, s *MemStorage) {
			st := must2(v.peek(must2(v.walk("d/f")).ino))
			must2(s.WriteAt(make([]byte, 100), int64(must2(v.mapGet(&st.m, 1)).addr)*blockSize))
		},
	} {
		v, s := newMem(t, 4*mib, &Options{CacheSize: -1})
		must(t, v.Put("d/a", []byte("good")))
		must(t, v.Put("d/f", pattern(newRand(4), 9000)))
		spoil(v, s)
		out := filepath.Join(t.TempDir(), "out")
		if err := v.Export("d", out); !errors.Is(err, ErrCorrupted) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Lstat(out); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: files were left: %v", name, err)
		}
	}
}
