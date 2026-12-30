package vdrv_test

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"github.com/randstev/vdrv/vdrv"
)

// fast makes the examples run quickly. Do not weaken the parameters in a program.
var fast = &vdrv.Options{KDF: vdrv.KDFParams{Time: 1, Memory: 8, Threads: 1}}

func newVolume() *vdrv.Volume {
	v, err := vdrv.CreateStorage(vdrv.NewMemStorage(nil), 16<<20, vdrv.Password("password"), fast)
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func ExampleOpenOrCreate() {
	dir, err := os.MkdirTemp("", "vdrv")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	v, err := vdrv.OpenOrCreate(filepath.Join(dir, "data.img"), 16<<20, vdrv.Password("password"), fast)
	if err != nil {
		log.Fatal(err)
	}
	if err := v.Put("notes/today.txt", []byte("hello")); err != nil {
		log.Fatal(err)
	}
	b, err := v.ReadFile("notes/today.txt")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(b))
	if err := v.Close(); err != nil { // the only sign that something was not saved
		log.Fatal(err)
	}
	// Output: hello
}

func ExampleVolume_PutJSON() {
	v := newVolume()
	defer v.Close()

	type settings struct{ Theme string }
	if err := v.PutJSON("settings.json", settings{"dark"}); err != nil {
		log.Fatal(err)
	}
	var s settings
	if err := v.GetJSON("settings.json", &s); err != nil {
		log.Fatal(err)
	}
	fmt.Println(s.Theme)
	// Output: dark
}

func ExampleVolume_Update() {
	v := newVolume()
	defer v.Close()

	err := v.Update(func(tx *vdrv.Tx) error {
		if err := tx.Put("balance/alice", []byte("90")); err != nil {
			return err
		}
		return errors.New("changed my mind") // nothing is saved
	})
	fmt.Println(err)
	fmt.Println(v.Exists("balance/alice"))
	// Output:
	// changed my mind
	// false <nil>
}

// An image is a file system for the standard library.
func ExampleVolume_Open() {
	v := newVolume()
	defer v.Close()

	for _, name := range []string{"a.txt", "docs/b.txt", "docs/c.txt"} {
		if err := v.Put(name, nil); err != nil {
			log.Fatal(err)
		}
	}
	err := fs.WalkDir(v, ".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			fmt.Println(path)
		}
		return err
	})
	if err != nil {
		log.Fatal(err)
	}
	// Output:
	// a.txt
	// docs/b.txt
	// docs/c.txt
}
