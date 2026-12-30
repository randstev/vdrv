package vdrv

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"
)

const copyBuffer = 256 << 10

// OpenOrCreate opens an image, or creates one of the given size if the file does
// not exist. The size of an existing image does not change. A file that is
// damaged or is not an image gives an error and is left alone.
func OpenOrCreate(path string, size int64, key Key, opt *Options) (*Volume, error) {
	v, err := Open(path, key, opt)
	if !errors.Is(err, fs.ErrNotExist) || opt != nil && opt.ReadOnly {
		return v, err
	}
	return Create(path, size, key, opt)
}

// makeParent creates the missing directories above name.
func (v *Volume) makeParent(name string) error {
	_, _, err := v.walkParent(name)
	if err == fs.ErrNotExist {
		err = v.mkdirAll(path.Dir(name))
	}
	return err
}

func (a api) put(name string, data []byte) error {
	return a.write("write", name, true, func() error {
		if err := a.v.makeParent(name); err != nil {
			return err
		}
		return a.v.replaceFile(name, data)
	})
}

func (a api) putFrom(name string, r io.Reader) error {
	if err := a.write("write", name, false, func() error { return a.v.makeParent(name) }); err != nil {
		return err
	}
	f, err := a.replace(name)
	if err != nil {
		return err
	}
	if _, err := io.CopyBuffer(f, r, make([]byte, copyBuffer)); err != nil {
		return errors.Join(err, f.Discard())
	}
	return f.Close()
}

func (a api) appendFile(name string, data []byte) error {
	return a.write("append", name, true, func() error {
		v := a.v
		if err := v.makeParent(name); err != nil {
			return err
		}
		dir, e, exists, err := v.replaceTarget(name)
		if err != nil {
			return err
		}
		if !exists {
			if err := v.ensure(nameOpBlocks, false); err != nil {
				return err
			}
			if e, err = v.createNode(dir, e.name, typeFile); err != nil {
				return err
			}
		}
		n, start, err := v.writeFile(e.ino, data, 0, true)
		if err != nil && n > 0 && v.failed == nil {
			err = errors.Join(err, v.truncateFile(e.ino, start))
		}
		return err
	})
}

func (a api) exists(name string) (bool, error) {
	_, err := a.stat(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNotDir) {
		return false, nil
	}
	return err == nil, err
}

func (a api) copyFile(from, to string) error {
	f, err := a.openFile(from, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	return a.putFrom(to, f)
}

func (a api) putJSON(name string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return pathError("write", name, err)
	}
	return a.put(name, b)
}

func (a api) getJSON(name string, value any) error {
	b, err := a.readFile(name)
	if err != nil {
		return err
	}
	return pathError("read", name, json.Unmarshal(b, value))
}

// importTree copies from the host. info describes the host file.
func (a api) importTree(host, name string, info fs.FileInfo) error {
	switch {
	case info.IsDir():
		if err := a.write("mkdir", name, true, func() error { return a.v.mkdirAll(name) }); err != nil {
			return err
		}
		list, err := os.ReadDir(host)
		if err != nil {
			return err
		}
		for _, e := range list {
			info, err := e.Info()
			if err != nil {
				return err
			}
			if err := a.importTree(filepath.Join(host, e.Name()), path.Join(name, e.Name()), info); err != nil {
				return err
			}
		}
	case info.Mode().IsRegular():
		if err := a.importFile(host, name); err != nil {
			return err
		}
	default:
		return pathError("import", host, fmt.Errorf("%w: neither a file nor a directory", fs.ErrInvalid))
	}
	return a.write("chtimes", name, true, func() error { return a.v.chtimes(name, info.ModTime()) })
}

func (a api) importFile(host, name string) error {
	f, err := os.Open(host)
	if err != nil {
		return err
	}
	defer f.Close()
	if s, ok := a.v.io.s.(*fileStorage); ok {
		self, err := s.f.Stat()
		if err != nil {
			return err
		}
		if fi, err := f.Stat(); err != nil {
			return err
		} else if os.SameFile(self, fi) {
			return pathError("import", host, fmt.Errorf("%w: this is the image itself", fs.ErrInvalid))
		}
	}
	return a.putFrom(name, f)
}

func (a api) export(name, host string) error {
	return a.read("export", name, func() error {
		e, err := a.v.walk(name)
		if err != nil {
			return err
		}
		x := &exporter{v: a.v, seen: map[uint64]bool{}}
		if err = x.tree(e, host); err != nil {
			for _, p := range slices.Backward(x.made) {
				_ = os.Remove(p)
			}
			return err
		}
		syncDir(host)
		return nil
	})
}

// exporter copies files to the host. The image may come from someone else: names
// are checked for this OS, and only new files are created, so that no name can
// lead to a file made before, whatever the host considers equal.
type exporter struct {
	v    *Volume
	seen map[uint64]bool
	made []string // host files and directories created
	buf  []byte
}

func (x *exporter) tree(e entry, host string) error {
	if x.seen[e.ino] {
		return corrupt("inode %d has two names", e.ino)
	}
	x.seen[e.ino] = true
	n, err := x.v.inode(e.ino)
	if err != nil {
		return err
	}
	if e.typ == typeDir {
		if err := os.Mkdir(host, 0o700); err != nil {
			return err
		}
		x.made = append(x.made, host)
		list, err := x.v.list(e.ino)
		if err != nil {
			return err
		}
		for _, c := range list {
			local, err := filepath.Localize(c.name)
			if err != nil {
				return fmt.Errorf("name %q: %w", c.name, err)
			}
			if err := x.tree(c, filepath.Join(host, local)); err != nil {
				return err
			}
		}
	} else if err := x.file(e.ino, n.size, host); err != nil {
		return err
	}
	return os.Chtimes(host, time.Time{}, time.Unix(0, n.mtime))
}

func (x *exporter) file(ino uint64, size int64, host string) (err error) {
	f, err := os.OpenFile(host, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	x.made = append(x.made, host)
	defer func() { err = errors.Join(err, f.Close()) }()
	if x.buf == nil {
		x.buf = make([]byte, copyBuffer)
	}
	for off := int64(0); off < size; {
		b := x.buf[:min(int64(len(x.buf)), size-off)]
		if n, err := x.v.readFile(ino, b, off); n < len(b) {
			return errors.Join(err, io.ErrUnexpectedEOF)
		}
		if _, err := f.Write(b); err != nil {
			return err
		}
		off += int64(len(b))
	}
	return f.Sync()
}

// Put writes a whole file like WriteFile, and also creates missing directories.
// If there is an error, some of the directories may remain.
func (v *Volume) Put(name string, data []byte) error { return v.api().put(name, data) }

// PutFrom writes everything read from r to a file. The file appears only when
// all of it has been read without an error; until then the previous one is
// visible. Missing directories are created.
func (v *Volume) PutFrom(name string, r io.Reader) error { return v.api().putFrom(name, r) }

// PutJSON writes value to a file as JSON. Missing directories are created.
func (v *Volume) PutJSON(name string, value any) error { return v.api().putJSON(name, value) }

// GetJSON decodes a JSON file into value, which must be a pointer.
func (v *Volume) GetJSON(name string, value any) error { return v.api().getJSON(name, value) }

// Append adds data to the end of a file. The file and missing directories are
// created. After an error the file has its old size. A crash during an append of
// tens of MiB may leave a part of it; use Update if that matters.
func (v *Volume) Append(name string, data []byte) error { return v.api().appendFile(name, data) }

// Exists reports whether there is a file or directory with this name.
func (v *Volume) Exists(name string) (bool, error) { return v.api().exists(name) }

// Copy copies one file inside the image. An existing file is replaced
// atomically, missing directories are created.
func (v *Volume) Copy(from, to string) error { return v.api().copyFile(from, to) }

// Import copies a file or directory of the host into the image under name, which
// may be "." for the contents of a directory. Existing files are replaced, other
// files in existing directories stay. Either everything is imported or nothing.
//
// Modification times are kept. Anything other than files and directories, such
// as a symbolic link inside a directory, is an error. The originals stay where
// they are, unencrypted. Other operations on the image wait meanwhile.
func (v *Volume) Import(host, name string) error {
	return v.Update(func(tx *Tx) error { return tx.Import(host, name) })
}

// Export copies a file or directory of the image, "." for everything, to a new
// path on the host. The copy is not encrypted. The path must not exist. If there
// is an error, what was created is removed.
//
// Names that this OS does not allow are an error. Sizes are not limited: check
// them first if the image comes from someone else. Writes to the image wait
// until the copy is finished.
func (v *Volume) Export(name, host string) error { return v.api().export(name, host) }

func (tx *Tx) Put(name string, data []byte) error     { return tx.api().put(name, data) }
func (tx *Tx) PutFrom(name string, r io.Reader) error { return tx.api().putFrom(name, r) }
func (tx *Tx) PutJSON(name string, value any) error   { return tx.api().putJSON(name, value) }
func (tx *Tx) GetJSON(name string, value any) error   { return tx.api().getJSON(name, value) }
func (tx *Tx) Append(name string, data []byte) error  { return tx.api().appendFile(name, data) }
func (tx *Tx) Exists(name string) (bool, error)       { return tx.api().exists(name) }
func (tx *Tx) Copy(from, to string) error             { return tx.api().copyFile(from, to) }
func (tx *Tx) Export(name, host string) error         { return tx.api().export(name, host) }

// Import works like Volume.Import. If it fails, return the error from the
// function passed to Update: a part may already be in the transaction.
func (tx *Tx) Import(host, name string) error {
	info, err := os.Stat(host)
	if err != nil {
		return err
	}
	return tx.api().importTree(host, name, info)
}
