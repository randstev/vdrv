package vdrv

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Enough blocks for any operation on names.
const nameOpBlocks = 16

const (
	maxName = 255
	// Directories are not walked any deeper: that only happens in a damaged image with a cycle.
	maxDepth = 100_000
	// maxReadFile is the largest file that ReadFile reads as a whole.
	maxReadFile = 1 << 30
)

type entry struct {
	name string
	ino  uint64
	typ  uint8
}

// validName checks a single path element.
func validName(name string) bool {
	return fs.ValidPath(name) && name != "." && len(name) <= maxName && !strings.ContainsAny(name, "/\x00")
}

// decodeEntry also checks the name: an image from someone else could contain
// "../x", and a program extracting files would write outside its directory.
func decodeEntry(name string, val []byte) (entry, error) {
	if !validName(name) {
		return entry{}, corrupt("directory entry name")
	}
	if len(val) != 9 || val[8] != typeFile && val[8] != typeDir {
		return entry{}, corrupt("directory entry")
	}
	return entry{name, binary.LittleEndian.Uint64(val), val[8]}, nil
}

func (e entry) encode() []byte {
	return append(binary.LittleEndian.AppendUint64(nil, e.ino), e.typ)
}

func (v *Volume) lookup(dir uint64, name string) (entry, error) {
	b, ok, err := v.treeGet(metaKey(dir, kindEntry, name))
	if err != nil {
		return entry{}, err
	}
	if !ok {
		return entry{}, fs.ErrNotExist
	}
	return decodeEntry(name, b)
}

// walk finds a file or directory by path.
func (v *Volume) walk(name string) (entry, error) {
	if !fs.ValidPath(name) {
		return entry{}, fs.ErrInvalid
	}
	e := entry{".", rootIno, typeDir}
	if name == "." {
		return e, nil
	}
	for part := range strings.SplitSeq(name, "/") {
		if e.typ != typeDir {
			return entry{}, ErrNotDir
		}
		var err error
		if e, err = v.lookup(e.ino, part); err != nil {
			return entry{}, err
		}
	}
	return e, nil
}

// walkParent finds the directory that contains name and checks the last path element.
func (v *Volume) walkParent(name string) (dir uint64, base string, err error) {
	if !fs.ValidPath(name) || name == "." {
		return 0, "", fs.ErrInvalid
	}
	base = path.Base(name)
	if !validName(base) {
		return 0, "", fs.ErrInvalid
	}
	d, err := v.walk(path.Dir(name))
	if err != nil {
		return 0, "", err
	}
	if d.typ != typeDir {
		return 0, "", ErrNotDir
	}
	return d.ino, base, nil
}

func (v *Volume) list(dir uint64) ([]entry, error) {
	prefix := metaKey(dir, kindEntry, "")
	var out []entry
	var bad error
	err := v.treeScan(prefix, func(k, val []byte) bool {
		if len(k) < len(prefix) || string(k[:len(prefix)]) != string(prefix) {
			return false
		}
		var e entry
		if e, bad = decodeEntry(string(k[len(prefix):]), val); bad != nil {
			return false
		}
		out = append(out, e)
		return true
	})
	if err == nil {
		err = bad
	}
	return out, err
}

func (v *Volume) emptyDir(dir uint64) (bool, error) {
	prefix := metaKey(dir, kindEntry, "")
	empty := true
	err := v.treeScan(prefix, func(k, _ []byte) bool {
		empty = !strings.HasPrefix(string(k), string(prefix))
		return false
	})
	return empty, err
}

// link, unlink, touch and setInode modify the tree. An error in the middle of an
// operation would leave it inconsistent, so no writes are allowed after one.

func (v *Volume) link(dir uint64, e entry) error {
	return v.fail(v.treePut(metaKey(dir, kindEntry, e.name), e.encode()))
}

func (v *Volume) unlink(dir uint64, name string) error {
	return v.fail(v.treeDelete(metaKey(dir, kindEntry, name)))
}

func (v *Volume) setInode(ino uint64, n inode) error {
	if st := v.files[ino]; st != nil {
		st.rec = n
		return nil
	}
	return v.fail(v.treePut(inodeKey(ino), n.encode()))
}

func (v *Volume) touch(dir uint64) error {
	n, err := v.inode(dir)
	if err != nil {
		return v.fail(err)
	}
	n.mtime = time.Now().UnixNano()
	return v.setInode(dir, n)
}

func (v *Volume) createNode(dir uint64, name string, typ uint8) (entry, error) {
	e := entry{name, v.nextIno, typ}
	v.nextIno++
	now := time.Now().UnixNano()
	if err := v.setInode(e.ino, inode{typ: typ, mtime: now, ctime: now, parent: dir}); err != nil {
		return e, err
	}
	if err := v.link(dir, e); err != nil {
		return e, err
	}
	return e, v.touch(dir)
}

func (v *Volume) mkdir(name string) error {
	dir, base, err := v.walkParent(name)
	if err != nil {
		return err
	}
	if _, err := v.lookup(dir, base); err == nil {
		return fs.ErrExist
	} else if err != fs.ErrNotExist {
		return err
	}
	if err := v.ensure(nameOpBlocks, false); err != nil {
		return err
	}
	_, err = v.createNode(dir, base, typeDir)
	return err
}

func (v *Volume) mkdirAll(name string) error {
	if !fs.ValidPath(name) {
		return fs.ErrInvalid
	}
	if name == "." {
		return nil
	}
	for i := 0; i <= len(name); i++ {
		if i < len(name) && name[i] != '/' {
			continue
		}
		e, err := v.walk(name[:i])
		if err == fs.ErrNotExist {
			err = v.mkdir(name[:i])
		} else if err == nil && e.typ != typeDir {
			err = ErrNotDir
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// drop removes a file or an empty directory that was already found and checked.
func (v *Volume) drop(dir uint64, e entry) error {
	var err error
	if e.typ == typeFile {
		err = v.removeFile(e.ino)
	} else {
		err = v.treeDelete(inodeKey(e.ino))
	}
	if err != nil {
		return v.fail(err)
	}
	return v.unlink(dir, e.name)
}

func (v *Volume) remove(name string) error {
	dir, base, err := v.walkParent(name)
	if err != nil {
		return err
	}
	e, err := v.lookup(dir, base)
	if err != nil {
		return err
	}
	if e.typ == typeDir {
		if empty, err := v.emptyDir(e.ino); err != nil {
			return err
		} else if !empty {
			return ErrNotEmpty
		}
	}
	if err := v.ensure(0, true); err != nil {
		return err
	}
	if err := v.drop(dir, e); err != nil {
		return err
	}
	return v.touch(dir)
}

func (v *Volume) removeAll(name string) error {
	dir, base, err := v.walkParent(name)
	if err == fs.ErrNotExist {
		return nil
	} else if err != nil {
		return err
	}
	e, err := v.lookup(dir, base)
	if err == fs.ErrNotExist {
		return nil
	} else if err != nil {
		return err
	}
	if err := v.removeTree(dir, e, 0); err != nil {
		return err
	}
	return v.touch(dir)
}

func (v *Volume) removeTree(dir uint64, e entry, depth int) error {
	if depth > maxDepth {
		return corrupt("directory cycle")
	}
	if e.typ == typeDir {
		list, err := v.list(e.ino)
		if err != nil {
			return err
		}
		for _, c := range list {
			if err := v.removeTree(e.ino, c, depth+1); err != nil {
				return err
			}
		}
	}
	if err := v.ensure(0, true); err != nil {
		return err
	}
	if err := v.drop(dir, e); err != nil {
		return err
	}
	return v.maybeCommit()
}

func (v *Volume) rename(from, to string) error {
	srcDir, srcName, err := v.walkParent(from)
	if err != nil {
		return err
	}
	src, err := v.lookup(srcDir, srcName)
	if err != nil {
		return err
	}
	dstDir, dstName, err := v.walkParent(to)
	if err != nil {
		return err
	}
	dst, err := v.lookup(dstDir, dstName)
	replace := err == nil
	if err != nil && err != fs.ErrNotExist {
		return err
	}
	if replace {
		if dst.ino == src.ino {
			return nil
		}
		if src.typ == typeDir && dst.typ != typeDir {
			return ErrNotDir
		}
		if src.typ != typeDir && dst.typ == typeDir {
			return ErrIsDir
		}
		if dst.typ == typeDir {
			if empty, err := v.emptyDir(dst.ino); err != nil {
				return err
			} else if !empty {
				return ErrNotEmpty
			}
		}
	}
	if src.typ == typeDir {
		// A directory cannot be moved into itself.
		for d, depth := dstDir, 0; d != rootIno; depth++ {
			if depth > maxDepth {
				return corrupt("directory cycle")
			}
			if d == src.ino {
				return fs.ErrInvalid
			}
			n, err := v.inode(d)
			if err != nil {
				return err
			}
			d = n.parent
		}
	}
	if err := v.ensure(nameOpBlocks, false); err != nil {
		return err
	}
	n, err := v.inode(src.ino)
	if err != nil {
		return err
	}
	if replace {
		if err := v.drop(dstDir, dst); err != nil {
			return err
		}
	}
	if err := v.unlink(srcDir, srcName); err != nil {
		return err
	}
	src.name = dstName
	if err := v.link(dstDir, src); err != nil {
		return err
	}
	n.parent = dstDir
	if err := v.setInode(src.ino, n); err != nil {
		return err
	}
	if err := v.touch(srcDir); err != nil {
		return err
	}
	return v.touch(dstDir)
}

// newOrphan creates a file without a name. It gets one in adopt.
func (v *Volume) newOrphan() (uint64, error) {
	if err := v.ensure(nameOpBlocks, false); err != nil {
		return 0, err
	}
	e, err := v.createNode(orphanIno, orphanName(v.nextIno), typeFile)
	return e.ino, err
}

func orphanName(ino uint64) string { return strconv.FormatUint(ino, 10) }

func (v *Volume) dropOrphan(ino uint64) error {
	return v.drop(orphanIno, entry{orphanName(ino), ino, typeFile})
}

// replaceTarget checks that a file may exist at this path.
func (v *Volume) replaceTarget(name string) (dir uint64, dst entry, exists bool, err error) {
	dir, base, err := v.walkParent(name)
	if err != nil {
		return 0, dst, false, err
	}
	dst, err = v.lookup(dir, base)
	if err == fs.ErrNotExist {
		return dir, entry{name: base}, false, nil
	}
	if err == nil && dst.typ == typeDir {
		err = ErrIsDir
	}
	return dir, dst, true, err
}

// adopt puts a file without a name in place of name in one step. If a file is
// already there, only its content changes, so open File handles keep working.
func (v *Volume) adopt(ino uint64, name string) error {
	if _, err := v.inode(ino); err != nil {
		return err
	}
	if err := v.ensure(nameOpBlocks, false); err != nil {
		return err
	}
	dir, dst, exists, err := v.replaceTarget(name)
	if err != nil {
		return err
	}
	if !exists {
		if err := v.unlink(orphanIno, orphanName(ino)); err != nil {
			return err
		}
		if err := v.link(dir, entry{dst.name, ino, typeFile}); err != nil {
			return err
		}
		n, err := v.inode(ino)
		if err != nil {
			return v.fail(err)
		}
		n.parent = dir
		if err := v.setInode(ino, n); err != nil {
			return err
		}
		return v.touch(dir)
	}
	st, err := v.state(ino)
	if err != nil {
		return err
	}
	old, err := v.state(dst.ino)
	if err != nil {
		return err
	}
	if err := v.clearBlocks(old); err != nil {
		return err
	}
	delete(v.files, ino)
	for _, k := range [][]byte{
		metaKey(dst.ino, kindInline, ""), metaKey(ino, kindInline, ""), inodeKey(ino),
		metaKey(orphanIno, kindEntry, orphanName(ino)),
	} {
		if err := v.fail(v.treeDelete(k)); err != nil {
			return err
		}
	}
	st.ino, st.rec.parent, st.rec.ctime = dst.ino, old.rec.parent, old.rec.ctime
	v.files[dst.ino] = st
	return nil
}

func (v *Volume) replaceFile(name string, data []byte) error {
	if _, _, _, err := v.replaceTarget(name); err != nil {
		return err
	}
	ino, err := v.newOrphan()
	if err != nil {
		return err
	}
	if _, _, err = v.writeFile(ino, data, 0, false); err == nil {
		err = v.adopt(ino, name)
	}
	if err != nil && v.failed == nil {
		return errors.Join(err, v.dropOrphan(ino))
	}
	return err
}

func (v *Volume) chtimes(name string, mtime time.Time) error {
	e, err := v.walk(name)
	if err != nil {
		return err
	}
	if err := v.ensure(nameOpBlocks, false); err != nil {
		return err
	}
	n, err := v.inode(e.ino)
	if err != nil {
		return err
	}
	n.mtime = mtime.UnixNano()
	return v.setInode(e.ino, n)
}

func (v *Volume) stat(e entry) (fs.FileInfo, error) {
	n, err := v.inode(e.ino)
	if err != nil {
		return nil, err
	}
	return &fileInfo{e.name, n}, nil
}

// api holds the file operations shared by Volume and Tx.
type api struct {
	v  *Volume
	tx *Tx // nil outside a transaction
}

func (a api) read(op, name string, fn func() error) error {
	if a.tx == nil {
		if err := a.v.rlock(); err != nil {
			return pathError(op, name, err)
		}
		defer a.v.mu.RUnlock()
	}
	err := a.alive()
	if err == nil {
		err = fn()
	}
	return pathError(op, name, err)
}

func (a api) alive() error {
	if a.v.closed.Load() || a.tx != nil && a.tx.done.Load() {
		return fs.ErrClosed
	}
	return nil
}

// write performs a change and commits if the mode requires it. closing means the
// operation finishes work with a file or changes names.
func (a api) write(op, name string, closing bool, fn func() error) error {
	v := a.v
	if a.tx == nil {
		if err := v.lock(); err != nil {
			return pathError(op, name, err)
		}
		defer v.mu.Unlock()
	}
	err := a.alive()
	if err == nil {
		err = v.writable()
	}
	if err == nil {
		err = fn()
	}
	if err == nil && a.tx == nil {
		if v.opt.Commit == CommitEachWrite || closing && v.opt.Commit == CommitOnClose {
			err = v.commit()
		} else {
			err = v.maybeCommit()
		}
	}
	return pathError(op, name, err)
}

func pathError(op, name string, err error) error {
	if err == nil {
		return nil
	}
	return &fs.PathError{Op: op, Path: name, Err: err}
}

func (a api) openFile(name string, flag int) (*File, error) {
	access := flag & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR)
	f := &File{
		api: a, name: name,
		canRead:  access != os.O_WRONLY,
		canWrite: access != os.O_RDONLY,
		append:   flag&os.O_APPEND != 0,
		sync:     flag&os.O_SYNC != 0,
	}
	open := func() error {
		e, err := a.v.walk(name)
		if err == nil && flag&(os.O_CREATE|os.O_EXCL) == os.O_CREATE|os.O_EXCL {
			return fs.ErrExist
		}
		if err == fs.ErrNotExist && flag&os.O_CREATE != 0 {
			dir, base, err := a.v.walkParent(name)
			if err != nil {
				return err
			}
			if err := a.v.ensure(nameOpBlocks, false); err != nil {
				return err
			}
			if e, err = a.v.createNode(dir, base, typeFile); err != nil {
				return err
			}
			f.changed = true
		} else if err != nil {
			return err
		}
		if e.typ == typeDir && (f.canWrite || flag&(os.O_CREATE|os.O_TRUNC) != 0) {
			return ErrIsDir
		}
		if flag&os.O_TRUNC != 0 && f.canWrite && !f.changed {
			f.changed = true
			if err := a.v.truncateFile(e.ino, 0); err != nil {
				return err
			}
		}
		f.ent = e
		return nil
	}
	var err error
	if f.canWrite || flag&(os.O_CREATE|os.O_TRUNC) != 0 {
		err = a.write("open", name, false, open)
	} else {
		err = a.read("open", name, open)
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (a api) stat(name string) (fi fs.FileInfo, err error) {
	err = a.read("stat", name, func() error {
		e, err := a.v.walk(name)
		if err == nil {
			fi, err = a.v.stat(e)
		}
		return err
	})
	return fi, err
}

func (a api) readDir(name string) (out []fs.DirEntry, err error) {
	err = a.read("readdir", name, func() error {
		e, err := a.v.walk(name)
		if err != nil {
			return err
		}
		if e.typ != typeDir {
			return ErrNotDir
		}
		out, err = a.entries(e.ino)
		return err
	})
	return out, err
}

func (a api) entries(dir uint64) ([]fs.DirEntry, error) {
	list, err := a.v.list(dir)
	out := make([]fs.DirEntry, len(list))
	for i, e := range list {
		out[i] = &dirEntry{a, e}
	}
	return out, err
}

func (a api) readFile(name string) (out []byte, err error) {
	err = a.read("read", name, func() error {
		e, err := a.v.walk(name)
		if err != nil {
			return err
		}
		if e.typ != typeFile {
			return ErrIsDir
		}
		n, err := a.v.inode(e.ino)
		if err != nil {
			return err
		}
		if n.size > maxReadFile {
			return ErrTooLarge
		}
		out = make([]byte, n.size)
		_, err = a.v.readFile(e.ino, out, 0)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (a api) writeFile(name string, data []byte) error {
	return a.write("write", name, true, func() error { return a.v.replaceFile(name, data) })
}

func (a api) replace(name string) (*File, error) {
	f := &File{api: a, name: name, canRead: true, canWrite: true, replace: true, changed: true}
	err := a.write("open", name, false, func() error {
		if _, _, _, err := a.v.replaceTarget(name); err != nil {
			return err
		}
		ino, err := a.v.newOrphan()
		f.ent = entry{name, ino, typeFile}
		return err
	})
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (a api) rename(from, to string) error {
	err := a.write("rename", from, true, func() error { return a.v.rename(from, to) })
	if pe, ok := err.(*fs.PathError); ok {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: pe.Err}
	}
	return err
}

func (v *Volume) api() api { return api{v: v} }

// The Volume methods below mirror package os. Permissions are accepted for
// compatibility and are not stored.

// Open opens a file or directory for reading. It implements fs.FS.
func (v *Volume) Open(name string) (fs.File, error) { return openFS(v.api(), name) }

// OpenFile opens a file with flags from package os.
func (v *Volume) OpenFile(name string, flag int, _ fs.FileMode) (*File, error) {
	return v.api().openFile(name, flag)
}

// Replace opens new content for name for writing. It appears under that name as
// a whole and only when File.Close succeeds; until then the previous file is
// visible. Use File.Discard to give up the replacement. While writing, there must
// be space for both the old and the new content.
func (v *Volume) Replace(name string) (*File, error) { return v.api().replace(name) }

// Create creates a file or immediately empties an existing one. The previous
// content may be lost in a crash; use Replace to replace a file safely.
func (v *Volume) Create(name string) (*File, error) {
	return v.api().openFile(name, os.O_RDWR|os.O_CREATE|os.O_TRUNC)
}

// Stat returns information about a file or directory.
func (v *Volume) Stat(name string) (fs.FileInfo, error) { return v.api().stat(name) }

// ReadDir returns the contents of a directory sorted by name.
func (v *Volume) ReadDir(name string) ([]fs.DirEntry, error) { return v.api().readDir(name) }

// ReadFile reads a whole file. Files larger than 1 GiB cannot be read this way;
// use Open for them.
func (v *Volume) ReadFile(name string) ([]byte, error) { return v.api().readFile(name) }

// WriteFile creates a file or atomically replaces its content: after an error or
// a crash either the old or the new content remains. While writing, there must be
// space for both.
func (v *Volume) WriteFile(name string, data []byte, _ fs.FileMode) error {
	return v.api().writeFile(name, data)
}

// Mkdir creates a directory.
func (v *Volume) Mkdir(name string, _ fs.FileMode) error {
	return v.api().write("mkdir", name, true, func() error { return v.mkdir(name) })
}

// MkdirAll creates a directory and all missing directories above it.
func (v *Volume) MkdirAll(name string, _ fs.FileMode) error {
	return v.api().write("mkdir", name, true, func() error { return v.mkdirAll(name) })
}

// Remove removes a file or an empty directory.
func (v *Volume) Remove(name string) error {
	return v.api().write("remove", name, true, func() error { return v.remove(name) })
}

// RemoveAll removes a file or a directory with everything in it. A missing name is not an error.
func (v *Volume) RemoveAll(name string) error {
	return v.api().write("remove", name, true, func() error { return v.removeAll(name) })
}

// Rename renames or moves a file or directory. An existing file or empty
// directory with the new name is replaced atomically.
func (v *Volume) Rename(from, to string) error { return v.api().rename(from, to) }

// Truncate changes the size of a file.
func (v *Volume) Truncate(name string, size int64) error { return v.api().truncate(name, size) }

func (a api) truncate(name string, size int64) error {
	return a.write("truncate", name, true, func() error {
		e, err := a.v.walk(name)
		if err != nil {
			return err
		}
		if e.typ != typeFile {
			return ErrIsDir
		}
		return a.v.truncateFile(e.ino, size)
	})
}

// Chtimes changes the modification time. The access time is not stored.
func (v *Volume) Chtimes(name string, _, mtime time.Time) error {
	return v.api().write("chtimes", name, true, func() error { return v.chtimes(name, mtime) })
}

// Tx is a transaction. It is valid only inside the function passed to Update and
// is not meant for use from several goroutines.
type Tx struct {
	v    *Volume
	done atomic.Bool
}

// Update runs fn as a single transaction: either all changes are saved or none.
// If fn returns an error or panics, the changes are discarded. After a
// successful return the data is durably written.
//
// While fn runs, other operations on the image wait. Inside fn, do not use the
// Volume itself or files opened outside the transaction: they return ErrInUpdate.
// If fn waits for another goroutine that uses them, that is a deadlock.
// Files opened through tx are closed together with it.
func (v *Volume) Update(fn func(tx *Tx) error) error {
	if err := v.lock(); err != nil {
		return err
	}
	defer v.mu.Unlock()
	if err := v.writable(); err != nil {
		return err
	}
	// Rollback returns to the last commit, so save what has accumulated now.
	if err := v.commit(); err != nil {
		return err
	}
	tx := &Tx{v: v}
	v.inTx = true
	v.txOwner.Store(goroutineID())
	finished := false
	defer func() {
		v.txOwner.Store(0)
		tx.done.Store(true)
		v.inTx = false
		if !finished {
			v.rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if v.failed != nil {
		return v.failed
	}
	finished = true
	return v.commit()
}

func (tx *Tx) api() api { return api{tx.v, tx} }

// The methods of Tx work like the methods of Volume with the same names.

func (tx *Tx) Open(name string) (fs.File, error) { return openFS(tx.api(), name) }
func (tx *Tx) OpenFile(name string, flag int, _ fs.FileMode) (*File, error) {
	return tx.api().openFile(name, flag)
}
func (tx *Tx) Create(name string) (*File, error) {
	return tx.api().openFile(name, os.O_RDWR|os.O_CREATE|os.O_TRUNC)
}
func (tx *Tx) Replace(name string) (*File, error)         { return tx.api().replace(name) }
func (tx *Tx) Stat(name string) (fs.FileInfo, error)      { return tx.api().stat(name) }
func (tx *Tx) ReadDir(name string) ([]fs.DirEntry, error) { return tx.api().readDir(name) }
func (tx *Tx) ReadFile(name string) ([]byte, error)       { return tx.api().readFile(name) }
func (tx *Tx) WriteFile(name string, data []byte, _ fs.FileMode) error {
	return tx.api().writeFile(name, data)
}
func (tx *Tx) Mkdir(name string, _ fs.FileMode) error {
	return tx.api().write("mkdir", name, true, func() error { return tx.v.mkdir(name) })
}
func (tx *Tx) MkdirAll(name string, _ fs.FileMode) error {
	return tx.api().write("mkdir", name, true, func() error { return tx.v.mkdirAll(name) })
}
func (tx *Tx) Remove(name string) error {
	return tx.api().write("remove", name, true, func() error { return tx.v.remove(name) })
}
func (tx *Tx) RemoveAll(name string) error {
	return tx.api().write("remove", name, true, func() error { return tx.v.removeAll(name) })
}
func (tx *Tx) Rename(from, to string) error           { return tx.api().rename(from, to) }
func (tx *Tx) Truncate(name string, size int64) error { return tx.api().truncate(name, size) }
func (tx *Tx) Chtimes(name string, _, mtime time.Time) error {
	return tx.api().write("chtimes", name, true, func() error { return tx.v.chtimes(name, mtime) })
}

func openFS(a api, name string) (fs.File, error) {
	f, err := a.openFile(name, os.O_RDONLY)
	if err != nil {
		return nil, err // otherwise a non-nil interface holding nil would be returned
	}
	return f, nil
}

type fileInfo struct {
	name string
	n    inode
}

func (i *fileInfo) Name() string       { return i.name }
func (i *fileInfo) Size() int64        { return i.n.size }
func (i *fileInfo) ModTime() time.Time { return time.Unix(0, i.n.mtime) }
func (i *fileInfo) IsDir() bool        { return i.n.typ == typeDir }
func (i *fileInfo) Sys() any           { return nil }
func (i *fileInfo) Mode() fs.FileMode {
	if i.IsDir() {
		return fs.ModeDir | 0o755
	}
	return 0o644
}

type dirEntry struct {
	a api
	e entry
}

func (d *dirEntry) Name() string { return d.e.name }
func (d *dirEntry) IsDir() bool  { return d.e.typ == typeDir }
func (d *dirEntry) Type() fs.FileMode {
	if d.IsDir() {
		return fs.ModeDir
	}
	return 0
}
func (d *dirEntry) Info() (fi fs.FileInfo, err error) {
	err = d.a.read("stat", d.e.name, func() error {
		fi, err = d.a.v.stat(d.e)
		return err
	})
	return fi, err
}
func (d *dirEntry) String() string { return fs.FormatDirEntry(d) }

var (
	_ fs.ReadDirFS  = (*Volume)(nil)
	_ fs.ReadFileFS = (*Volume)(nil)
	_ fs.StatFS     = (*Volume)(nil)
	_ fs.ReadDirFS  = (*Tx)(nil)
)
