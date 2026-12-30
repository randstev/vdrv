package vdrv

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
)

// CopyTo copies all files and directories into dst, which must be an empty image.
// Either everything is copied or nothing. The size of dst may be different, but
// everything must fit. Holes in files stay holes. Files opened with Replace and
// not closed yet are not copied.
//
// Every image has its own master key. This is the way to get a new one after a
// password has leaked and someone may have a copy of the image: changing the
// password does not help then. Afterwards destroy the old image and its backups.
//
// Writes to the image wait until the copy is finished.
func (v *Volume) CopyTo(dst *Volume) error {
	if v == dst {
		return fmt.Errorf("%w: cannot copy an image into itself", ErrInvalidOption)
	}
	if err := v.rlock(); err != nil {
		return err
	}
	defer v.mu.RUnlock()
	if v.closed.Load() {
		return fs.ErrClosed
	}
	if v.failed != nil {
		return fmt.Errorf("%w: %w", ErrFailed, v.failed)
	}
	return dst.Update(func(*Tx) error {
		list, err := dst.list(rootIno)
		if err != nil {
			return err
		}
		if len(list) > 0 {
			return ErrNotEmpty
		}
		c := &copier{from: v, to: dst, seen: map[uint64]bool{}}
		return c.dir(rootIno, rootIno, ".", 0)
	})
}

// copier copies files between two images. The source may come from someone else,
// so the work is limited by its size.
type copier struct {
	from, to *Volume
	seen     map[uint64]bool // inodes copied
	nodes    uint64          // block map nodes visited
}

func (c *copier) dir(from, to uint64, path string, depth int) error {
	if depth > maxDepth {
		return corrupt("directory cycle")
	}
	list, err := c.from.list(from)
	if err != nil {
		return pathError("copy", path, err)
	}
	for _, e := range list {
		name := e.name
		if path != "." {
			name = path + "/" + e.name
		}
		if c.seen[e.ino] {
			return pathError("copy", name, corrupt("inode %d has two names", e.ino))
		}
		c.seen[e.ino] = true
		if err := c.to.ensure(nameOpBlocks, false); err != nil {
			return pathError("copy", name, err)
		}
		n, err := c.to.createNode(to, e.name, e.typ)
		if err != nil {
			return pathError("copy", name, err)
		}
		if e.typ == typeDir {
			err = c.dir(e.ino, n.ino, name, depth+1)
		} else {
			err = pathError("copy", name, c.file(e.ino, n.ino))
		}
		if err != nil {
			return err
		}
		if err := c.to.maybeCommit(); err != nil {
			return pathError("copy", name, err)
		}
	}
	// Creating entries has changed the times of the directory, so they are set last.
	return pathError("copy", path, c.times(from, to))
}

func (c *copier) times(from, to uint64) error {
	src, err := c.from.inode(from)
	if err != nil {
		return err
	}
	if err := c.to.ensure(nameOpBlocks, false); err != nil {
		return err
	}
	n, err := c.to.inode(to)
	if err != nil {
		return err
	}
	n.mtime, n.ctime = src.mtime, src.ctime
	return c.to.setInode(to, n)
}

func (c *copier) file(from, to uint64) error {
	st, err := c.from.peek(from)
	if err != nil {
		return err
	}
	if st.rec.place == placeInline {
		_, _, err = c.to.writeFile(to, st.inline, 0, false)
		return errors.Join(err, c.times(from, to))
	}
	// Setting the size first chooses the right placement at once.
	if err := c.to.truncateFile(to, st.rec.size); err != nil {
		return err
	}
	cs := st.rec.chunk()
	chunk := func(idx uint64) error {
		if idx >= uint64((st.rec.size+cs-1)/cs) {
			return corrupt("block beyond end of file")
		}
		b, err := c.from.readChunk(st, idx)
		if err != nil || b == nil {
			return err
		}
		off := int64(idx) * cs
		if int64(len(b)) != cs {
			return corrupt("data block size")
		}
		_, _, err = c.to.writeFile(to, b[:min(cs, st.rec.size-off)], off, false)
		return err
	}
	err = c.scan(st.m.r, st.m.n, st.m.height, 0, func(idx uint64) error {
		if st.buf[idx] != nil {
			return nil
		}
		return chunk(idx)
	})
	if err != nil {
		return err
	}
	for _, idx := range slices.Sorted(maps.Keys(st.buf)) { // not in the map yet
		if err := chunk(idx); err != nil {
			return err
		}
	}
	return c.times(from, to)
}

// scan calls fn for every block present in a block map.
func (c *copier) scan(r ref, n *mapNode, level uint8, base uint64, fn func(idx uint64) error) error {
	if n == nil && r.zero() {
		return nil
	}
	if level == 0 {
		return fn(base)
	}
	if n == nil {
		// Every node takes space of its own, unless the image is hostile.
		if c.nodes++; c.nodes > c.from.alloc.blocks {
			return corrupt("block map refers to one node many times")
		}
		var err error
		if n, err = c.from.loadMap(r, typeMap); err != nil {
			return err
		}
	}
	for i := range n.refs {
		if err := c.scan(n.refs[i], n.kids[i], level-1, base+uint64(i)<<(uint(level-1)*mapBits), fn); err != nil {
			return err
		}
	}
	return nil
}
