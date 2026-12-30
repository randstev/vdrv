package vdrv

import (
	"bytes"
	"encoding/binary"
	"io/fs"
)

// checker walks the whole image bypassing the cache.
type checker struct {
	v      *Volume
	seen   []uint16
	types  map[uint64]uint8  // inode: type
	parent map[uint64]uint64 // inode: parent according to the inode record
	linked map[uint64]uint64 // inode: directory that contains it
	kinds  map[uint64]uint8  // inode: type according to the directory entry
	inline map[uint64]int
	small  map[uint64]int64 // inode: size of a file stored in the tree
	last   []byte
	visit  func(r ref, typ blockType) // for tests
}

// Check reads the whole image and verifies block authenticity, the metadata
// tree, file maps and free space accounting. Damaged metadata copies are
// repaired; Stats reports how many. An image opened read-only cannot be
// repaired, so for it this is an error. Checking a large image takes long, and
// other operations wait meanwhile.
func (v *Volume) Check() error { return v.check(nil) }

func (v *Volume) check(visit func(r ref, typ blockType)) error {
	if err := v.lock(); err != nil {
		return err
	}
	defer v.mu.Unlock()
	if v.closed.Load() {
		return fs.ErrClosed
	}
	if !v.opt.ReadOnly {
		if err := v.commit(); err != nil {
			return err
		}
	}
	c := &checker{
		visit: visit, v: v, seen: make([]uint16, len(v.alloc.used)),
		types: map[uint64]uint8{}, parent: map[uint64]uint64{}, linked: map[uint64]uint64{},
		kinds: map[uint64]uint8{}, inline: map[uint64]int{}, small: map[uint64]int64{},
	}
	before := v.repaired.Load()
	for _, x := range reservedAddr {
		c.seen[x/largeBlocks] |= 1 << (x % largeBlocks)
	}
	c.seen[len(c.seen)-1] |= v.alloc.tailMask()

	if err := c.tree(v.tree.r, -1, nil, nil); err != nil {
		return err
	}
	if err := c.names(); err != nil {
		return err
	}
	leaf := func(r ref, idx uint64) error {
		p, err := c.read(r, typeBitmap)
		if err == nil && !bytes.Equal(p, v.alloc.encodeLeaf(idx)) {
			err = corrupt("free space map differs from memory")
		}
		return err
	}
	if err := c.blockMap(v.bitmap.r, v.bitmap.height, 0, v.alloc.leaves(), leaf); err != nil {
		return err
	}
	for i := range c.seen {
		if c.seen[i] != v.alloc.used[i] {
			return corrupt("free space map at block %d: %016b, expected %016b", i*largeBlocks, v.alloc.used[i], c.seen[i])
		}
	}
	if v.repaired.Load() != before {
		return v.fail(v.io.s.Sync())
	}
	return nil
}

func (c *checker) read(r ref, typ blockType) ([]byte, error) {
	b := &c.v.io
	if err := b.validate(&r, typ); err != nil {
		return nil, err
	}
	if c.visit != nil {
		c.visit(r, typ)
	}
	var plain []byte
	var bad []uint64
	var firstErr error
	for _, a := range r.copies() {
		g, m := extent{a, uint8(r.blocks())}.mask()
		if c.seen[g]&m != 0 {
			return nil, corrupt("block %d is referenced twice", a)
		}
		c.seen[g] |= m
		if p, err := b.readCopy(&r, a); err == nil {
			plain = p
		} else {
			bad = append(bad, a)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if plain == nil {
		return nil, firstErr
	}
	for _, a := range bad {
		if !b.restoreCopy(&r, a, plain) {
			return nil, firstErr
		}
	}
	return plain, nil
}

func (c *checker) tree(r ref, level int, low, high []byte) error {
	b, err := c.read(r, typeTree)
	if err != nil {
		return err
	}
	n, err := decodeNode(b)
	if err != nil {
		return err
	}
	if level >= 0 && int(n.level) != level || n.level > 0 && len(n.keys) == 0 {
		return corrupt("tree level")
	}
	for i, k := range n.keys {
		if low != nil && bytes.Compare(k, low) < 0 || high != nil && bytes.Compare(k, high) >= 0 {
			return corrupt("tree key out of range")
		}
		if n.level == 0 {
			if err := c.record(k, n.vals[i]); err != nil {
				return err
			}
			continue
		}
		h := high
		if i+1 < len(n.keys) {
			h = n.keys[i+1]
		}
		if err := c.tree(n.kids[i].r, int(n.level)-1, k, h); err != nil {
			return err
		}
	}
	return nil
}

func (c *checker) record(k, val []byte) error {
	if c.last != nil && bytes.Compare(c.last, k) >= 0 {
		return corrupt("tree key order")
	}
	c.last = k
	if len(k) < 9 {
		return corrupt("tree key")
	}
	ino := binary.BigEndian.Uint64(k)
	switch k[8] {
	case kindInode:
		n, err := decodeInode(val)
		if err != nil {
			return err
		}
		if ino == 0 || ino >= c.v.nextIno {
			return corrupt("inode number %d", ino)
		}
		c.types[ino], c.parent[ino] = n.typ, n.parent
		if n.typ == typeDir || n.place == placeInline {
			if n.typ == typeFile {
				c.small[ino] = n.size
			}
			if !n.root.zero() {
				return corrupt("unexpected block map in inode %d", ino)
			}
			return nil
		}
		cs := n.chunk()
		blocks := uint64((n.size + cs - 1) / cs)
		return c.blockMap(n.root, n.height, 0, blocks, func(r ref, idx uint64) error { return c.data(&n, r, idx) })
	case kindEntry:
		e, err := decodeEntry(string(k[9:]), val)
		if err != nil {
			return err
		}
		if _, dup := c.linked[e.ino]; dup {
			return corrupt("inode %d has two names", e.ino)
		}
		c.linked[e.ino], c.kinds[e.ino] = ino, e.typ
	case kindInline:
		c.inline[ino] = len(val)
	default:
		return corrupt("tree record kind %d", k[8])
	}
	return nil
}

// blockMap walks a map. There must be no references to blocks numbered limit and above.
func (c *checker) blockMap(r ref, height uint8, base, limit uint64, leaf func(ref, uint64) error) error {
	if r.zero() {
		return nil
	}
	if base >= limit {
		return corrupt("block beyond end of file")
	}
	if height == 0 {
		return leaf(r, base)
	}
	b, err := c.read(r, typeMap)
	if err != nil {
		return err
	}
	for i := range uint64(mapFanout) {
		x := decodeRef(b[i*refSize:])
		if err := c.blockMap(x, height-1, base+i<<(uint(height-1)*mapBits), limit, leaf); err != nil {
			return err
		}
	}
	return nil
}

func (c *checker) data(n *inode, r ref, idx uint64) error {
	cs := n.chunk()
	tail := n.size - int64(idx)*cs // how many bytes of the block belong to the file
	zeroAfter := func(p []byte, start int64) error {
		if off := max(tail-start, 0); off < int64(len(p)) && len(bytes.Trim(p[off:], "\x00")) > 0 {
			return corrupt("data after end of file")
		}
		return nil
	}
	if r.typ != typeSplit {
		p, err := c.read(r, typeData)
		if err != nil {
			return err
		}
		if int64(len(p)) != cs {
			return corrupt("data block size")
		}
		return zeroAfter(p, 0)
	}
	if n.place != placeLarge {
		return corrupt("split block in a small file")
	}
	b, err := c.read(r, typeSplit)
	if err != nil {
		return err
	}
	for i := range mapFanout {
		x := decodeRef(b[i*refSize:])
		if x.zero() {
			continue
		}
		if i >= largeBlocks || x.size != blockSize {
			return corrupt("split block")
		}
		p, err := c.read(x, typeData)
		if err != nil {
			return err
		}
		if err := zeroAfter(p, int64(i)*blockSize); err != nil {
			return err
		}
	}
	return nil
}

func (c *checker) names() error {
	if c.types[rootIno] != typeDir || c.types[orphanIno] != typeDir {
		return corrupt("no root directory")
	}
	for ino, typ := range c.types {
		if ino == rootIno || ino == orphanIno {
			continue
		}
		dir, ok := c.linked[ino]
		if !ok || dir != c.parent[ino] || c.kinds[ino] != typ || c.types[dir] != typeDir {
			return corrupt("inode %d is not linked correctly", ino)
		}
		// A path to the root cannot be longer than the number of inodes, otherwise it is a cycle.
		steps := 0
		for d := dir; d != rootIno && d != orphanIno; d = c.parent[d] {
			if steps++; steps > len(c.types) {
				return corrupt("directory cycle")
			}
		}
	}
	if len(c.linked) != len(c.types)-2 {
		return corrupt("directory entry without inode")
	}
	for ino, size := range c.small {
		if int64(c.inline[ino]) != size {
			return corrupt("inline content of inode %d", ino)
		}
		delete(c.inline, ino)
	}
	if len(c.inline) > 0 {
		return corrupt("inline content without file")
	}
	return nil
}
