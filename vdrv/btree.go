package vdrv

import (
	"bytes"
	"encoding/binary"
	"slices"
	"sort"
)

const (
	nodeHeader  = 16
	entryHeader = 6 // offset, key length, value length
	// A node smaller than this is merged with a sibling if the result fits one node.
	nodeMergeSize = blockSize / 4
)

// node is a node of the metadata tree. Cached nodes are immutable; only a copy
// obtained from dirtyNode may be modified.
type node struct {
	level uint8
	keys  [][]byte
	vals  [][]byte // leaf nodes
	kids  []child  // inner nodes
}

// child is a reference to a node. If n is not nil, the node is modified and not yet written.
type child struct {
	r ref
	n *node
}

func (n *node) entrySize(i int) int {
	if n.level > 0 {
		return entryHeader + len(n.keys[i]) + refSize
	}
	return entryHeader + len(n.keys[i]) + len(n.vals[i])
}

func (n *node) size() int {
	s := nodeHeader
	for i := range n.keys {
		s += n.entrySize(i)
	}
	return s
}

func (n *node) clone() *node {
	return &node{n.level, slices.Clone(n.keys), slices.Clone(n.vals), slices.Clone(n.kids)}
}

// slice returns a new node with entries [i, j).
func (n *node) slice(i, j int) *node {
	c := &node{level: n.level, keys: slices.Clone(n.keys[i:j])}
	if n.level > 0 {
		c.kids = slices.Clone(n.kids[i:j])
	} else {
		c.vals = slices.Clone(n.vals[i:j])
	}
	return c
}

func (n *node) encode() []byte {
	b := make([]byte, blockSize)
	le := binary.LittleEndian
	b[0] = n.level
	le.PutUint16(b[2:], uint16(len(n.keys)))
	end := blockSize
	for i, k := range n.keys {
		vlen := refSize
		if n.level == 0 {
			vlen = len(n.vals[i])
		}
		end -= 4 + len(k) + vlen
		le.PutUint16(b[nodeHeader+i*2:], uint16(end))
		le.PutUint16(b[end:], uint16(len(k)))
		le.PutUint16(b[end+2:], uint16(vlen))
		copy(b[end+4:], k)
		if n.level == 0 {
			copy(b[end+4+len(k):], n.vals[i])
		} else {
			n.kids[i].r.encode(b[end+4+len(k):])
		}
	}
	le.PutUint16(b[4:], uint16(end))
	return b
}

func decodeNode(b []byte) (*node, error) {
	le := binary.LittleEndian
	n := &node{level: b[0]}
	count := int(le.Uint16(b[2:]))
	if nodeHeader+count*2 > blockSize {
		return nil, corrupt("tree node entry count")
	}
	if n.level > 0 && count == 0 {
		return nil, corrupt("empty inner tree node")
	}
	n.keys = make([][]byte, count)
	if n.level > 0 {
		n.kids = make([]child, count)
	} else {
		n.vals = make([][]byte, count)
	}
	for i := range count {
		off := int(le.Uint16(b[nodeHeader+i*2:]))
		if off < nodeHeader+count*2 || off+4 > blockSize {
			return nil, corrupt("tree node entry offset")
		}
		kl, vl := int(le.Uint16(b[off:])), int(le.Uint16(b[off+2:]))
		if off+4+kl+vl > blockSize {
			return nil, corrupt("tree node entry length")
		}
		k := b[off+4 : off+4+kl : off+4+kl]
		v := b[off+4+kl : off+4+kl+vl : off+4+kl+vl]
		n.keys[i] = k
		if i > 0 && bytes.Compare(n.keys[i-1], k) >= 0 {
			return nil, corrupt("tree node key order")
		}
		if n.level == 0 {
			n.vals[i] = v
		} else {
			if vl != refSize {
				return nil, corrupt("tree node reference")
			}
			n.kids[i].r = decodeRef(v)
		}
	}
	return n, nil
}

// find returns the position of a key in a leaf.
func (n *node) find(key []byte) (int, bool) {
	return slices.BinarySearchFunc(n.keys, key, bytes.Compare)
}

// route returns the index of the child node for a key.
func (n *node) route(key []byte) int {
	i := sort.Search(len(n.keys), func(i int) bool { return bytes.Compare(n.keys[i], key) > 0 })
	return max(i-1, 0)
}

func (n *node) insert(i int, key, val []byte, kid child) {
	n.keys = slices.Insert(n.keys, i, key)
	if n.level > 0 {
		n.kids = slices.Insert(n.kids, i, kid)
	} else {
		n.vals = slices.Insert(n.vals, i, val)
	}
}

func (n *node) remove(i int) {
	n.keys = slices.Delete(n.keys, i, i+1)
	if n.level > 0 {
		n.kids = slices.Delete(n.kids, i, i+1)
	} else {
		n.vals = slices.Delete(n.vals, i, i+1)
	}
}

// loadNode returns a node for reading only.
func (v *Volume) loadNode(c *child) (*node, error) {
	if c.n != nil {
		return c.n, nil
	}
	if n, ok := v.io.cache.get(c.r.nonce).(*node); ok {
		return n, nil
	}
	b, err := v.io.read(c.r, typeTree)
	if err != nil {
		return nil, err
	}
	n, err := decodeNode(b)
	if err != nil {
		return nil, err
	}
	v.io.cache.put(c.r.nonce, n, blockSize*2)
	return n, nil
}

// dirtyNode returns a node that may be modified. The old block is released.
func (v *Volume) dirtyNode(c *child) (*node, error) {
	if c.n != nil {
		return c.n, nil
	}
	n, err := v.loadNode(c)
	if err != nil {
		return nil, err
	}
	v.freeRef(&c.r)
	c.r, c.n = ref{}, n.clone()
	v.dirtyNodes++
	return c.n, nil
}

func (v *Volume) treeGet(key []byte) ([]byte, bool, error) {
	c := &v.tree
	for {
		n, err := v.loadNode(c)
		if err != nil {
			return nil, false, err
		}
		if n.level == 0 {
			if i, ok := n.find(key); ok {
				return n.vals[i], true, nil
			}
			return nil, false, nil
		}
		if len(n.kids) == 0 {
			return nil, false, corrupt("empty inner tree node")
		}
		c = &n.kids[n.route(key)]
	}
}

// treePut inserts or replaces a record. The tree takes ownership of the slices.
func (v *Volume) treePut(key, val []byte) error {
	right, err := v.nodePut(&v.tree, key, val)
	if err != nil || right == nil {
		return err
	}
	left := v.tree.n
	v.tree = child{n: &node{
		level: left.level + 1,
		keys:  [][]byte{left.keys[0], right.keys[0]},
		kids:  []child{{n: left}, {n: right}},
	}}
	v.dirtyNodes++
	return nil
}

// nodePut returns a new right node if the current one had to be split.
func (v *Volume) nodePut(c *child, key, val []byte) (*node, error) {
	n, err := v.dirtyNode(c)
	if err != nil {
		return nil, err
	}
	appended := false // the entry was added last
	if n.level == 0 {
		if i, ok := n.find(key); ok {
			n.vals[i] = val
		} else {
			appended = i == len(n.keys)
			n.insert(i, key, val, child{})
		}
	} else {
		if len(n.kids) == 0 || bytes.Compare(key, n.keys[0]) < 0 {
			return nil, corrupt("tree separator")
		}
		i := n.route(key)
		right, err := v.nodePut(&n.kids[i], key, val)
		if err != nil {
			return nil, err
		}
		if right != nil {
			appended = i+1 == len(n.keys)
			n.insert(i+1, right.keys[0], nil, child{n: right})
		}
	}
	size := n.size()
	if size <= blockSize {
		return nil, nil
	}
	// Split roughly in half. An entry is at most about 1.1 KiB, so both halves
	// fit into a node.
	half, i := nodeHeader, 0
	for half < size/2 {
		half += n.entrySize(i)
		i++
	}
	i = min(max(i, 1), len(n.keys)-1)
	if appended {
		// Inode numbers grow, so inserts usually go to the end. The left node will
		// not change any more, so leave it full.
		i = len(n.keys) - 1
	}
	right := n.slice(i, len(n.keys))
	*n = *n.slice(0, i)
	v.dirtyNodes++
	return right, nil
}

// treeDelete removes a record if it exists.
func (v *Volume) treeDelete(key []byte) error {
	if _, ok, err := v.treeGet(key); err != nil || !ok {
		return err
	}
	if err := v.nodeDelete(&v.tree, key); err != nil {
		return err
	}
	for v.tree.n != nil && v.tree.n.level > 0 && len(v.tree.n.kids) == 1 {
		v.tree = v.tree.n.kids[0]
		v.dirtyNodes--
	}
	return nil
}

func (v *Volume) nodeDelete(c *child, key []byte) error {
	n, err := v.dirtyNode(c)
	if err != nil {
		return err
	}
	if n.level == 0 {
		if i, ok := n.find(key); ok {
			n.remove(i)
		}
		return nil
	}
	i := n.route(key)
	if err := v.nodeDelete(&n.kids[i], key); err != nil {
		return err
	}
	kid := n.kids[i].n
	if len(n.kids) == 1 || kid.size() >= nodeMergeSize {
		return nil
	}
	if len(kid.keys) == 0 {
		// Keep the separator of the leftmost node: it must stay equal to the
		// separator in the parent.
		first := n.keys[0]
		n.remove(i)
		n.keys[0] = first
		v.dirtyNodes--
		return nil
	}
	l := i
	if l == len(n.kids)-1 {
		l--
	}
	a, err := v.loadNode(&n.kids[l])
	if err != nil {
		return err
	}
	b, err := v.loadNode(&n.kids[l+1])
	if err != nil {
		return err
	}
	if a.level != b.level {
		return corrupt("tree level")
	}
	if a.size()+b.size()-nodeHeader > blockSize {
		return nil
	}
	if a, err = v.dirtyNode(&n.kids[l]); err != nil {
		return err
	}
	if b, err = v.dirtyNode(&n.kids[l+1]); err != nil {
		return err
	}
	a.keys = append(a.keys, b.keys...)
	a.vals = append(a.vals, b.vals...)
	a.kids = append(a.kids, b.kids...)
	n.remove(l + 1)
	v.dirtyNodes--
	return nil
}

// treeScan visits records with keys starting at from, in order, while fn returns true.
func (v *Volume) treeScan(from []byte, fn func(key, val []byte) bool) error {
	_, err := v.nodeScan(&v.tree, -1, nil, nil, from, fn)
	return err
}

// nodeScan expects a node of the given level with keys from low up to high.
// Without this check a hostile tree could refer to one node many times at every
// level, and a scan would not end in any reasonable time.
func (v *Volume) nodeScan(c *child, level int, low, high, from []byte, fn func(key, val []byte) bool) (bool, error) {
	n, err := v.loadNode(c)
	if err != nil {
		return false, err
	}
	if level >= 0 && int(n.level) != level {
		return false, corrupt("tree level")
	}
	if last := len(n.keys) - 1; last >= 0 &&
		(low != nil && bytes.Compare(n.keys[0], low) < 0 || high != nil && bytes.Compare(n.keys[last], high) >= 0) {
		return false, corrupt("tree key out of range")
	}
	if n.level == 0 {
		i, _ := n.find(from)
		for ; i < len(n.keys); i++ {
			if !fn(n.keys[i], n.vals[i]) {
				return false, nil
			}
		}
		return true, nil
	}
	for i := n.route(from); i < len(n.kids); i++ {
		h := high
		if i+1 < len(n.keys) {
			h = n.keys[i+1]
		}
		if more, err := v.nodeScan(&n.kids[i], int(n.level)-1, n.keys[i], h, from, fn); err != nil || !more {
			return false, err
		}
	}
	return true, nil
}

// flushNode writes modified nodes bottom-up.
func (v *Volume) flushNode(c *child) error {
	if c.n == nil {
		return nil
	}
	for i := range c.n.kids {
		if err := v.flushNode(&c.n.kids[i]); err != nil {
			return err
		}
	}
	r, err := v.writeSmall(typeTree, c.n.encode())
	if err != nil {
		return err
	}
	v.io.cache.put(r.nonce, c.n, blockSize*2)
	c.r, c.n = r, nil
	return nil
}
