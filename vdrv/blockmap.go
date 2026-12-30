package vdrv

const (
	mapFanout = blockSize / refSize
	mapBits   = 6
)

// mapNode is a node of a block map. Like node, it is immutable once cached.
type mapNode struct {
	refs [mapFanout]ref
	kids [mapFanout]*mapNode // modified children, take precedence over refs
	at   [2]uint64           // preallocated addresses of the copies, only for the bitmap
}

func (n *mapNode) encode() []byte {
	b := make([]byte, blockSize)
	for i := range n.refs {
		n.refs[i].encode(b[i*refSize:])
	}
	return b
}

// blockMap translates a block number into a reference.
type blockMap struct {
	height uint8
	r      ref
	n      *mapNode // modified root node, takes precedence over r
}

// mapCovers reports whether a map of this height can hold the block number.
func mapCovers(height uint8, idx uint64) bool {
	s := uint(height) * mapBits
	return s >= 64 || idx>>s == 0
}

func mapSlot(idx uint64, level uint8) uint64 {
	return idx >> (uint(level-1) * mapBits) & (mapFanout - 1)
}

func (v *Volume) loadMap(r ref, typ blockType) (*mapNode, error) {
	if n, ok := v.io.cache.get(r.nonce).(*mapNode); ok {
		return n, nil
	}
	b, err := v.io.read(r, typ)
	if err != nil {
		return nil, err
	}
	n := new(mapNode)
	for i := range n.refs {
		n.refs[i] = decodeRef(b[i*refSize:])
	}
	v.io.cache.put(r.nonce, n, blockSize*2)
	return n, nil
}

func (v *Volume) mapGet(m *blockMap, idx uint64) (ref, error) {
	if !mapCovers(m.height, idx) {
		return ref{}, nil
	}
	r, n := m.r, m.n
	for l := m.height; l > 0; l-- {
		if n == nil {
			if r.zero() {
				return ref{}, nil
			}
			var err error
			if n, err = v.loadMap(r, typeMap); err != nil {
				return ref{}, err
			}
		}
		i := mapSlot(idx, l)
		r, n = n.refs[i], n.kids[i]
	}
	return r, nil
}

// dirtyMap makes a map node modifiable.
func (v *Volume) dirtyMap(r *ref, n **mapNode) error {
	if *n != nil {
		return nil
	}
	c := new(mapNode)
	if !r.zero() {
		old, err := v.loadMap(*r, typeMap)
		if err != nil {
			return err
		}
		*c = *old
		c.at = [2]uint64{}
		v.freeRef(r)
	}
	*r, *n = ref{}, c
	v.dirtyNodes++
	return nil
}

// mapSet replaces a reference and returns the previous one. visit, if set, is
// called for every node on the path.
func (v *Volume) mapSet(m *blockMap, idx uint64, x ref, visit func(*mapNode) error) (old ref, err error) {
	for !mapCovers(m.height, idx) {
		if m.n != nil || !m.r.zero() {
			root := new(mapNode)
			root.refs[0], root.kids[0] = m.r, m.n
			m.r, m.n = ref{}, root
			v.dirtyNodes++
		}
		m.height++
	}
	r, n := &m.r, &m.n
	for l := m.height; l > 0; l-- {
		if err := v.dirtyMap(r, n); err != nil {
			return ref{}, err
		}
		if visit != nil {
			if err := visit(*n); err != nil {
				return ref{}, err
			}
		}
		i := mapSlot(idx, l)
		r, n = &(*n).refs[i], &(*n).kids[i]
	}
	old, *r = *r, x
	return old, nil
}

// mapTruncate releases the blocks numbered keep and above.
func (v *Volume) mapTruncate(m *blockMap, keep uint64) error {
	if keep == 0 {
		err := v.mapDrop(&m.r, &m.n, m.height)
		m.height = 0
		return err
	}
	if m.height == 0 {
		return nil
	}
	return v.mapCut(&m.r, &m.n, m.height, 0, keep)
}

func (v *Volume) mapCut(r *ref, n **mapNode, level uint8, base, keep uint64) error {
	if level == 0 || *n == nil && r.zero() {
		return nil
	}
	shift := uint(level-1) * mapBits
	// If the last number under this node is kept, there is nothing to change.
	if last := (keep - 1 - base) >> shift; last >= mapFanout {
		return nil
	}
	if err := v.dirtyMap(r, n); err != nil {
		return err
	}
	c := *n
	for i := uint64(0); i < mapFanout; i++ {
		b := base + i<<shift
		var err error
		if b >= keep {
			err = v.mapDrop(&c.refs[i], &c.kids[i], level-1)
		} else if keep-b < 1<<shift {
			err = v.mapCut(&c.refs[i], &c.kids[i], level-1, b, keep)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// mapDrop releases a whole subtree.
func (v *Volume) mapDrop(r *ref, n **mapNode, level uint8) error {
	if level == 0 {
		return v.freeData(r)
	}
	c := *n
	if c == nil {
		if r.zero() {
			return nil
		}
		old, err := v.loadMap(*r, typeMap)
		if err != nil {
			return err
		}
		tmp := *old
		c = &tmp
		v.freeRef(r)
	} else {
		v.dirtyNodes--
	}
	for i := range c.refs {
		if err := v.mapDrop(&c.refs[i], &c.kids[i], level-1); err != nil {
			return err
		}
		if v.alloc.broken {
			// A hostile map may refer to one node many times at every level.
			// Walking it would not end in any reasonable time.
			return corrupt("invalid or repeated block release")
		}
	}
	*r, *n = ref{}, nil
	return nil
}

// flushMap writes modified map nodes. Empty nodes become holes.
func (v *Volume) flushMap(r *ref, n **mapNode) error {
	c := *n
	if c == nil {
		return nil
	}
	empty := true
	for i := range c.refs {
		if err := v.flushMap(&c.refs[i], &c.kids[i]); err != nil {
			return err
		}
		empty = empty && c.refs[i].zero()
	}
	if empty && c.at[0] == 0 {
		*r, *n = ref{}, nil
		return nil
	}
	var err error
	if c.at[0] != 0 {
		*r, err = v.io.write(c.at[0], c.at[1], v.gen, typeMap, c.encode())
	} else {
		*r, err = v.writeSmall(typeMap, c.encode())
	}
	if err != nil {
		return err
	}
	v.io.cache.put(r.nonce, c, blockSize*2)
	*n = nil
	return nil
}
