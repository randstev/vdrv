package vdrv

import (
	"encoding/binary"
	"io"
	"io/fs"
	"maps"
	"slices"
	"time"
)

const (
	rootIno = 1
	// orphanIno is a hidden directory of files that have no name yet.
	orphanIno = 2

	typeFile = 1
	typeDir  = 2

	placeInline = 0
	placeSmall  = 1
	placeLarge  = 2

	inodeSize    = 128
	maxInline    = 1024
	maxSmallFile = 1 << 20
	maxFileSize  = 1 << 60
	maxMapHeight = 10

	kindInode  = 1
	kindEntry  = 2
	kindInline = 3

	// A large write is split into parts, and a commit may happen between them.
	writeStep = 256 << 10
)

type inode struct {
	typ    uint8
	place  uint8
	height uint8
	size   int64
	mtime  int64
	ctime  int64
	parent uint64
	root   ref
}

func (n *inode) encode() []byte {
	b := make([]byte, inodeSize)
	le := binary.LittleEndian
	b[0], b[1], b[2] = n.typ, n.place, n.height
	le.PutUint64(b[8:], uint64(n.size))
	le.PutUint64(b[16:], uint64(n.mtime))
	le.PutUint64(b[24:], uint64(n.ctime))
	le.PutUint64(b[32:], n.parent)
	n.root.encode(b[64:])
	return b
}

func decodeInode(b []byte) (inode, error) {
	if len(b) != inodeSize {
		return inode{}, corrupt("inode size")
	}
	le := binary.LittleEndian
	n := inode{
		typ: b[0], place: b[1], height: b[2],
		size: int64(le.Uint64(b[8:])), mtime: int64(le.Uint64(b[16:])),
		ctime: int64(le.Uint64(b[24:])), parent: le.Uint64(b[32:]), root: decodeRef(b[64:]),
	}
	if n.typ != typeFile && n.typ != typeDir || n.place > placeLarge ||
		n.height > maxMapHeight || n.size < 0 || n.size > maxFileSize {
		return inode{}, corrupt("inode fields")
	}
	return n, nil
}

func (n *inode) chunk() int64 {
	if n.place == placeLarge {
		return largeBlockSize
	}
	return blockSize
}

func metaKey(ino uint64, kind byte, suffix string) []byte {
	b := make([]byte, 0, 9+len(suffix))
	b = binary.BigEndian.AppendUint64(b, ino)
	return append(append(b, kind), suffix...)
}

func inodeKey(ino uint64) []byte { return metaKey(ino, kindInode, "") }

// fileState is a modified file that is not part of a commit yet.
type fileState struct {
	ino    uint64
	rec    inode
	m      blockMap
	inline []byte
	buf    map[uint64][]byte // modified data blocks, always whole
}

func (v *Volume) inode(ino uint64) (inode, error) {
	if st := v.files[ino]; st != nil {
		return st.rec, nil
	}
	b, ok, err := v.treeGet(inodeKey(ino))
	if err != nil {
		return inode{}, err
	}
	if !ok {
		return inode{}, fs.ErrNotExist
	}
	return decodeInode(b)
}

// peek returns the state of a file for reading and changes nothing.
func (v *Volume) peek(ino uint64) (*fileState, error) {
	if st := v.files[ino]; st != nil {
		return st, nil
	}
	rec, err := v.inode(ino)
	if err != nil {
		return nil, err
	}
	if rec.typ != typeFile {
		return nil, ErrIsDir
	}
	st := &fileState{ino: ino, rec: rec, m: blockMap{height: rec.height, r: rec.root}}
	if rec.place == placeInline && rec.size > 0 {
		b, ok, err := v.treeGet(metaKey(ino, kindInline, ""))
		if err != nil {
			return nil, err
		}
		if !ok || int64(len(b)) != rec.size {
			return nil, corrupt("inline content of inode %d", ino)
		}
		st.inline = b
	}
	return st, nil
}

// state returns the state of a file for modification.
func (v *Volume) state(ino uint64) (*fileState, error) {
	st, err := v.peek(ino)
	if err != nil {
		return nil, err
	}
	if v.files[ino] == nil {
		st.inline = slices.Clone(st.inline)
		st.buf = map[uint64][]byte{}
		v.files[ino] = st
	}
	return st, nil
}

// readChunk returns a data block of a file, or nil for a hole. The result must not be modified.
func (v *Volume) readChunk(st *fileState, idx uint64) ([]byte, error) {
	if b := st.buf[idx]; b != nil {
		return b, nil
	}
	r, err := v.mapGet(&st.m, idx)
	if err != nil || r.zero() {
		return nil, err
	}
	if r.typ != typeSplit {
		b, err := v.io.data(r)
		if err == nil && int64(len(b)) != st.rec.chunk() {
			return nil, corrupt("data block size in inode %d", st.ino)
		}
		return b, err
	}
	if st.rec.place != placeLarge {
		return nil, corrupt("split block in inode %d", st.ino)
	}
	n, err := v.loadMap(r, typeSplit)
	if err != nil {
		return nil, err
	}
	out := make([]byte, largeBlockSize)
	for i := range largeBlocks {
		if p := n.refs[i]; !p.zero() {
			b, err := v.io.data(p)
			if err != nil {
				return nil, err
			}
			copy(out[i*blockSize:], b)
		}
	}
	return out, nil
}

func (v *Volume) readFile(ino uint64, p []byte, off int64) (int, error) {
	st, err := v.peek(ino)
	if err != nil {
		return 0, err
	}
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= st.rec.size {
		return 0, io.EOF
	}
	short := int64(len(p)) > st.rec.size-off
	if short {
		p = p[:st.rec.size-off]
	}
	done := 0
	if st.rec.place == placeInline {
		done = copy(p, st.inline[off:])
	} else {
		cs := st.rec.chunk()
		for done < len(p) {
			pos := off + int64(done)
			b, err := v.readChunk(st, uint64(pos/cs))
			if err != nil {
				return done, err
			}
			n := min(len(p)-done, int(cs-pos%cs))
			if b == nil {
				clear(p[done : done+n])
			} else {
				copy(p[done:done+n], b[pos%cs:])
			}
			done += n
		}
	}
	if short {
		return done, io.EOF
	}
	return done, nil
}

// buffer returns a modifiable copy of a block. load=false means the block will
// be overwritten completely and its previous content is not needed.
func (v *Volume) buffer(st *fileState, idx uint64, load bool) ([]byte, error) {
	if b := st.buf[idx]; b != nil {
		return b, nil
	}
	b := make([]byte, st.rec.chunk())
	if load {
		old, err := v.readChunk(st, idx)
		if err != nil {
			return nil, err
		}
		copy(b, old)
	}
	st.buf[idx] = b
	v.bufBlocks += int64(len(b) / blockSize)
	v.bufChunks++
	return b, nil
}

func (v *Volume) dropBuffer(st *fileState, idx uint64) {
	if b := st.buf[idx]; b != nil {
		v.bufBlocks -= int64(len(b) / blockSize)
		v.bufChunks--
		delete(st.buf, idx)
	}
}

func placeFor(size int64) uint8 {
	switch {
	case size <= maxInline:
		return placeInline
	case size <= maxSmallFile:
		return placeSmall
	}
	return placeLarge
}

// relocate moves a growing file to the placement suitable for size.
func (v *Volume) relocate(st *fileState, size int64) error {
	place := placeFor(size)
	if place <= st.rec.place {
		return nil
	}
	// Read all the old content first, only then start changing things.
	chunk := int64(blockSize)
	if place == placeLarge {
		chunk = largeBlockSize
	}
	bufs := map[uint64][]byte{}
	put := func(off int64, b []byte) {
		i := uint64(off / chunk)
		if bufs[i] == nil {
			bufs[i] = make([]byte, chunk)
		}
		copy(bufs[i][off%chunk:], b)
	}
	if st.rec.place == placeInline {
		if len(st.inline) > 0 {
			put(0, st.inline)
		}
	} else {
		for off := int64(0); off < st.rec.size; off += blockSize {
			b, err := v.readChunk(st, uint64(off/blockSize))
			if err != nil {
				return err
			}
			if b != nil {
				put(off, b)
			}
		}
	}
	if st.rec.place == placeInline {
		if err := v.treeDelete(metaKey(st.ino, kindInline, "")); err != nil {
			return v.fail(err)
		}
	} else if err := v.clearBlocks(st); err != nil {
		return err
	}
	st.inline = nil
	st.rec.place = place
	for i, b := range bufs {
		st.buf[i] = b
		v.bufBlocks += int64(len(b) / blockSize)
		v.bufChunks++
	}
	return nil
}

// clearBlocks releases all blocks of a file.
func (v *Volume) clearBlocks(st *fileState) error {
	for _, i := range slices.Collect(maps.Keys(st.buf)) {
		v.dropBuffer(st, i)
	}
	return v.fail(v.mapTruncate(&st.m, 0))
}

// writeFile writes data to a file. With appendTo the offset is the end of file.
// It returns the number of bytes written and the offset where writing started.
func (v *Volume) writeFile(ino uint64, p []byte, off int64, appendTo bool) (done int, start int64, err error) {
	st, err := v.peek(ino)
	if err != nil {
		return 0, off, err
	}
	if appendTo {
		off = st.rec.size
	}
	if off < 0 {
		return 0, off, fs.ErrInvalid
	}
	if off > maxFileSize-int64(len(p)) {
		return 0, off, ErrTooLarge
	}
	start = off
	for done < len(p) {
		n := min(len(p)-done, writeStep)
		if err := v.writePart(ino, p[done:done+n], off); err != nil {
			return done, start, err
		}
		done += n
		off += int64(n)
		if err := v.maybeCommit(); err != nil {
			return done, start, err
		}
	}
	return done, start, nil
}

func (v *Volume) writePart(ino uint64, p []byte, off int64) error {
	end := off + int64(len(p))
	rec, err := v.inode(ino)
	if err != nil {
		return err
	}
	blocks := int64(len(p))/blockSize + 2
	if max(end, rec.size) > maxSmallFile {
		blocks += 2 * largeBlocks
		if rec.place != placeLarge {
			blocks += min(rec.size, maxSmallFile) / blockSize
		}
	}
	if err := v.ensure(blocks+8, false); err != nil {
		return err
	}
	// ensure may have committed, so the state is taken after it.
	st, err := v.state(ino)
	if err != nil {
		return err
	}
	if err := v.relocate(st, end); err != nil {
		return err
	}
	if st.rec.place == placeInline {
		if n := int(end) - len(st.inline); n > 0 {
			st.inline = append(st.inline, make([]byte, n)...)
		}
		copy(st.inline[off:], p)
	} else {
		cs := st.rec.chunk()
		for pos := off; len(p) > 0; {
			n := min(int64(len(p)), cs-pos%cs)
			b, err := v.buffer(st, uint64(pos/cs), n < cs)
			if err != nil {
				return err
			}
			copy(b[pos%cs:], p[:n])
			p = p[n:]
			pos += n
			// The size grows along with the data: if a later read fails, the part
			// already written stays consistent.
			st.rec.size = max(st.rec.size, pos)
		}
	}
	st.rec.size = max(st.rec.size, end)
	st.rec.mtime = time.Now().UnixNano()
	if v.bufBlocks*blockSize >= maxBuffered {
		return v.flushBuffers()
	}
	return nil
}

func (v *Volume) truncateFile(ino uint64, size int64) error {
	if size < 0 {
		return fs.ErrInvalid
	}
	if size > maxFileSize {
		return ErrTooLarge
	}
	rec, err := v.inode(ino)
	if err != nil {
		return err
	}
	extra := int64(4 * largeBlocks)
	if size > rec.size && placeFor(size) > rec.place {
		extra += min(rec.size, maxSmallFile) / blockSize
	}
	if err := v.ensure(extra, size < rec.size); err != nil {
		// Truncating to zero writes no data, so it does not need the extra space.
		if size != 0 {
			return err
		}
		if err := v.ensure(0, true); err != nil {
			return err
		}
	}
	st, err := v.state(ino)
	if err != nil {
		return err
	}
	switch {
	case size > st.rec.size:
		if err := v.relocate(st, size); err != nil {
			return err
		}
		if st.rec.place == placeInline {
			st.inline = append(st.inline, make([]byte, int(size)-len(st.inline))...)
		}
	case size == st.rec.size:
	case size == 0:
		if err := v.clearBlocks(st); err != nil {
			return err
		}
		st.inline = nil
		st.rec.place = placeInline
	case st.rec.place == placeInline:
		st.inline = st.inline[:size]
	default:
		cs := st.rec.chunk()
		if size%cs != 0 {
			// The tail of the last block must be zero.
			last := uint64(size / cs)
			old, err := v.readChunk(st, last)
			if err != nil {
				return err
			}
			if old != nil {
				b, err := v.buffer(st, last, true)
				if err != nil {
					return err
				}
				clear(b[size%cs:])
			}
		}
		keep := uint64((size + cs - 1) / cs)
		for _, i := range slices.Collect(maps.Keys(st.buf)) {
			if i >= keep {
				v.dropBuffer(st, i)
			}
		}
		if err := v.mapTruncate(&st.m, keep); err != nil {
			return v.fail(err)
		}
	}
	st.rec.size = size
	st.rec.mtime = time.Now().UnixNano()
	return nil
}

// removeFile removes a file's inode together with its content.
func (v *Volume) removeFile(ino uint64) error {
	st, err := v.state(ino)
	if err != nil {
		return err
	}
	if err := v.clearBlocks(st); err != nil {
		return err
	}
	delete(v.files, ino)
	if err := v.treeDelete(metaKey(ino, kindInline, "")); err != nil {
		return err
	}
	return v.treeDelete(inodeKey(ino))
}

// freeData releases a data block, including a split one.
func (v *Volume) freeData(r *ref) error {
	if r.typ == typeSplit && !r.zero() {
		n, err := v.loadMap(*r, typeSplit)
		if err != nil {
			return err
		}
		for i := range largeBlocks {
			p := n.refs[i]
			v.freeRef(&p)
		}
	}
	v.freeRef(r)
	*r = ref{}
	return nil
}

// writeChunk writes a data block to a new location.
func (v *Volume) writeChunk(b []byte) (ref, error) {
	if len(b) == blockSize {
		return v.writeSmall(typeData, b)
	}
	if a, ok := v.alloc.large(); ok {
		r, err := v.io.write(a, 0, v.gen, typeData, b)
		if err != nil {
			v.alloc.release(extent{a, largeBlocks}, true)
			return ref{}, err
		}
		v.written += largeBlockSize
		return r, nil
	}
	// There are no 16 consecutive blocks: write in parts.
	var n mapNode
	var err error
	for i := range largeBlocks {
		if n.refs[i], err = v.writeSmall(typeData, b[i*blockSize:(i+1)*blockSize]); err != nil {
			break
		}
	}
	var r ref
	if err == nil {
		r, err = v.writeSmall(typeSplit, n.encode())
	}
	if err != nil {
		for i := range largeBlocks {
			v.freeRef(&n.refs[i])
		}
		return ref{}, err
	}
	return r, nil
}

// flushBuffers writes buffered data to free blocks. This is not a commit yet.
func (v *Volume) flushBuffers() error {
	if v.bufChunks == 0 {
		return nil
	}
	for _, ino := range slices.Sorted(maps.Keys(v.files)) {
		st := v.files[ino]
		for _, i := range slices.Sorted(maps.Keys(st.buf)) {
			r, err := v.writeChunk(st.buf[i])
			if err != nil {
				return err
			}
			old, err := v.mapSet(&st.m, i, r, nil)
			if err == nil {
				err = v.freeData(&old)
			}
			if err != nil {
				return v.fail(err)
			}
			v.dropBuffer(st, i)
		}
	}
	return nil
}

// flushFiles moves modified files into the metadata tree and forgets them.
// It may only be called while nobody holds a *fileState.
func (v *Volume) flushFiles() error {
	if err := v.flushBuffers(); err != nil {
		return err
	}
	for _, ino := range slices.Sorted(maps.Keys(v.files)) {
		st := v.files[ino]
		if err := v.flushMap(&st.m.r, &st.m.n); err != nil {
			return err
		}
		st.rec.height, st.rec.root = st.m.height, st.m.r
		if err := v.treePut(inodeKey(ino), st.rec.encode()); err != nil {
			return err
		}
		if st.rec.place != placeInline {
			continue
		}
		key := metaKey(ino, kindInline, "")
		var err error
		if len(st.inline) == 0 {
			err = v.treeDelete(key)
		} else {
			err = v.treePut(key, st.inline)
		}
		if err != nil {
			return err
		}
	}
	clear(v.files)
	return nil
}

// maybeCommit commits automatically when many changes have accumulated. Inside
// a transaction it frees memory instead.
func (v *Volume) maybeCommit() error {
	many := v.dirtyNodes >= autoCommitNodes || len(v.files) >= autoCommitFiles
	switch {
	case v.inTx && many:
		return v.spill()
	case !v.inTx && (many || v.written >= autoCommitBytes):
		return v.commit()
	}
	return nil
}
