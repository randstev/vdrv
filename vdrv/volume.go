// Package vdrv keeps an encrypted file system in a single image file.
//
// The image format and its guarantees are described in docs/format.md.
package vdrv

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	superMagic   = "VDRVSUP\x00"
	superAADSize = 24
	superNonce   = 24
	superBox     = 48
	superPlain   = blockSize - superBox - tagSize

	defaultCacheSize = 16 << 20
	maxBuffered      = 4 << 20  // data not yet written to blocks
	autoCommitBytes  = 64 << 20 // written since the last commit
	autoCommitNodes  = 8192     // modified nodes in memory
	autoCommitFiles  = 4096
)

// CommitMode determines when changes are committed to disk.
type CommitMode uint8

const (
	// CommitOnClose commits changes when a modified file is closed and after
	// operations on names. This is the default mode.
	CommitOnClose CommitMode = iota
	// CommitOnSync commits changes on Sync, on Update and when the image is
	// closed, and also automatically when many have accumulated.
	CommitOnSync
	// CommitEachWrite commits every change.
	CommitEachWrite
)

// FillMode determines how the file is filled when an image is created.
type FillMode uint8

const (
	// FillSparse does not take up space in advance if the OS supports that.
	FillSparse FillMode = iota
	// FillZero takes up all the space immediately.
	FillZero
	// FillRandom fills the image with random bytes and hides which part of it
	// is in use.
	FillRandom
)

// Options are optional settings. nil means the defaults.
type Options struct {
	Commit    CommitMode
	ReadOnly  bool      // only for opening
	CacheSize int       // cache of decrypted blocks in bytes, 0 means 16 MiB, negative disables it
	KDF       KDFParams // for new passwords, DefaultKDF by default
	// KDFLimit holds the largest parameters of a password slot accepted when
	// opening, DefaultKDFLimit by default. All slots together may cost as much
	// as one slot at the limit or eight slots with KDF, whichever is more.
	KDFLimit KDFParams
	Fill     FillMode // only for creation
	// MinGeneration refuses to open an image older than the given generation,
	// see Volume.Generation. It lets an application detect a swap for an old copy.
	MinGeneration uint64
	// MaxSize refuses to open an image larger than so many bytes, 0 means no
	// limit. An open image takes about 64 MiB of memory per 1 TiB of its size,
	// however little it contains, so set it for images from someone else.
	MaxSize int64
}

// kdfWork is the limit on the work of trying a password on all slots.
func (o *Options) kdfWork() uint64 { return max(o.KDFLimit.work(), slotCount*o.KDF.work()) }

func (o *Options) normalize() (Options, error) {
	var r Options
	if o != nil {
		r = *o
	}
	if r.KDF == (KDFParams{}) {
		r.KDF = DefaultKDF
	}
	if r.KDFLimit == (KDFParams{}) {
		r.KDFLimit = DefaultKDFLimit
	}
	if r.CacheSize == 0 {
		r.CacheSize = defaultCacheSize
	}
	if !r.KDF.valid() || r.Commit > CommitEachWrite || r.Fill > FillRandom || r.MaxSize < 0 {
		return r, ErrInvalidOption
	}
	return r, nil
}

// Volume is an open image. Its methods may be called from several goroutines.
type Volume struct {
	mu     sync.RWMutex
	closed atomic.Bool
	opt    Options
	io     blockIO
	hdr    *header
	keys   workKeys
	master []byte
	super  *superCipher

	// failed is the error after which the image only accepts reads.
	failed error
	inTx   bool
	// txOwner is the goroutine that runs the function of Update.
	txOwner atomic.Uint64

	gen      uint64 // the generation being built now
	nextIno  uint64
	tree     child
	bitmap   blockMap
	alloc    *allocator
	reserve  int64
	last     superblock // the state on disk
	repaired atomic.Int64

	files      map[uint64]*fileState // modified files
	dirtyNodes int
	bufBlocks  int64
	bufChunks  int64
	written    int64
}

// superblock is a decrypted superblock.
type superblock struct {
	gen      uint64
	time     int64
	used     int64
	nextIno  uint64
	tree     ref
	bmHeight uint8
	bitmap   ref
}

type superCipher struct {
	seal func(dst, nonce, plain, aad []byte) []byte
	open func(dst, nonce, box, aad []byte) ([]byte, error)
	uuid [16]byte
}

func (c *superCipher) aad(place int, b []byte) []byte {
	a := append([]byte(nil), c.uuid[:]...)
	a = binary.LittleEndian.AppendUint32(a, uint32(place))
	return append(a, b[:superAADSize]...)
}

func (c *superCipher) encode(s *superblock) []byte {
	le := binary.LittleEndian
	p := make([]byte, superPlain)
	le.PutUint64(p, uint64(s.time))
	le.PutUint64(p[8:], uint64(s.used))
	le.PutUint64(p[16:], s.nextIno)
	p[24] = s.bmHeight
	s.tree.encode(p[32:])
	s.bitmap.encode(p[96:])

	b := make([]byte, superBox, blockSize)
	copy(b, superMagic)
	le.PutUint64(b[8:], s.gen)
	le.PutUint16(b[16:], currentKeyID)
	nonce := b[superNonce:superBox]
	rand.Read(nonce)
	return c.seal(b, nonce, p, c.aad(int(s.gen%2), b))
}

func (c *superCipher) decode(place int, b []byte) (*superblock, bool) {
	le := binary.LittleEndian
	gen := le.Uint64(b[8:])
	if string(b[:8]) != superMagic || gen%2 != uint64(place) || le.Uint16(b[16:]) != currentKeyID {
		return nil, false
	}
	p, err := c.open(nil, b[superNonce:superBox], b[superBox:], c.aad(place, b))
	if err != nil {
		return nil, false
	}
	return &superblock{
		gen: gen, time: int64(le.Uint64(p)), used: int64(le.Uint64(p[8:])),
		nextIno: le.Uint64(p[16:]), bmHeight: p[24],
		tree: decodeRef(p[32:]), bitmap: decodeRef(p[96:]),
	}, true
}

func newVolume(s Storage, h *header, master []byte, opt Options) (*Volume, error) {
	v := &Volume{opt: opt, hdr: h, master: master, files: map[uint64]*fileState{}}
	var err error
	if v.keys, err = deriveWorkKeys(master, h.uuid); err != nil {
		return nil, err
	}
	block, err := chacha20poly1305.NewX(v.keys.block)
	if err != nil {
		return nil, err
	}
	super, err := chacha20poly1305.NewX(v.keys.super)
	if err != nil {
		return nil, err
	}
	v.super = &superCipher{super.Seal, super.Open, h.uuid}
	v.io = blockIO{s: s, aead: block, uuid: h.uuid, blocks: h.blocks, cache: newCache(opt.CacheSize),
		repair: !opt.ReadOnly, repaired: &v.repaired}
	v.alloc = newAllocator(h.blocks)
	v.reserve = min(max(int64(h.blocks/100), 64), 4096)
	return v, nil
}

// Create creates an image file of size bytes. The size must be a multiple of 4096
// and at least 4 MiB. An existing file is not overwritten.
func Create(path string, size int64, key Key, opt *Options) (*Volume, error) {
	s, err := CreateFileStorage(path)
	if err != nil {
		return nil, err
	}
	v, err := CreateStorage(s, size, key, opt)
	if err != nil {
		s.Close()
		os.Remove(path)
		return nil, err
	}
	syncDir(path)
	return v, nil
}

// CreateStorage creates an image in an empty storage. On success Volume.Close
// closes the storage; on error it stays with the caller.
func CreateStorage(s Storage, size int64, key Key, opt *Options) (*Volume, error) {
	o, err := opt.normalize()
	if err != nil {
		return nil, err
	}
	if o.ReadOnly {
		return nil, fmt.Errorf("%w: cannot create a read-only image", ErrInvalidOption)
	}
	if size%blockSize != 0 || size < minBlocks*blockSize || size > maxBlocks*blockSize {
		return nil, fmt.Errorf("%w: image size must be a multiple of %d and at least %d", ErrInvalidOption, blockSize, minBlocks*blockSize)
	}
	if n, err := s.Size(); err != nil {
		return nil, err
	} else if n != 0 {
		return nil, fmt.Errorf("vdrv: storage is not empty: %w", fs.ErrExist)
	}
	h := &header{gen: 1, blocks: uint64(size / blockSize)}
	rand.Read(h.uuid[:])
	master := make([]byte, keySize)
	rand.Read(master)
	if h.slots[0], err = sealSlot(h.uuid, 0, key, o.KDF, master); err != nil {
		return nil, err
	}
	if err := s.Truncate(size); err != nil {
		return nil, err
	}
	if o.Fill != FillSparse {
		buf := make([]byte, 1<<20)
		for off := int64(0); off < size; off += int64(len(buf)) {
			buf = buf[:min(int64(len(buf)), size-off)]
			if o.Fill == FillRandom {
				rand.Read(buf)
			}
			if _, err := s.WriteAt(buf, off); err != nil {
				return nil, err
			}
		}
	}
	v, err := newVolume(s, h, master, o)
	if err != nil {
		return nil, err
	}
	v.gen, v.nextIno = 1, orphanIno+1
	v.alloc.format()
	v.tree.n = &node{}
	v.dirtyNodes = 1
	now := time.Now().UnixNano()
	for _, ino := range []uint64{rootIno, orphanIno} {
		dir := inode{typ: typeDir, mtime: now, ctime: now, parent: ino}
		if err := v.treePut(inodeKey(ino), dir.encode()); err != nil {
			return nil, err
		}
	}
	if err := v.commit(); err != nil {
		return nil, err
	}
	// The header is written last: a partly created image will not open.
	if err := writeHeader(s, h.encode(v.keys.header)); err != nil {
		return nil, err
	}
	return v, nil
}

// Open opens an image file.
func Open(path string, key Key, opt *Options) (*Volume, error) {
	s, err := OpenFileStorage(path, opt != nil && opt.ReadOnly)
	if err != nil {
		return nil, err
	}
	v, err := OpenStorage(s, key, opt)
	if err != nil {
		s.Close()
		return nil, err
	}
	return v, nil
}

// OpenStorage opens an image in a storage. On success Volume.Close closes the
// storage; on error it stays with the caller.
func OpenStorage(s Storage, key Key, opt *Options) (*Volume, error) {
	o, err := opt.normalize()
	if err != nil {
		return nil, err
	}
	h, err := readHeader(s)
	if err != nil {
		return nil, err
	}
	if err := h.supported(o.ReadOnly); err != nil {
		return nil, err
	}
	if n, err := s.Size(); err != nil {
		return nil, err
	} else if n/blockSize < int64(h.blocks) {
		return nil, corrupt("image is truncated")
	}
	_, master, err := h.unlock(key, o.KDFLimit, o.kdfWork())
	if err != nil {
		return nil, err
	}
	// Nothing in the header may be relied on before this check. In particular,
	// the image size determines how much memory newVolume allocates.
	keys, err := deriveWorkKeys(master, h.uuid)
	if err != nil {
		return nil, err
	}
	if !h.checkMAC(keys.header) {
		return nil, corrupt("header authentication")
	}
	if o.MaxSize > 0 && h.blocks > uint64(o.MaxSize/blockSize) {
		return nil, fmt.Errorf("%w: %d blocks of %d bytes", ErrImageTooLarge, h.blocks, blockSize)
	}
	v, err := newVolume(s, h, master, o)
	if err != nil {
		return nil, err
	}
	if err := v.loadSuper(); err != nil {
		return nil, err
	}
	if !o.ReadOnly {
		v.removeOrphans()
	}
	return v, nil
}

// removeOrphans removes files whose writing was cut short together with the
// previous session. Failure is harmless: the leftovers only take up space.
func (v *Volume) removeOrphans() {
	list, err := v.list(orphanIno)
	if err != nil || len(list) == 0 {
		return
	}
	for _, e := range list {
		if err = v.ensure(0, true); err == nil {
			err = v.drop(orphanIno, e)
		}
		if err != nil {
			v.rollback()
			return
		}
	}
}

func (v *Volume) loadSuper() error {
	var best *superblock
	var raw []byte
	for place, addrs := range superAddr {
		for _, a := range addrs {
			b := make([]byte, blockSize)
			if err := readFull(v.io.s, b, int64(a)*blockSize); err != nil {
				continue // the other copy may be intact
			}
			if s, ok := v.super.decode(place, b); ok && (best == nil || s.gen > best.gen) {
				best, raw = s, b
			}
		}
	}
	if best == nil {
		return corrupt("no valid superblock")
	}
	if best.gen < v.opt.MinGeneration {
		return fmt.Errorf("%w: generation %d, expected at least %d", ErrRollback, best.gen, v.opt.MinGeneration)
	}
	if best.bmHeight > maxMapHeight {
		return corrupt("superblock fields")
	}
	if !v.opt.ReadOnly {
		// The chosen superblock and header may exist only in the OS cache: the
		// previous process died before Sync, or its Sync failed. In the second
		// case the OS may consider the data written, and only writing it again
		// makes Sync work. Until the superblock is on disk, blocks of the
		// previous generation must not be reused.
		for _, a := range superAddr[best.gen%2] {
			if _, err := v.io.s.WriteAt(raw, int64(a)*blockSize); err != nil {
				return err
			}
		}
		if err := writeHeader(v.io.s, v.hdr.raw[:]); err != nil {
			return err
		}
	}
	v.last = *best
	v.restore()
	for i := uint64(0); i < v.alloc.leaves(); i++ {
		r, err := v.mapGet(&v.bitmap, i)
		if err != nil {
			return err
		}
		if r.zero() {
			continue
		}
		p, err := v.io.read(r, typeBitmap)
		if err != nil {
			return err
		}
		v.alloc.loadLeaf(i, p)
	}
	v.alloc.recount()
	if m := v.alloc.tailMask(); v.alloc.usedN != best.used || v.alloc.used[len(v.alloc.used)-1]&m != m {
		return corrupt("free space map")
	}
	return nil
}

// restore returns the roots to the state on disk.
func (v *Volume) restore() {
	v.gen = v.last.gen + 1
	v.nextIno = v.last.nextIno
	v.tree = child{r: v.last.tree}
	v.bitmap = blockMap{height: v.last.bmHeight, r: v.last.bitmap}
	v.clean()
}

func (v *Volume) clean() {
	clear(v.files)
	v.dirtyNodes, v.bufBlocks, v.bufChunks, v.written = 0, 0, 0, 0
}

func (v *Volume) rollback() {
	v.alloc.rollback()
	v.restore()
	v.failed = nil
}

func (v *Volume) isDirty() bool {
	return v.tree.n != nil || len(v.files) > 0 || len(v.alloc.dirty) > 0
}

// fail forbids further writes: the state in memory or on disk is unknown.
func (v *Volume) fail(err error) error {
	if err != nil && v.failed == nil {
		v.failed = err
	}
	return err
}

func (v *Volume) writable() error {
	switch {
	case v.closed.Load():
		return fs.ErrClosed
	case v.opt.ReadOnly:
		return ErrReadOnly
	case v.failed != nil:
		return fmt.Errorf("%w: %w", ErrFailed, v.failed)
	}
	return nil
}

// freeRef releases the block behind a reference. A zero reference is skipped.
func (v *Volume) freeRef(r *ref) {
	if r.zero() {
		return
	}
	for _, a := range r.copies() {
		v.alloc.release(extent{a, uint8(r.blocks())}, r.gen == v.gen)
	}
}

// allocCopies allocates space for a 4 KiB block. Metadata gets two copies.
func (v *Volume) allocCopies(typ blockType) (at [2]uint64, err error) {
	var ok bool
	if at[0], ok = v.alloc.small(); !ok {
		return at, ErrNoSpace
	}
	if typ == typeData {
		return at, nil
	}
	if at[1], ok = v.alloc.mirror(at[0]); !ok {
		v.alloc.release(extent{at[0], 1}, true)
		return at, ErrNoSpace
	}
	return at, nil
}

// writeSmall writes a 4 KiB block to a new location.
func (v *Volume) writeSmall(typ blockType, p []byte) (ref, error) {
	at, err := v.allocCopies(typ)
	if err != nil {
		return ref{}, err
	}
	r, err := v.io.write(at[0], at[1], v.gen, typ, p)
	if err != nil {
		v.freeRef(&ref{addr: at[0], mirror: at[1], size: blockSize, gen: v.gen})
		return ref{}, err
	}
	v.written += blockSize
	return r, nil
}

// need gives an upper estimate of how many blocks a commit will take.
func (v *Volume) need() int64 {
	return v.bufBlocks + 4*v.bufChunks + 2*int64(v.dirtyNodes) + 8*int64(len(v.files)) +
		4*int64(len(v.alloc.dirty)) + 4*int64(v.bitmap.height) + 8
}

// ensure checks before an operation that there is room for it and for a commit.
// Deletion may use part of the reserve. Call it only before any changes are made.
func (v *Volume) ensure(blocks int64, deleting bool) error {
	floor := v.reserve
	if deleting {
		floor /= 4
	}
	ok := func() bool { return v.alloc.free-v.need()-blocks >= floor }
	if ok() {
		return nil
	}
	if err := v.flushBuffers(); err != nil {
		return err
	}
	if ok() {
		return nil
	}
	// The estimate is deliberately high. Writing out the metadata makes it exact.
	if err := v.spill(); err != nil {
		return err
	}
	if ok() {
		return nil
	}
	if !v.inTx {
		if err := v.commit(); err != nil {
			return err
		}
		if ok() {
			return nil
		}
	}
	return ErrNoSpace
}

// spill writes modified metadata to free blocks without committing. It is used to
// free memory and to get the exact space usage.
func (v *Volume) spill() error {
	if err := v.flushFiles(); err != nil {
		return v.fail(err)
	}
	if err := v.flushNode(&v.tree); err != nil {
		return v.fail(err)
	}
	v.dirtyNodes = 0
	return nil
}

// commit durably writes the accumulated changes. The order of steps is described
// in section 10 of the format and must not be changed.
func (v *Volume) commit() error {
	if err := v.writable(); err != nil {
		return err
	}
	if !v.isDirty() {
		return nil
	}
	return v.fail(v.doCommit())
}

func (v *Volume) doCommit() error {
	if err := v.spill(); err != nil {
		return err
	}
	if err := v.flushBitmap(); err != nil {
		return err
	}
	if v.alloc.broken {
		return corrupt("invalid or repeated block release")
	}
	if err := v.io.s.Sync(); err != nil {
		return err
	}
	s := superblock{
		gen: v.gen, time: time.Now().UnixNano(), used: v.alloc.usedN, nextIno: v.nextIno,
		tree: v.tree.r, bmHeight: v.bitmap.height, bitmap: v.bitmap.r,
	}
	b := v.super.encode(&s)
	for _, a := range superAddr[v.gen%2] {
		if _, err := v.io.s.WriteAt(b, int64(a)*blockSize); err != nil {
			return err
		}
	}
	if err := v.io.s.Sync(); err != nil {
		return err
	}
	v.last = s
	v.gen++
	v.alloc.committed()
	v.clean()
	return nil
}

// flushBitmap writes modified bitmap leaves. Allocating addresses changes the map
// itself, so all leaves are collected first and only then is their content
// encoded.
func (v *Volume) flushBitmap() error {
	addrs := map[uint64][2]uint64{}
	visit := func(n *mapNode) (err error) {
		if n.at[0] == 0 {
			n.at, err = v.allocCopies(typeMap)
		}
		return err
	}
	for {
		var todo []uint64
		for l := range v.alloc.dirty {
			if _, ok := addrs[l]; !ok {
				todo = append(todo, l)
			}
		}
		if len(todo) == 0 {
			break
		}
		slices.Sort(todo)
		for _, l := range todo {
			old, err := v.mapSet(&v.bitmap, l, ref{}, visit)
			if err != nil {
				return err
			}
			v.freeRef(&old)
			if addrs[l], err = v.allocCopies(typeBitmap); err != nil {
				return err
			}
		}
	}
	for l, at := range addrs {
		r, err := v.io.write(at[0], at[1], v.gen, typeBitmap, v.alloc.encodeLeaf(l))
		if err != nil {
			return err
		}
		if _, err := v.mapSet(&v.bitmap, l, r, nil); err != nil {
			return err
		}
	}
	return v.flushMap(&v.bitmap.r, &v.bitmap.n)
}

// lock and rlock take the lock of the image. If this goroutine already holds it
// because it is inside Update, waiting would never end, so that is an error.
func (v *Volume) lock() error {
	if !v.mu.TryLock() {
		if v.insideUpdate() {
			return ErrInUpdate
		}
		v.mu.Lock()
	}
	return nil
}

func (v *Volume) rlock() error {
	if !v.mu.TryRLock() {
		if v.insideUpdate() {
			return ErrInUpdate
		}
		v.mu.RLock()
	}
	return nil
}

func (v *Volume) insideUpdate() bool {
	id := v.txOwner.Load()
	return id != 0 && id == goroutineID()
}

// goroutineID returns the number of the current goroutine, or 0 if the runtime
// does not print it as expected. Numbers are not reused.
func goroutineID() uint64 {
	var buf [40]byte
	text, ok := bytes.CutPrefix(buf[:runtime.Stack(buf[:], false)], []byte("goroutine "))
	if !ok {
		return 0
	}
	digits, _, _ := bytes.Cut(text, []byte(" "))
	id, err := strconv.ParseUint(string(digits), 10, 64)
	if err != nil {
		return 0
	}
	return id
}

// Sync durably saves all accumulated changes of the image.
func (v *Volume) Sync() error {
	if err := v.lock(); err != nil {
		return err
	}
	defer v.mu.Unlock()
	if v.opt.ReadOnly && !v.closed.Load() {
		return nil
	}
	return v.commit()
}

// Close saves the changes and closes the image. If saving fails, the image is
// closed anyway and the error is returned.
func (v *Volume) Close() error {
	if err := v.lock(); err != nil {
		return err
	}
	defer v.mu.Unlock()
	if v.closed.Load() {
		return fs.ErrClosed
	}
	var err error
	if !v.opt.ReadOnly {
		err = v.commit()
	}
	v.closed.Store(true)
	for _, k := range [][]byte{v.master, v.keys.header, v.keys.super, v.keys.block} {
		clear(k)
	}
	v.io.cache = newCache(0)
	return errors.Join(err, v.io.s.Close())
}

// Stats describes space usage in bytes.
type Stats struct {
	Size int64
	Used int64
	// Available is how much can be written, excluding the reserve. A lower estimate.
	Available int64
	// Repaired is how many damaged metadata copies were repaired since opening.
	// A nonzero value points to problems with the storage medium.
	Repaired int64
}

// Stats returns space usage information.
func (v *Volume) Stats() (Stats, error) {
	if err := v.rlock(); err != nil {
		return Stats{}, err
	}
	defer v.mu.RUnlock()
	if v.closed.Load() {
		return Stats{}, fs.ErrClosed
	}
	return Stats{
		Size:      int64(v.alloc.blocks) * blockSize,
		Used:      v.alloc.usedN * blockSize,
		Available: max(v.alloc.free-v.need()-v.reserve, 0) * blockSize,
		Repaired:  v.repaired.Load(),
	}, nil
}

// Generation returns the number of the last commit. It only grows. If it is kept
// outside the image and passed in Options.MinGeneration, replacing the image with
// an old copy will be detected.
func (v *Volume) Generation() uint64 {
	if v.rlock() == nil {
		defer v.mu.RUnlock()
	} // otherwise this goroutine already holds the lock
	return v.last.gen
}

// BackupTo saves the changes and writes a consistent copy of the image to w, equal
// to it in size. The file of an open image must not be copied by other means: the
// copy will be damaged. Writes to the image wait until it finishes.
func (v *Volume) BackupTo(w io.Writer) error {
	return v.backup(func(_ int64, p []byte) error {
		_, err := w.Write(p)
		return err
	})
}

// Backup works like BackupTo but creates a file. Zero regions are not written, so
// a copy of a sparse image is sparse too. The header is written last: if the
// process dies midway, the file is left behind but does not open as an image.
func (v *Volume) Backup(path string) error {
	s, err := CreateFileStorage(path)
	if err != nil {
		return err
	}
	if err = errors.Join(v.backupStorage(s), s.Close()); err != nil {
		os.Remove(path)
		return err
	}
	syncDir(path)
	return nil
}

func (v *Volume) backupStorage(s Storage) error {
	if err := s.Truncate(int64(v.alloc.blocks) * blockSize); err != nil {
		return err
	}
	var hdr []byte
	err := v.backup(func(off int64, p []byte) error {
		for _, a := range headerAddr {
			if i := int64(a)*blockSize - off; i >= 0 && i < int64(len(p)) {
				hdr = bytes.Clone(p[i : i+blockSize])
				clear(p[i : i+blockSize])
			}
		}
		if len(bytes.TrimLeft(p, "\x00")) == 0 {
			return nil
		}
		_, err := s.WriteAt(p, off)
		return err
	})
	if err != nil {
		return err
	}
	if err := s.Sync(); err != nil {
		return err
	}
	return writeHeader(s, hdr)
}

func (v *Volume) backup(write func(off int64, p []byte) error) error {
	if err := v.Sync(); err != nil {
		return err
	}
	// The state on disk does not change under the read lock. If someone started
	// new changes after Sync, the copy contains the last commit.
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
	size := int64(v.alloc.blocks) * blockSize
	buf := make([]byte, 1<<20)
	for off := int64(0); off < size; off += int64(len(buf)) {
		buf = buf[:min(int64(len(buf)), size-off)]
		if err := readFull(v.io.s, buf, off); err != nil {
			return err
		}
		if err := write(off, buf); err != nil {
			return err
		}
	}
	return nil
}

// KeyInfo describes a key slot in use.
type KeyInfo struct {
	Slot     int
	Type     KeyType
	KeyFiles bool      // key files are required
	KDF      KDFParams // only for passwords
}

// Keys returns the key slots in use.
func (v *Volume) Keys() ([]KeyInfo, error) {
	if err := v.rlock(); err != nil {
		return nil, err
	}
	defer v.mu.RUnlock()
	if v.closed.Load() {
		return nil, fs.ErrClosed
	}
	var out []KeyInfo
	for i := range v.hdr.slots {
		if s := &v.hdr.slots[i]; !s.empty() {
			out = append(out, KeyInfo{i, s.typ(), s[1]&slotFlagKeyFiles != 0, s.kdf()})
		}
	}
	return out, nil
}

// changeSlots modifies the slots and writes the header.
func (v *Volume) changeSlots(change func(h *header) error) error {
	if err := v.lock(); err != nil {
		return err
	}
	defer v.mu.Unlock()
	if err := v.writable(); err != nil {
		return err
	}
	h := *v.hdr
	if err := change(&h); err != nil {
		return err
	}
	if w := h.kdfWork(); w > v.opt.kdfWork() && w > v.hdr.kdfWork() {
		// Opening with the same options would skip some of the slots.
		return ErrKDFLimit
	}
	h.gen++
	b := h.encode(v.keys.header)
	if err := v.fail(writeHeader(v.io.s, b)); err != nil {
		return err
	}
	copy(h.raw[:], b)
	v.hdr = &h
	return nil
}

// checkNewKey prevents storing the same key in two slots: otherwise removing one
// of them would not revoke the key's access.
func (v *Volume) checkNewKey(h *header, k Key) error {
	_, _, err := h.unlock(k, v.opt.KDFLimit, v.opt.kdfWork())
	if err == nil {
		return ErrKeyExists
	}
	if errors.Is(err, ErrWrongKey) {
		return nil
	}
	return err
}

// AddKey adds another way to open the image and returns the slot number.
func (v *Volume) AddKey(k Key) (int, error) {
	index := -1
	err := v.changeSlots(func(h *header) (err error) {
		if err := v.checkNewKey(h, k); err != nil {
			return err
		}
		for i := range h.slots {
			if h.slots[i].empty() {
				if h.slots[i], err = sealSlot(h.uuid, i, k, v.opt.KDF, v.master); err == nil {
					index = i
				}
				return err
			}
		}
		return ErrNoFreeSlot
	})
	return index, err
}

// ChangePassword replaces the key old with new. The data is not re-encrypted, and
// the other keys keep working.
func (v *Volume) ChangePassword(old, new Key) error {
	return v.changeSlots(func(h *header) error {
		i, _, err := h.unlock(old, v.opt.KDFLimit, v.opt.kdfWork())
		if err != nil {
			return err
		}
		if err := v.checkNewKey(h, new); err != nil {
			return err
		}
		h.slots[i], err = sealSlot(h.uuid, i, new, v.opt.KDF, v.master)
		return err
	})
}

// RemoveKey frees a key slot. The last key cannot be removed.
func (v *Volume) RemoveKey(index int) error {
	return v.changeSlots(func(h *header) error {
		if index < 0 || index >= slotCount || h.slots[index].empty() {
			return fmt.Errorf("%w: no key in slot %d", ErrInvalidKey, index)
		}
		if h.usedSlots() == 1 {
			return ErrLastKey
		}
		h.slots[index] = slot{}
		return nil
	})
}

// ExportHeader returns a backup copy of the header. It is opened by the passwords
// valid now, even if they are changed later.
func (v *Volume) ExportHeader() ([]byte, error) {
	if err := v.rlock(); err != nil {
		return nil, err
	}
	defer v.mu.RUnlock()
	if v.closed.Load() {
		return nil, fs.ErrClosed
	}
	return v.hdr.encode(v.keys.header), nil
}

// RestoreHeader writes a header backup to a closed image. The storage stays with
// the caller.
func RestoreHeader(s Storage, backup []byte) error {
	if len(backup) != blockSize {
		return fmt.Errorf("%w: header backup must be %d bytes", ErrInvalidOption, blockSize)
	}
	h, err := decodeHeader(backup)
	if err != nil {
		return err
	}
	if err := h.supported(false); err != nil {
		return err
	}
	if n, err := s.Size(); err != nil {
		return err
	} else if n/blockSize < int64(h.blocks) {
		return corrupt("image is smaller than the header says")
	}
	cur, err := readHeader(s)
	switch {
	case err == nil && cur.uuid != h.uuid:
		return fmt.Errorf("%w: header backup belongs to another image", ErrInvalidOption)
	case err != nil && !errors.Is(err, ErrNotImage) && !errors.Is(err, ErrCorrupted):
		return err
	}
	return writeHeader(s, backup)
}

var _ io.Closer = (*Volume)(nil)
