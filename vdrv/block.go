package vdrv

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"sync"
	"sync/atomic"
)

const refSize = 64

type blockType uint8

const (
	typeTree   blockType = 1
	typeMap    blockType = 2
	typeData   blockType = 3
	typeBitmap blockType = 4
	typeSplit  blockType = 5
)

// ref is a reference to an encrypted block. A zero reference means no block.
type ref struct {
	addr   uint64
	mirror uint64 // second copy, present for all blocks except data
	gen    uint64
	size   uint32 // 0 if the size in the reference is not recognized
	key    uint16
	typ    blockType
	nonce  [nonceSize]byte
	tag    [tagSize]byte
}

func (r *ref) zero() bool     { return r.addr == 0 }
func (r *ref) blocks() uint64 { return uint64(r.size) / blockSize }

func putUint48(b []byte, x uint64) {
	binary.LittleEndian.PutUint32(b, uint32(x))
	binary.LittleEndian.PutUint16(b[4:], uint16(x>>32))
}

func uint48(b []byte) uint64 {
	return uint64(binary.LittleEndian.Uint32(b)) | uint64(binary.LittleEndian.Uint16(b[4:]))<<32
}

func (r *ref) encode(b []byte) {
	putUint48(b, r.addr)
	putUint48(b[6:], r.mirror)
	binary.LittleEndian.PutUint16(b[12:], r.key)
	b[14] = byte(r.typ)
	b[15] = 0
	if r.size == largeBlockSize {
		b[15] = 1
	}
	binary.LittleEndian.PutUint64(b[16:], r.gen)
	copy(b[24:], r.nonce[:])
	copy(b[48:], r.tag[:])
}

func decodeRef(b []byte) (r ref) {
	r.addr = uint48(b)
	r.mirror = uint48(b[6:])
	r.key = binary.LittleEndian.Uint16(b[12:])
	r.typ = blockType(b[14])
	switch b[15] {
	case 0:
		r.size = blockSize
	case 1:
		r.size = largeBlockSize
	}
	r.gen = binary.LittleEndian.Uint64(b[16:])
	copy(r.nonce[:], b[24:])
	copy(r.tag[:], b[48:])
	return r
}

// blockIO reads and writes encrypted blocks.
type blockIO struct {
	s      Storage
	aead   cipher.AEAD
	uuid   [16]byte
	blocks uint64
	cache  *cache
	// repair allows rewriting a damaged copy of a block from the intact one.
	repair   bool
	repaired *atomic.Int64
}

func (b *blockIO) aad(r *ref) []byte {
	var enc [refSize]byte
	r.encode(enc[:])
	return append(append(make([]byte, 0, 40), b.uuid[:]...), enc[:24]...)
}

var sealPool = sync.Pool{New: func() any {
	p := make([]byte, 0, largeBlockSize+tagSize)
	return &p
}}

// write encrypts plain and writes it at addr and, if mirror is not zero, also
// at mirror.
func (b *blockIO) write(addr, mirror, gen uint64, typ blockType, plain []byte) (ref, error) {
	r := ref{addr: addr, mirror: mirror, gen: gen, size: uint32(len(plain)), key: currentKeyID, typ: typ}
	rand.Read(r.nonce[:])
	bp := sealPool.Get().(*[]byte)
	defer sealPool.Put(bp)
	out := b.aead.Seal((*bp)[:0], r.nonce[:], plain, b.aad(&r))
	copy(r.tag[:], out[len(plain):])
	for _, a := range r.copies() {
		if _, err := b.s.WriteAt(out[:len(plain)], int64(a)*blockSize); err != nil {
			return ref{}, err
		}
	}
	return r, nil
}

// copies returns the addresses of all copies of the block.
func (r *ref) copies() []uint64 {
	if r.mirror == 0 {
		return []uint64{r.addr}
	}
	return []uint64{r.addr, r.mirror}
}

// readCopy reads one copy of a block and verifies its authenticity.
func (b *blockIO) readCopy(r *ref, addr uint64) (plain []byte, err error) {
	buf := make([]byte, r.size, int(r.size)+tagSize)
	if err := readFull(b.s, buf, int64(addr)*blockSize); err != nil {
		return nil, err
	}
	plain, err = b.aead.Open(buf[:0], r.nonce[:], append(buf, r.tag[:]...), b.aad(r))
	if err != nil {
		return nil, corrupt("block %d failed authentication", addr)
	}
	return plain, nil
}

// read reads a block bypassing the cache. If one copy is damaged, it uses the
// other and, when allowed, repairs the damaged one.
func (b *blockIO) read(r ref, typ blockType) ([]byte, error) {
	if err := b.validate(&r, typ); err != nil {
		return nil, err
	}
	plain, err := b.readCopy(&r, r.addr)
	if err == nil || r.mirror == 0 {
		return plain, err
	}
	plain, e := b.readCopy(&r, r.mirror)
	if e != nil {
		return nil, err
	}
	b.restoreCopy(&r, r.addr, plain)
	return plain, nil
}

// restoreCopy rewrites a damaged copy. The ciphertext comes out exactly as it
// was: the key, nonce and content are the same.
func (b *blockIO) restoreCopy(r *ref, addr uint64, plain []byte) bool {
	if !b.repair {
		return false
	}
	box := b.aead.Seal(nil, r.nonce[:], plain, b.aad(r))
	if _, err := b.s.WriteAt(box[:len(plain)], int64(addr)*blockSize); err != nil {
		return false
	}
	b.repaired.Add(1)
	return true
}

func (b *blockIO) validate(r *ref, typ blockType) error {
	ok := r.typ == typ && r.key == currentKeyID && (r.mirror != 0) == (typ != typeData) &&
		r.mirror != r.addr && (r.size == blockSize || typ == typeData)
	for _, a := range r.copies() {
		ok = ok && extent{a, uint8(r.blocks())}.valid(b.blocks)
	}
	if !ok {
		return corrupt("invalid reference to block %d", r.addr)
	}
	return nil
}

// data reads a data block through the cache. The result must not be modified.
func (b *blockIO) data(r ref) ([]byte, error) {
	if v, ok := b.cache.get(r.nonce).([]byte); ok {
		return v, nil
	}
	p, err := b.read(r, typeData)
	if err != nil {
		return nil, err
	}
	b.cache.put(r.nonce, p, len(p))
	return p, nil
}
