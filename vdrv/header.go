package vdrv

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	blockSize      = 4096
	largeBlocks    = 16
	largeBlockSize = blockSize * largeBlocks

	headerMagic   = "VDRV\x00\x00\x00\x00"
	versionMajor  = 1
	cipherXChaCha = 1

	slotsOffset  = 128
	headerSumOff = 4032
	headerMACOff = 4064
	minBlocks    = 1024
	maxBlocks    = 1 << 48 // an address in a reference takes 6 bytes
)

// Addresses of the header copies and superblocks. The superblock of generation N
// has two copies at superAddr[N%2].
var (
	headerAddr   = [2]uint64{0, 256}
	superAddr    = [2][2]uint64{{1, 257}, {2, 258}}
	reservedAddr = [...]uint64{0, 1, 2, 256, 257, 258}
)

type header struct {
	uuid   [16]byte
	gen    uint64
	blocks uint64
	// Feature flags, see section 4 of the format.
	incompat, roCompat, compat uint64
	major, minor               uint16
	slots                      [slotCount]slot
	raw                        [blockSize]byte // as read from disk
}

func (h *header) encode(macKey []byte) []byte {
	b := make([]byte, blockSize)
	le := binary.LittleEndian
	copy(b, headerMagic)
	le.PutUint16(b[8:], versionMajor)
	le.PutUint16(b[10:], h.minor)
	le.PutUint32(b[12:], blockSize)
	copy(b[16:], h.uuid[:])
	le.PutUint64(b[32:], h.gen)
	le.PutUint64(b[40:], h.blocks)
	le.PutUint32(b[48:], blockSize)
	le.PutUint16(b[52:], cipherXChaCha)
	le.PutUint64(b[56:], h.incompat)
	le.PutUint64(b[64:], h.roCompat)
	le.PutUint64(b[72:], h.compat)
	for i := range h.slots {
		copy(b[slotsOffset+i*slotSize:], h.slots[i][:])
	}
	sum := sha256.Sum256(b[:headerSumOff])
	copy(b[headerSumOff:], sum[:])
	copy(b[headerMACOff:], headerMAC(macKey, b))
	return b
}

func headerMAC(key, b []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(b[:headerMACOff])
	return m.Sum(nil)
}

func (h *header) checkMAC(key []byte) bool {
	return hmac.Equal(headerMAC(key, h.raw[:]), h.raw[headerMACOff:])
}

// decodeHeader parses a header copy and verifies its checksum.
func decodeHeader(b []byte) (*header, error) {
	if !bytes.Equal(b[:8], []byte(headerMagic)) {
		return nil, ErrNotImage
	}
	sum := sha256.Sum256(b[:headerSumOff])
	if !bytes.Equal(sum[:], b[headerSumOff:headerMACOff]) {
		return nil, corrupt("header checksum")
	}
	le := binary.LittleEndian
	h := &header{
		major: le.Uint16(b[8:]), minor: le.Uint16(b[10:]),
		gen: le.Uint64(b[32:]), blocks: le.Uint64(b[40:]),
		incompat: le.Uint64(b[56:]), roCompat: le.Uint64(b[64:]), compat: le.Uint64(b[72:]),
	}
	copy(h.uuid[:], b[16:])
	copy(h.raw[:], b)
	for i := range h.slots {
		copy(h.slots[i][:], b[slotsOffset+i*slotSize:])
	}
	return h, nil
}

// supported checks that this version of the library understands the image.
func (h *header) supported(readOnly bool) error {
	le := binary.LittleEndian
	switch {
	case h.major != versionMajor:
		return fmt.Errorf("%w: version %d", ErrUnsupported, h.major)
	case h.incompat != 0:
		return fmt.Errorf("%w: feature flags %#x", ErrUnsupported, h.incompat)
	case h.roCompat != 0 && !readOnly:
		return fmt.Errorf("%w: feature flags %#x allow read-only access", ErrUnsupported, h.roCompat)
	case le.Uint32(h.raw[12:]) != blockSize || le.Uint32(h.raw[48:]) != blockSize:
		return fmt.Errorf("%w: block size", ErrUnsupported)
	case le.Uint16(h.raw[52:]) != cipherXChaCha:
		return fmt.Errorf("%w: cipher", ErrUnsupported)
	case h.blocks < minBlocks || h.blocks > maxBlocks:
		return corrupt("image size")
	}
	return nil
}

func readFull(s Storage, p []byte, off int64) error {
	n, err := s.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// readHeader picks the newest intact copy.
func readHeader(s Storage) (*header, error) {
	var copies [2]*header
	var errs [2]error
	for i, a := range headerAddr {
		b := make([]byte, blockSize)
		if e := readFull(s, b, int64(a)*blockSize); e != nil {
			if !errors.Is(e, io.ErrUnexpectedEOF) {
				errs[i] = e
			} else {
				errs[i] = ErrNotImage
			}
			continue
		}
		copies[i], errs[i] = decodeHeader(b)
	}
	a, b := copies[0], copies[1]
	switch {
	case a == nil && b == nil:
		// If at least one copy looks like our format, this is a damaged image.
		for _, e := range errs {
			if !errors.Is(e, ErrNotImage) {
				return nil, e
			}
		}
		return nil, ErrNotImage
	case a == nil || b != nil && b.gen > a.gen:
		return b, nil
	}
	return a, nil
}

// writeHeader writes both copies one after the other, starting with A.
func writeHeader(s Storage, b []byte) error {
	for _, a := range headerAddr {
		if _, err := s.WriteAt(b, int64(a)*blockSize); err != nil {
			return err
		}
		if err := s.Sync(); err != nil {
			return err
		}
	}
	return nil
}

// unlock finds the slot that the key opens. limit applies to every slot, and work
// to all of them together: the header may be forged.
func (h *header) unlock(k Key, limit KDFParams, work uint64) (index int, master []byte, err error) {
	if err := k.validate(); err != nil {
		return -1, nil, err
	}
	err = ErrWrongKey
	for i := range h.slots {
		s := &h.slots[i]
		if s.empty() {
			continue
		}
		if w := s.kdf().work(); s.typ() == KeyTypePassword && k.typ == KeyTypePassword && s.kdf().within(limit) {
			if w > work {
				err = ErrKDFLimit
				continue
			}
			work -= w
		}
		m, e := s.open(h.uuid, i, k, limit)
		if e == nil {
			if id := binary.LittleEndian.Uint16(s[2:]); id != currentKeyID {
				return -1, nil, fmt.Errorf("%w: master key number %d", ErrUnsupported, id)
			}
			return i, m, nil
		}
		if !errors.Is(e, ErrWrongKey) {
			err = e
		}
	}
	return -1, nil, err
}

// kdfWork is the work of trying a password on every slot.
func (h *header) kdfWork() (sum uint64) {
	for i := range h.slots {
		if s := &h.slots[i]; s.typ() == KeyTypePassword {
			sum += s.kdf().work()
		}
	}
	return sum
}

func (h *header) usedSlots() int {
	n := 0
	for i := range h.slots {
		if !h.slots[i].empty() {
			n++
		}
	}
	return n
}

// workKeys are the keys derived from the master key.
type workKeys struct{ header, super, block []byte }

func deriveWorkKeys(master []byte, uuid [16]byte) (k workKeys, err error) {
	for _, x := range []struct {
		dst  *[]byte
		info string
	}{{&k.header, "header"}, {&k.super, "super"}, {&k.block, "block"}} {
		if *x.dst, err = hkdf.Key(sha256.New, master, uuid[:], "vdrv/v1/"+x.info, keySize); err != nil {
			return k, err
		}
	}
	return k, nil
}
