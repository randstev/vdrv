package vdrv

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	slotSize  = 256
	slotCount = 8
	keySize   = 32
	saltSize  = 32
	nonceSize = chacha20poly1305.NonceSizeX
	tagSize   = chacha20poly1305.Overhead

	currentKeyID = 1

	slotFlagKeyFiles = 1
)

// KeyType is the kind of key in a slot.
type KeyType uint8

const (
	KeyTypePassword KeyType = 1
	KeyTypeRaw      KeyType = 2
	KeyTypeRecovery KeyType = 3
)

func (t KeyType) String() string {
	switch t {
	case KeyTypePassword:
		return "password"
	case KeyTypeRaw:
		return "raw"
	case KeyTypeRecovery:
		return "recovery"
	}
	return "unknown"
}

// Key is what opens an image: a password, an application key or a recovery key,
// optionally combined with key files.
type Key struct {
	typ    KeyType
	secret []byte
	files  [][]byte
}

// Password makes a key from a password. The bytes are used as is, without Unicode normalization.
func Password(password string) Key {
	return Key{typ: KeyTypePassword, secret: []byte(password)}
}

// RawKey makes a key from 32 random bytes. It is not suitable for passwords: no
// slow hashing is applied to it.
func RawKey(key []byte) Key {
	return Key{typ: KeyTypeRaw, secret: bytes.Clone(key)}
}

var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateRecoveryKey creates a random recovery key and its text form, which the
// user can write down.
func GenerateRecoveryKey() (Key, string) {
	secret := make([]byte, keySize)
	rand.Read(secret)
	sum := sha256.Sum256(secret)
	text := recoveryEncoding.EncodeToString(append(bytes.Clone(secret), sum[:4]...))
	var parts []string
	for len(text) > 0 {
		n := min(6, len(text))
		parts = append(parts, text[:n])
		text = text[n:]
	}
	return Key{typ: KeyTypeRecovery, secret: secret}, strings.Join(parts, "-")
}

// ParseRecoveryKey parses the text of a recovery key. Spaces, hyphens and case do
// not matter; typos are detected by a checksum.
func ParseRecoveryKey(text string) (Key, error) {
	text = strings.ToUpper(strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, text))
	raw, err := recoveryEncoding.DecodeString(text)
	if err != nil || len(raw) != keySize+4 {
		return Key{}, fmt.Errorf("%w: malformed recovery key", ErrInvalidKey)
	}
	sum := sha256.Sum256(raw[:keySize])
	if !bytes.Equal(sum[:4], raw[keySize:]) {
		return Key{}, fmt.Errorf("%w: recovery key checksum mismatch", ErrInvalidKey)
	}
	return Key{typ: KeyTypeRecovery, secret: raw[:keySize]}, nil
}

// WithKeyFile returns a key that additionally requires a key file. The order of
// several files does not matter.
func (k Key) WithKeyFile(r io.Reader) (Key, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return Key{}, err
	}
	k.files = append(slices.Clone(k.files), h.Sum(nil))
	return k, nil
}

func (k Key) validate() error {
	switch k.typ {
	case KeyTypePassword:
		if len(k.secret) == 0 && len(k.files) == 0 {
			return fmt.Errorf("%w: empty password", ErrInvalidKey)
		}
	case KeyTypeRaw, KeyTypeRecovery:
		if len(k.secret) != keySize {
			return fmt.Errorf("%w: key must be %d bytes", ErrInvalidKey, keySize)
		}
	default:
		return fmt.Errorf("%w: key is not set", ErrInvalidKey)
	}
	return nil
}

// KDFParams are the Argon2id parameters.
type KDFParams struct {
	Time    uint32 // number of passes
	Memory  uint32 // memory in KiB
	Threads uint8  // parallelism
}

// DefaultKDF holds the parameters for new passwords (the second profile of RFC 9106).
var DefaultKDF = KDFParams{Time: 3, Memory: 64 * 1024, Threads: 4}

// DefaultKDFLimit holds the largest parameters with which an image will be opened.
var DefaultKDFLimit = KDFParams{Time: 16, Memory: 1024 * 1024, Threads: 16}

func (p KDFParams) valid() bool {
	return p.Time >= 1 && p.Threads >= 1 && p.Memory >= 8*uint32(p.Threads)
}

func (p KDFParams) within(l KDFParams) bool {
	return p.Time <= l.Time && p.Memory <= l.Memory && p.Threads <= l.Threads
}

// work is how much computation the parameters take, in KiB times passes.
func (p KDFParams) work() uint64 { return uint64(p.Time) * uint64(p.Memory) }

// slot is a header slot exactly as it is stored on disk.
type slot [slotSize]byte

func (s *slot) typ() KeyType  { return KeyType(s[0]) }
func (s *slot) empty() bool   { return s[0] == 0 }
func (s *slot) salt() []byte  { return s[16:48] }
func (s *slot) nonce() []byte { return s[48:72] }
func (s *slot) box() []byte   { return s[72:120] }
func (s *slot) kdf() KDFParams {
	return KDFParams{binary.LittleEndian.Uint32(s[4:]), binary.LittleEndian.Uint32(s[8:]), s[12]}
}

func (s *slot) aad(uuid [16]byte, index int) []byte {
	b := append([]byte(nil), uuid[:]...)
	b = binary.LittleEndian.AppendUint32(b, uint32(index))
	return append(b, s[:48]...)
}

func (s *slot) deriveKey(k Key) ([]byte, error) {
	secret := bytes.Clone(k.secret)
	if s.typ() == KeyTypePassword {
		p := s.kdf()
		secret = argon2.IDKey(k.secret, s.salt(), p.Time, p.Memory, p.Threads, keySize)
	}
	files := slices.Clone(k.files)
	slices.SortFunc(files, bytes.Compare)
	for _, f := range files {
		secret = append(secret, f...)
	}
	return hkdf.Key(sha256.New, secret, s.salt(), "vdrv/v1/slot", keySize)
}

// sealSlot wraps the master key into a new slot.
func sealSlot(uuid [16]byte, index int, k Key, p KDFParams, master []byte) (slot, error) {
	var s slot
	if err := k.validate(); err != nil {
		return s, err
	}
	s[0] = byte(k.typ)
	if len(k.files) > 0 {
		s[1] = slotFlagKeyFiles
	}
	binary.LittleEndian.PutUint16(s[2:], currentKeyID)
	if k.typ == KeyTypePassword {
		if !p.valid() {
			return s, fmt.Errorf("%w: key derivation parameters", ErrInvalidOption)
		}
		binary.LittleEndian.PutUint32(s[4:], p.Time)
		binary.LittleEndian.PutUint32(s[8:], p.Memory)
		s[12] = p.Threads
	}
	rand.Read(s.salt())
	rand.Read(s.nonce())
	key, err := s.deriveKey(k)
	if err != nil {
		return s, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return s, err
	}
	copy(s.box(), aead.Seal(nil, s.nonce(), master, s.aad(uuid, index)))
	return s, nil
}

// open tries a key on the slot. A key that does not fit gives ErrWrongKey.
func (s *slot) open(uuid [16]byte, index int, k Key, limit KDFParams) ([]byte, error) {
	if s.typ() != k.typ || (s[1]&slotFlagKeyFiles != 0) != (len(k.files) > 0) {
		return nil, ErrWrongKey
	}
	if s.typ() == KeyTypePassword {
		p := s.kdf()
		if !p.valid() {
			return nil, corrupt("key slot %d", index)
		}
		if !p.within(limit) {
			return nil, ErrKDFLimit
		}
	}
	key, err := s.deriveKey(k)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	master, err := aead.Open(nil, s.nonce(), s.box(), s.aad(uuid, index))
	if err != nil {
		return nil, ErrWrongKey
	}
	return master, nil
}
