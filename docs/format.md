# VDRV image format, version 1

Status: fixed. Every later version of the library must open version 1 images. Changes to the format require a new version or feature flags.

vdrv is a Go library without cgo. It keeps an encrypted file system in a single image file and gives applications access to it through an ordinary file API. The first version cannot be mounted into the OS, but the format does not prevent it: FUSE and WinFsp work at the level of file operations.

## 1. Key decisions

| Question | Decision |
|---|---|
| File system | Custom, copy-on-write, no journal |
| Image size | Set at creation |
| File sizes | From zero to gigabytes and beyond |
| Encryption and integrity | XChaCha20-Poly1305 for every block |
| Metadata | Two copies; data has one |
| Keys | A random master key wrapped in 8 slots |
| Passwords | Argon2id |
| Access | One process, many goroutines |
| When data is saved | By default once a file is closed, see section 11 |

Not in v1: symbolic and hard links, permissions, compression, snapshots, resizing an image, in-place re-encryption.

## 2. Threat model

**Protected:** file contents, names, directory structure and file sizes, against anyone who has the image but not the key. Substituted, damaged and reordered blocks are detected on read.

**Not protected against:**

- **Rollback.** Replacing the whole image with an old copy of it goes unnoticed. An application can keep the last generation number elsewhere (`Generation`) and pass it when opening (`MinGeneration`).
- **Observing the image.** The magic, the image size, the number and types of slots in use, the Argon2id parameters and the generation numbers are visible. Comparing copies shows which blocks changed. For a sparse file the approximate fill level is visible too.
- **Guessing a weak password.** Anyone with a copy of the image can try passwords without limit. Argon2id slows this down, but it will not save a short password.
- **Malicious code** on the running system.
- **Reading process memory.** Go does not guarantee that keys are wiped, and they may end up in swap or a dump.

An image built by someone who knows the key may contain arbitrary invalid structures. The library must respond to them with an error, not a panic or a hang.

The full list of threats, with the tests for each, is in [threats.md](threats.md).

There is no deniable encryption and there are no hidden volumes (see section 12).

## 3. Conventions

- Numbers are little-endian, except in tree keys (section 7).
- A base block is 4096 bytes. An address is the number of a base block counted from the start of the image.
- A large block is 64 KiB, that is, 16 consecutive base blocks. Its address is a multiple of 16.
- Reserved fields are written as zeros and ignored on read.
- `||` denotes concatenation of bytes.

### Image layout

| Block | Contents |
|---|---|
| 0 | Header, copy A |
| 1 | Superblock of even generations, copy A |
| 2 | Superblock of odd generations, copy A |
| 256 | Header, copy B |
| 257 | Superblock of even generations, copy B |
| 258 | Superblock of odd generations, copy B |
| others | Data and metadata |

The copies are 1 MiB apart so that minor damage does not hit both. The allocator never hands out these six blocks. The minimum image size is 4 MiB, the maximum is 2^48 blocks (1 EiB).

## 4. Header

One block, not encrypted.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic: `VDRV` and four zero bytes |
| 8 | 2 | Major format version, 1 |
| 10 | 2 | Minor format version, 0 |
| 12 | 4 | Header size, 4096 |
| 16 | 16 | Image UUID, random |
| 32 | 8 | Header generation |
| 40 | 8 | Image size in base blocks |
| 48 | 4 | Base block size, 4096 |
| 52 | 2 | Cipher suite, 1 |
| 54 | 2 | Reserved |
| 56 | 8 | Flags: must not be opened without support |
| 64 | 8 | Flags: read-only without support |
| 72 | 8 | Flags: may be ignored |
| 80 | 48 | Reserved |
| 128 | 2048 | 8 key slots of 256 bytes |
| 2176 | 1856 | Reserved |
| 4032 | 32 | SHA-256 of bytes 0-4031 |
| 4064 | 32 | HMAC-SHA256 of bytes 0-4063 with the header key |

SHA-256 makes it possible to find an intact copy before a password is entered. HMAC detects deliberate tampering, but it can only be verified once the master key is known.

### Reading

1. Read both copies and discard those with a wrong magic or SHA-256.
2. Take the copy with the higher generation; if equal, take A.
3. Check the version and flags, then open a slot and verify the HMAC.
4. If the key does not fit, return an error. **Do not try the key on the older copy:** otherwise the old password would keep working after an interrupted password change.
5. If a slot opened but the HMAC is wrong, report damage. Until the HMAC is verified, no header field may be relied on, including the image size. Do not switch to the other copy automatically.
6. If the image is opened for writing and the other copy is damaged or outdated, rewrite it.

### Writing

Increment the generation, write copy A, call `Sync`, write copy B, call `Sync`. If only copy B is current, still start with A so that an intact copy remains on disk.

An application can export the header to a separate file: it is the same 4096 bytes. Such a file must be protected like the image itself: it is opened by the passwords that were valid at the time of export.

## 5. Keys

### Slot, 256 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Type: 0 empty, 1 password, 2 application key, 3 recovery key |
| 1 | 1 | Flags: bit 0 - key files are required |
| 2 | 2 | Master key number, always 1 in v1 |
| 4 | 4 | Argon2id: number of passes |
| 8 | 4 | Argon2id: memory in KiB |
| 12 | 1 | Argon2id: parallelism |
| 13 | 3 | Reserved |
| 16 | 32 | Salt |
| 48 | 24 | Nonce |
| 72 | 48 | Master key: 32 bytes of ciphertext and a 16-byte tag |
| 120 | 136 | Reserved |

A freed slot is filled entirely with zeros.

### Deriving the slot key

```
secret   = Argon2id(password, salt, parameters)   for type 1, 32 bytes
secret   = key                                    for types 2 and 3, 32 bytes
files    = SHA-256 of each key file, hashes sorted and concatenated
slot key = HKDF-SHA256(secret || files, salt, "vdrv/v1/slot")
```

- Without key files the `files` part is empty.
- The password is used as bytes without Unicode normalization. If normalization is needed, the application does it.
- Keys of types 2 and 3 must be random: Argon2id is not applied to them.
- The master key in a slot is encrypted with XChaCha20-Poly1305. Additional data: `UUID || slot number (4 bytes) || slot bytes 0-47`.

By default Argon2id uses 3 passes, 64 MiB of memory and parallelism 4 (the second recommended profile of RFC 9106). When opening, the parameters are checked against upper limits so that a forged header cannot exhaust memory: by default 16 passes, 1 GiB, parallelism 16. An application can change the limits.

The work for all slots together is limited too, otherwise eight slots would cost eight times the limit. Work is passes multiplied by memory. The total may not exceed one slot at the limit, or eight slots with the parameters the application uses for new passwords, whichever is more. Slots beyond the total are skipped. A key that would take the image over the total is refused when it is added.

### Text form of a recovery key

A recovery key is shown to the user as text: the 32 bytes of the key and the first 4 bytes of their SHA-256, encoded together in Base32 (RFC 4648) without padding, in groups of 6 characters separated by hyphens. When reading the text, hyphens, spaces, line breaks and letter case are ignored, and the 4 bytes are checked to detect typos.

### Working keys

```
header key     = HKDF-SHA256(master key, UUID, "vdrv/v1/header")
superblock key = HKDF-SHA256(master key, UUID, "vdrv/v1/super")
block key      = HKDF-SHA256(master key, UUID, "vdrv/v1/block")
```

All nonces are random, 24 bytes. A counter must not be used: two copies of an image written to independently would repeat a nonce with the same key.

### Changing a password

The data is not re-encrypted. The master key is unwrapped with the old password and wrapped again with a new salt and nonce, after which the header is written in the usual order.

Anyone with an old copy of the header and the old password can still obtain the master key. If the password has leaked and the image may have been copied, a new master key is needed. In v1 this is done by creating a new image and copying the files into it, which `CopyTo` does. The old image and all its backups must then be destroyed. In-place re-encryption will come later: the key number it needs is already present in slots, the superblock and block references.

The last slot in use cannot be removed.

## 6. Blocks and references

A block on disk is pure ciphertext, exactly 4 or 64 KiB. Everything needed to decrypt it is in the reference to it, in the parent block.

### Reference, 64 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 6 | Address |
| 6 | 6 | Address of the second copy, 0 if there is none |
| 12 | 2 | Master key number |
| 14 | 1 | Type: 1 tree node, 2 map node, 3 file data, 4 bitmap, 5 split large block |
| 15 | 1 | Size: 0 - 4 KiB, 1 - 64 KiB |
| 16 | 8 | Generation in which the block was written |
| 24 | 24 | Nonce |
| 48 | 16 | Poly1305 tag |

Additional data for encryption: `UUID || reference bytes 0-23`.

A reference consisting only of zeros means there is no block. In a file this is a hole that reads as zeros.

Every block is authenticated by the tag in its parent, and the roots by the superblock, so a valid superblock vouches for the whole tree.

### Two copies of metadata

Blocks of every type except file data (type 3) have a second copy: exactly the same ciphertext at the second address. A reference to a data block has no second address; a reference to metadata without one is invalid.

Data cannot be recovered without metadata, because the nonces and tags are stored in references. Damage to a single node kept in only one copy would therefore cost many files.

If the first copy fails verification, the second one is read. When the image is open for writing, a damaged copy is rewritten with the same ciphertext. The allocator tries to keep the copies at least 1 MiB apart, but on a full image they may end up close together. This does not protect against losing the file data itself: that requires a backup of the image.

### Block map

The map translates a block number within a file into a reference. It is a tree with a fan-out of 64: a node takes 4 KiB and consists of 64 references. At height 0 the root reference points directly to a data block; at height `h` the map holds `64^h` blocks.

### Split large block

If there are no 16 consecutive free base blocks for a large block, its content is written to 16 separate 4 KiB blocks. The reference in place of the large block then has type 5 and size 4 KiB. It points to a node whose first 16 references point to the parts in order, while the rest are zero. A zero reference among the first 16 is a hole.

Split and whole blocks may coexist in one file with placement 2. The next time such a block is rewritten, it is written whole again if there is room.

## 7. Metadata tree

A single B+ tree with 4 KiB nodes. Keys are compared as byte strings:

```
inode number (8 bytes, big-endian) || record kind (1 byte) || suffix
```

| Kind | Record | Suffix | Value |
|---|---|---|---|
| 1 | Inode | none | 128 bytes, see below |
| 2 | Directory entry | Name | Inode number (8 bytes), type (1 byte) |
| 3 | Content of a small file | none | Up to 1024 bytes |

The entries of one directory are adjacent and already sorted by name.

### Node

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Level, 0 is a leaf |
| 1 | 1 | Reserved |
| 2 | 2 | Number of entries |
| 4 | 2 | Start of the entry area |
| 6 | 10 | Reserved |
| 16 | 2 × number of entries | Entry offsets in key order |

Entries fill the node from the end. An entry is: key length (2 bytes), value length (2 bytes), key, value. In an inner node the value is a reference to a child node, and the key is not greater than the smallest key in that child.

### Inode, 128 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Type: 1 file, 2 directory |
| 1 | 1 | Placement: 0 in the tree, 1 in 4 KiB blocks, 2 in 64 KiB blocks |
| 2 | 1 | Block map height |
| 3 | 5 | Reserved |
| 8 | 8 | Size in bytes |
| 16 | 8 | Modification time, Unix nanoseconds, signed |
| 24 | 8 | Creation time, same format |
| 32 | 8 | Inode number of the parent directory |
| 40 | 24 | Reserved |
| 64 | 64 | Root reference of the block map |

The root directory is inode 1 and is its own parent.

Inode 2 is a hidden directory of files without a name and is also its own parent. New content lives there until it is completely written. The entry name is the inode number in decimal digits. Finishing the write moves the content into place of the old one in a single commit. Whatever is left in this directory when the image is opened for writing is removed.

Inode numbers are never reused.

### File placement

| File size | Where it is stored |
|---|---|
| Up to 1 KiB | In the metadata tree |
| Up to 1 MiB | 4 KiB blocks |
| Over 1 MiB | 64 KiB blocks |

When a file crosses a threshold, its content is rewritten in the same transaction; this is at most 1 MiB. When a file shrinks, its placement does not change, except when it is truncated to zero. A reader must trust the Placement field, not the size. The bytes of the last block past the end of the file are always zero.

Measured on three sets of real files (335 000 in total), these thresholds take the least space:

- A file of 1020 bytes takes 4.0 KiB in the tree, because metadata has two copies, and 4.4 KiB as a block. At 1300 bytes the difference is gone, and listing a directory gets slower as the leaves fill up with content.
- 64 KiB blocks waste 32 KiB per file on average, 4 KiB blocks take about 3% for the map. The two are equal near 1 MiB. Large blocks are read 2-4 times faster, but changing 4 KiB inside one writes about 100 KiB instead of 44.

The 1 KiB threshold is part of the format as the largest content allowed in the tree. The 1 MiB threshold is only a choice made when writing: it may change without a new version.

### Names

Valid UTF-8, 1 to 255 bytes, without `/` or a zero byte, not `.` and not `..`. Names are case-sensitive and are not normalized. Paths inside an image are always separated by `/`. A reader must check names from an image by the same rules and treat a wrong one as corruption.

## 8. Superblock

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic `VDRVSUP\0` |
| 8 | 8 | Generation |
| 16 | 2 | Master key number |
| 18 | 6 | Reserved |
| 24 | 24 | Nonce |
| 48 | 4032 | Ciphertext |
| 4080 | 16 | Tag |

Additional data: `UUID || N mod 2 (4 bytes) || superblock bytes 0-23`, where `N` is the generation.

Decrypted part:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Commit time, Unix nanoseconds |
| 8 | 8 | Number of base blocks in use |
| 16 | 8 | Next inode number |
| 24 | 1 | Height of the bitmap's block map |
| 25 | 7 | Reserved |
| 32 | 64 | Reference to the root of the metadata tree |
| 96 | 64 | Root reference of the bitmap's block map |
| 160 | 3872 | Reserved |

Generation `N` is written to both copies of its parity, and the copies are identical. When opening, the valid superblock with the highest generation is chosen among all copies.

When opening for writing, both copies of the chosen superblock are **always** written again, even if they are intact, followed by the chosen header in the usual order: copy A, `Sync`, copy B, `Sync`. Only then are other writes allowed. Otherwise corruption is possible: the chosen superblock may exist only in the OS cache, while the blocks of its predecessor are already considered free. This happens in two cases:

- The previous process died before `Sync`.
- `Sync` failed. Some systems, Linux among them, then keep the data in the cache but consider it written, so another `Sync` alone succeeds without writing anything.

## 9. Free space

The bitmap has one bit per base block; 1 means "in use". It is divided into 4 KiB blocks (each describes 128 MiB of the image), which are addressed by the same kind of block map as a file. Block `n` corresponds to bit `n mod 8` (counting from the least significant) of byte `n / 8`. Bits past the end of the image are 1.

The bitmap itself is copy-on-write too, so writing it changes it. During a commit, addresses for new bitmap blocks are allocated in a loop until the set of modified blocks stops growing. The loop is finite: each bitmap block is added to the set at most once.

**The main rule:** blocks released in generation `N` may be handed out again only after superblock `N` is durably written.

Copy-on-write needs space even to delete a file. The allocator therefore keeps a reserve that ordinary writes cannot use: 1% of the image, but no less than 64 and no more than 4096 base blocks. This is a property of the implementation; the reserve is not recorded in the image.

### Fragmentation

To save space for large blocks, the allocator hands out small blocks from groups of 16 that are already partially used (group boundaries are multiples of 16). It starts a free group if there are no partially used ones nearby. If there are no free groups, a large block is written split (section 6). Fragmentation therefore slows things down but does not cause a "no space" error while there are enough individual blocks.

The order of allocation is a property of the implementation. A reader must support split blocks in any case.

## 10. Commits and crashes

1. Write all new blocks to free locations.
2. Call `Sync`.
3. Write both copies of the superblock of generation `N`.
4. Call `Sync`.
5. Allow reuse of the blocks released in generation `N`.

After a crash before step 3 completes, generation `N-1` remains and its blocks are untouched. The previous superblock only protects against an interrupted write and does not replace a backup: after a commit its blocks may be overwritten.

If `Sync` or writing the superblock returned an error, the state of the disk is unknown. The image enters a failed mode: all further writes return an error until it is reopened. What is found when reopening is written again, see section 8.

The guarantees hold if the OS and the storage medium honor `Sync`.

## 11. Opening, creation, API

### Storage

The library works through a small interface. It is implemented by a file, by memory or by application code:

```go
type Storage interface {
	io.ReaderAt
	io.WriterAt
	Size() (int64, error)
	Truncate(size int64) error
	Sync() error
	Close() error
}
```

The file implementation locks the image using the OS so that a second process cannot open it. Where locks are not available, the application is responsible for this.

### Creation

By default the file is sparse if the OS supports that: space is taken up as data is written. If the host disk runs out of space, the commit returns an error and the previous state is preserved. Options enable:

- allocating all the space immediately;
- filling with random bytes, which hides the fill level of a newly created image.

### When commits happen

Data is written to free blocks as it accumulates, but it only becomes visible after a crash once committed. The mode is chosen when opening and does not affect the format:

| Mode | When it commits |
|---|---|
| `CommitOnClose`, the default | When a modified file is closed, and after `Mkdir`, `Remove`, `Rename` and other operations on names |
| `CommitOnSync` | Only in the common cases listed below |
| `CommitEachWrite` | On every change |

In all modes, `Sync`, closing the image and finishing an `Update` commit. A commit also happens by itself when about 64 MiB of new data or a lot of modified metadata has accumulated, or when free blocks run short. There are no intermediate commits inside an `Update`.

A commit saves all accumulated changes, including a file that another goroutine has not finished writing. To replace content, use `WriteFile` and `Replace`: the previous file stays visible until the new one is completely ready. `Create` and `O_TRUNC` empty the file immediately.

Writing many small files is best done in one `Update`: that gives one commit instead of thousands.

### Operations

- Reading through the standard `io/fs` interfaces.
- `OpenFile`, `Create`, `Mkdir`, `MkdirAll`, `Remove`, `RemoveAll`, `Rename`, `Truncate`, `Chtimes`.
- `Sync` commits all accumulated changes of the image, not only those of one file.
- `Update(func(tx) error) error` is a transaction over several files. On error the changes are discarded; on success they are durably written by the time it returns. Other operations on the image wait during the transaction, so inside it only `tx` may be used. Using the image itself from the goroutine of the transaction gives an error; from another goroutine that the transaction waits for it is a deadlock.
- `CopyTo` copies all files into another, empty image in one transaction. The new image has its own master key and may have another size. Holes, modification and creation times are kept.
- `ChangePassword`, `AddKey`, `RemoveKey`, `ExportHeader`, `RestoreHeader`.
- `Replace` opens new content for a file, `Close` puts it in place, `Discard` cancels it. While writing, there must be space for both the old and the new content.
- `Backup` and `BackupTo` take a consistent copy of an open image. `Backup` writes the header last, so an interrupted copy does not open. Its file must not be copied by other means: the copy will almost certainly be damaged.
- `Check` reads the whole image, verifies tags, the tree and the bitmap, and repairs damaged metadata copies. `Stats` shows the number of repairs; if it keeps growing, it is time to replace the storage medium.

Helpers built on these operations, also available on `tx` except `OpenOrCreate`:

- `OpenOrCreate` opens an image, or creates it if there is no file. Any other error is returned: a damaged image is never replaced by a new one.
- `Put` and `PutFrom` work like `WriteFile` and `Replace`, but create missing directories. `PutJSON` and `GetJSON` do the same with encoded values. `Copy` copies one file, `Exists` checks for one.
- `Append` adds to the end of a file, creating it if needed. If there is an error, the file keeps its old size. A crash during an append of tens of MiB may leave a part of it, unless it is inside an `Update`.
- `Import` copies a file or directory of the host into the image, in one transaction. Existing files are replaced. Anything that is neither a file nor a directory, such as a symbolic link inside the directory, is an error, as is the image itself.
- `Export` copies a file or directory of the image to the host, where it is no longer encrypted. The target must not exist, and after an error everything created is removed. Names that the host does not allow, or that differ only in case where the host ignores it, are errors. Writes to the image wait until it is finished.

Paths are written as in `io/fs`: without a leading `/`, and the root is `.`. Operations on an open file after it has been removed return `fs.ErrNotExist`. `RemoveAll` on a large directory may perform several commits; if atomicity is needed, call it inside an `Update`.

At least these errors are distinguished: not an image, unsupported version, wrong key, corruption, no space, image in use, failed mode.

## 12. Rejected alternatives

| Alternative | Why not |
|---|---|
| FAT or ext4 inside the image | Writing a foreign format. FAT has no crash protection, ext4 needs a journal |
| XTS, as in VeraCrypt | Does not detect data tampering |
| AES-GCM | Short nonce: less margin when chosen at random |
| Cipher cascades | Complexity without a noticeable benefit |
| Hidden volumes | They complicate the format considerably, the lower volume can silently overwrite the upper one, and deniability is broken by copies of the image and traces left by the application. For different data under different passwords, separate images are simpler |
| Access from several processes | Requires coordinating caches and transactions between processes |

## 13. Open questions

1. **Memory on weak devices.** 64 MiB for Argon2id may be too much for WebAssembly and old phones.
