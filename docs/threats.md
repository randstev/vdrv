# vdrv: threat matrix

What can go wrong with an image, what the library does about it, and which test proves it.

Status:

- **Protected**: the threat is prevented, or always detected and reported as an error.
- **Partial**: protection has a limit, stated in the row.
- **Accepted**: the library does not protect against this. The application or the user must.

Who may attack:

- **Thief**: has one or more copies of the image, but no key.
- **Tamperer**: can also modify the image that the owner will open later, but has no key.
- **Sender**: made the image and gave it to the victim together with a key.
- **Accident**: no attacker, just crashes and failing hardware.

## 1. Confidentiality

| ID | Threat | Who | Status | Protection and limits | Tests |
|---|---|---|---|---|---|
| C1 | Reading contents, names or the directory structure from the image | Thief | Protected | Everything except the header is encrypted | `TestNoPlaintextInImage` |
| C2 | Nonce reuse, also between two copies of an image written independently | Thief | Protected | Random 24-byte nonces, no counters | `TestNonceNeverRepeats`, `TestSuperblockNonce` |
| C3 | Recognizing equal blocks | Thief | Protected | Every block has its own nonce | `TestEqualContentLooksDifferent` |
| C4 | Guessing the password | Thief | Partial | Argon2id with a salt per slot. Does not save a short password | `TestDefaultsAreStrong` |
| C5 | Opening the image with a removed or replaced password | Thief | Partial | The old slot is overwritten in both header copies. An older copy of the image or header still opens with the old password and reveals the master key. `CopyTo` moves the files to an image with a new master key | `TestRemovedKeyLeavesNoSlot`, `TestKeys` , `TestCopyTo` |
| C6 | An old password that works after an interrupted password change | Accident | Protected | Only the newest intact header copy is used | `TestHeaderCopies`, `TestKillPasswordChange`, `TestCrashHistories`, `TestCrashRestoreHeader` |
| C7 | Other users of the computer reading the image file | Thief | Partial | The file is created with mode 0600 on Unix. On Windows the directory permissions apply | `TestImageFileIsPrivate` |
| C8 | Keys in process memory, swap or a core dump | Malicious code | Accepted | `Close` wipes the keys it can reach, but Go may have copied them | `TestNoPlaintextInImage` (wiping only) |
| C9 | Learning the image size, key slots, number of commits, or which blocks changed between copies | Thief | Accepted | Visible by design. `FillRandom` hides the fill level of a new image | - |
| C10 | Recovering deleted files | Someone with the key | Accepted | Deleting frees blocks but does not wipe them. Without the key they are unreadable | - |

## 2. Integrity

| ID | Threat | Who | Status | Protection and limits | Tests |
|---|---|---|---|---|---|
| I1 | Changing any block | Tamperer | Protected | Every block is authenticated by its parent, up to the superblock | `TestTamper` |
| I2 | Swapping blocks or putting an older version back | Tamperer | Protected | The reference holds the address, generation, nonce and tag | `TestMovedBlocks` |
| I3 | Mixing parts of two images | Tamperer | Protected | The image UUID is part of every key and every authentication | `TestMixedImages` |
| I4 | Changing the header: key derivation parameters, flags, size | Tamperer | Protected | HMAC over the whole header | `TestHeaderTampering`, `TestUnsupported`, `FuzzHeader` |
| I5 | Replacing the whole image with an older copy | Tamperer | Partial | Detected only if the application keeps `Generation` elsewhere and passes `MinGeneration` | `TestBackupAndGeneration` |
| I6 | Destroying the newest superblock to go back one generation | Tamperer | Partial | Same as I5 | `TestSuperblockRollback` |
| I7 | Putting back an older header to bring back an old password | Tamperer | Accepted | Only useful to someone who already knows the old password and has the old header, which is case C5 | `TestKeys` |

## 3. Images from someone else

| ID | Threat | Who | Status | Protection and limits | Tests |
|---|---|---|---|---|---|
| H1 | A forged image size that exhausts memory | Tamperer | Protected | The size is not used before the HMAC is verified | `TestForgedSizeDoesNotExhaustMemory` |
| H2 | Forged Argon2id parameters that exhaust memory or time | Tamperer | Protected | Every slot is limited by `KDFLimit`, and all slots together by the work of one slot at that limit or eight slots with the parameters of the application. The default still allows several seconds of work | `TestKeys`, `TestKDFTotal` |
| H3 | Invalid structures that crash or hang the program | Sender | Protected | Fields are checked before use, depth is limited. Tested on randomly damaged structures and by fuzzing, which is not a proof | `TestHostileImage`, `TestInvalidReference`, `FuzzHostileImage`, `FuzzNode` |
| H4 | Names such as `../x` that lead a program extracting files out of its directory | Sender | Partial | Such names are an error. Names special only to one OS, such as `a\b` or `CON` on Windows, are allowed: `Export` refuses them where they are special, a program that extracts files itself must use `filepath.Localize` | `TestHostileNames`, `TestPathsStayInside`, `TestExport` |
| H5 | A tiny image that contains huge files | Sender | Partial | `ReadFile` refuses files over 1 GiB. `Export` has no limit: check the sizes with `Stat` first. A program that copies files must limit the size itself | `TestReadFileLimit` |
| H6 | A genuine but enormous sparse image | Sender | Partial | An open image takes about 64 MiB of memory per 1 TiB of its size. `Options.MaxSize` refuses larger images, but there is no limit by default | `TestMaxSize` |
| H7 | A structure that refers to one block many times, so that walking it never ends | Sender | Protected | Scans verify key ranges and levels. Removing stops at a block released twice, copying at more nodes than the image can hold, exporting at a file or directory met twice | `TestReferenceBomb`, `TestExportHostile` |

## 4. Crashes and failures

| ID | Threat | Who | Status | Protection and limits | Tests |
|---|---|---|---|---|---|
| D1 | The process is killed at any moment | Accident | Protected | Copy-on-write; a commit switches the superblock | `TestKillTransactions`, `TestKillConcurrentFiles` |
| D2 | Power failure at any moment | Accident | Partial | Commit order with two `Sync` calls. Relies on the OS and the disk honoring `Sync`. Tested by simulation and in virtual machines (section 6), including failures during recovery, creation, backup and password changes | `TestCrash`, `TestCrashHistories`, `TestCrashNewImage` |
| D3 | A crash before `Sync`, reopening, then a power failure | Accident | Protected | Opening for writing calls `Sync` first | `TestReopenBeforeSync` |
| D4 | A half-written file becomes visible | Accident | Protected | `WriteFile` and `Replace` swap the content in one step. `Create` and `O_TRUNC` empty the file at once, as in package `os` | `TestReplace` |
| D5 | A crash while creating an image or a backup leaves a file that looks good | Accident | Protected | The header is written last. `BackupTo` writes a stream, so the application must check its error | `TestKillCreate`, `TestKillBackup` |
| D6 | The host disk returns errors or is full | Accident | Protected | The last commit stays intact, further writes are refused until reopening. Opening for writing has to write, so on a completely full disk it may fail until space is freed (seen on btrfs); opening read-only works | `TestWriteErrors`, `TestDiskErrors`, `TestHeaderWriteError`, `TestCreateErrors` |
| D7 | The image is full | Accident | Protected | A reserve is kept so that files can still be deleted | `TestModel`, `TestBigUpdate`, `FuzzOperations` |
| D8 | Bad sectors or damage in metadata, a superblock or the header | Accident | Protected | Two copies of each. Both must be lost to lose data | `TestLoseCopies`, `TestUnreadableSectors`, `TestTornHeader`, `TestCheckFinds` |
| D9 | Bad sectors or damage in file data | Accident | Partial | Detected, costs only the affected file, cannot be repaired. Keep backups | `TestDamageStaysLocal` |
| D10 | The image file is cut short or has something appended | Accident | Protected | A short image does not open, extra bytes are ignored | `TestImageFileSizeChanged` |
| D11 | A later version of the library, or another program, cannot read the image | Accident | Protected | The format is documented. A separate reader written from the document opens images made by the library, and a stored image must stay readable | `TestIndependentReader`, `TestGoldenImage` |
| D12 | `Sync` fails, the image is reopened, then the power fails | Accident | Protected | After a failed `Sync` the OS may keep data in the cache and never write it. Opening for writing writes the superblock and the header again | `TestReopenAfterFailedSync`, `TestCrashHistories` |

## 5. Usage

| ID | Threat | Status | Protection and limits | Tests |
|---|---|---|---|---|
| U1 | Two processes open one image for writing | Partial | An OS lock. It may not work on network file systems, and does not exist on some platforms | `TestLockBetweenProcesses`, `TestFileStorage`, `TestCloseUnlocksSharedFile` |
| U2 | Data races between goroutines | Protected | One lock for the whole image | `TestConcurrent` (with `-race`) |
| U3 | Copying the file of an open image | Partial | The copy is damaged. `Backup` takes a good one, but nothing stops other tools, including cloud sync | `TestBackupAndGeneration` |
| U4 | Using the `Volume` inside `Update` | Partial | An error if done by the goroutine of the transaction. A deadlock if the transaction waits for another goroutine that does it | `TestInsideUpdate`, `TestNoFalseInUpdate` |
| U5 | Ignoring the error from `Close` | Accepted | The error is the only sign that data was not saved | `TestCommitModes` |
| U6 | Losing all passwords, or both header copies | Accepted | There is no back door. Add a recovery key and keep `ExportHeader` in a safe place | `TestKeys` |

## 6. Tests in virtual machines

`vdrv/testdata/vm` runs the library on a real Linux kernel in QEMU. `go test` does not run it. Results of one `run.sh full`, December 2026, Linux 6.12:

| Test | File systems | Result |
|---|---|---|
| Power failure at any moment, writes that were not flushed are lost or torn (D2) | ext4 in three journal modes, XFS, btrfs | 1440 disks checked, nothing lost |
| The same without backups | FAT32 | 288 disks checked, nothing lost |
| `fsync` fails, the image is reopened, then the power fails (D12) | ext4 in two journal modes, XFS | 615 failures, the disk always held what the program saw |
| The disk is full (D6) | ext4, XFS, btrfs | 137 errors, data intact. On btrfs there was almost never any space left, so work on a nearly full btrfs is hardly tested |

The tests catch a commit without either of its two `Sync` calls. A version of the library from before the fix for D12 lost a visible transaction on XFS.

Windows 10 22H2 on NTFS was tested in the same month, also in QEMU. The test suite passes, except for two tests that are skipped there. In a longer run of the tests that kill the process, 454 transactions and 850 password changes survived 40 kills each. The suite also passes under Wine 10. The virtual machine was killed 9 times while three programs wrote to their images: all 27 checks found every promised transaction, though at the first kill nothing had been written yet. One kill came after half an hour of writing, with 25 000 transactions in every image. The same test with a `Sync` that does nothing lost data every time. Killing the machine loses what Windows had not yet written, but not what the disk itself had cached. `vdrv/testdata/vm/windows.sh` repeats these tests.

## Not verified

- A real power failure on real hardware, including disks that do not honor a flush.
- Running the tests on macOS: there the code is only built.
- An independent review of the cryptography.
