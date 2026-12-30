# Tests in a virtual machine

These tests run the library on a real Linux kernel with real file systems and take the disk away from it. `go test` does not run them: this directory is a separate module.

```
vdrv/testdata/vm/run.sh          # about a minute and a half on 4 cores
vdrv/testdata/vm/run.sh full     # longer, before a release
JOBS=2 SEED=7 vdrv/testdata/vm/run.sh
```

No root rights are needed. Every machine takes about 1 GiB of memory, and its disks are in `/dev/shm`; `JOBS` (4 by default) sets how many run at once.

Needed: Debian on x86-64 (the kernel, its modules and `dmsetup` are taken from the running system), access to `/dev/kvm`, and `qemu-system-x86`, `e2fsprogs`, `xfsprogs`, `btrfs-progs`, `dosfstools`, `dmsetup`, `cpio`, `xz-utils`, `zstd`.

## What is tested

**Power failure** (`crash`). QEMU records every write and flush of the machine. The host then builds disks as they could be after a power failure at some point: everything flushed is there, and writes after the last flush are kept, lost, or torn into 4 KiB pieces. The machine mounts each disk and checks the image, the files, the password and the finished backups. Work goes on from a disk that survived, so recovery is interrupted too. File systems: ext4 (also `data=writeback` and `data=journal`), XFS, btrfs, FAT32.

What the program has been promised is written past the file system, to a block near the end of the disk. The library may not lose anything recorded there.

**Failing `fsync`** (`flaky`). Device mapper makes writes to the image file fail, but not those of the file system itself. The program gets an error, reopens the image and works on. The disk is then read around the cache and must hold the state that the program saw. ext4 and XFS only.

**Full disk** (`full`). The file system has little or no space left. Errors must be reported, the last commit must stay intact, and the image must open at least for reading. ext4, XFS and btrfs.

## Windows

`windows.sh` does a smaller set on your own Windows machine in QEMU, in about five minutes:

```
IMAGE=win.qcow2 VARS=OVMF_VARS.fd KEY=id_ed25519 LOGIN=user vdrv/testdata/vm/windows.sh
```

It runs the test suite, then kills the machine `CUTS` times (5 by default) while three programs write to their images, and checks after every boot that all reported transactions are there. The last part repeats this once with a library whose `Sync` does nothing, and must find losses.

The machine needs UEFI, an SSH server with `cmd` as the shell, and an administrator who logs in with the key. `IMAGE` is a qcow2 disk and `VARS` the firmware variables of the machine. Neither is changed: everything is written to temporary files, a few GiB in `TMPDIR`. The machine must be off. It takes 4 GiB of memory and the local port `PORT`, 2222 by default.

Killing the machine loses what Windows had not yet written, but not what the disk itself had cached. Only the Linux tests cover that.

## Reading the result


The script ends with `all passed`, or prints `BAD` or `BADDISK` with the reason and fails. `OK(not created)` means that the power failed before the image was finished. The order of writes depends on timing, so a seed does not repeat a run exactly.

After changing the tests, make sure they still find errors: remove either `Sync` from the commit in `volume.go` and run them. The run as a whole must fail in both cases, but not every series: a missing first `Sync` shows on only some of the disks.

FAT32 is tested without backups, and not for a full disk: there the image file takes its whole size at once.
