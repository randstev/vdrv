# vdrv

[![Go Reference](https://pkg.go.dev/badge/github.com/randstev/vdrv/vdrv.svg)](https://pkg.go.dev/github.com/randstev/vdrv/vdrv)

An encrypted file system in a single image file, as a pure Go library. Your application reads and writes files through an API like package `os`; on disk there is one file that is unreadable without a key.

> **Status: experimental.** The image format is fixed: later versions will open the images made now. The Go API may still change, and the cryptography has not been independently audited. Keep backups.

## Features

- **Everything is encrypted:** contents, names, sizes and the directory structure, with XChaCha20-Poly1305. Changed or swapped blocks are detected on read.
- **Crash-safe:** after a crash the image is in its last committed state.
- **Transactions:** change several files in one atomic step.
- **Up to eight keys:** passwords (Argon2id), optionally with key files, raw keys and recovery keys. Changing a password does not re-encrypt the data.
- **Standard interfaces:** an image is an `io/fs` file system.
- **Portable:** no cgo, no mounting, no administrator rights.

## Install

```
go get github.com/randstev/vdrv/vdrv
```

Requires Go 1.26 or newer.

## Example

```go
import "github.com/randstev/vdrv/vdrv"

// Opens the image, or creates one of 1 GiB.
v, err := vdrv.OpenOrCreate("data.img", 1<<30, vdrv.Password("a long passphrase"), nil)
if err != nil {
	return err
}
defer v.Close() // for early returns; the last Close is checked below

if err := v.Put("notes/today.txt", []byte("hello")); err != nil { // creates the directory too
	return err
}
data, err := v.ReadFile("notes/today.txt")
if err != nil {
	return err
}
fmt.Println(string(data))

return v.Close() // an error here means that something was not saved
```

Several changes as a single unit:

```go
err = v.Update(func(tx *vdrv.Tx) error {
	if err := tx.Put("balance/alice", []byte("90")); err != nil {
		return err // nothing is saved
	}
	return tx.Put("balance/bob", []byte("110"))
})
```

A recovery key in case the password is lost:

```go
key, text := vdrv.GenerateRecoveryKey()
_, err = v.AddKey(key) // then show text to the user, who keeps it in a safe place
```

Files and directories of the host:

```go
err = v.Import("/home/user/photos", "photos")
err = v.Export("photos", "/tmp/photos") // no longer encrypted there
```

More in the [package documentation](https://pkg.go.dev/github.com/randstev/vdrv/vdrv).

## What it does not protect against

- **Weak passwords.** Anyone with a copy of the image can guess without limit.
- **Rollback.** Replacing the image with an older copy goes unnoticed unless the application keeps `Generation` elsewhere and passes `MinGeneration`.
- **Being recognized.** It is visible that the file is a vdrv image, as are its size and the number of keys. There are no hidden volumes.
- **A compromised computer.** Malicious code can read keys from memory.

If a password has leaked and the image may have been copied, changing the password is not enough: move the files to a new image with `CopyTo`, which gets a new master key.

The [threat matrix](docs/threats.md) lists the known threats, the status of each and the tests for it. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Good to know

- The image size is set at creation, and only one process can open an image for writing.
- By default, data is saved once a file has been closed without an error. Always check the error from `Close`: it may be the only sign that data was not saved.
- `WriteFile`, `Put` and `Replace` replace the content of a file atomically.
- Copy an open image only with `Backup`. A plain copy, including one made by cloud sync, will be damaged.
- Metadata is stored in two copies and repairs itself. File data is stored once: damage is detected but cannot be repaired.
- For images from someone else, set `Options.MaxSize`.

## How it is tested

Simulated power failures, killed processes, fuzzing, and virtual machines that lose power on ext4, XFS, btrfs and FAT32. A separate reader in Python, written only from the [format description](docs/format.md), checks that the document matches the code.

## License

[MIT](LICENSE)
