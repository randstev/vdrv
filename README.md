# vdrv

An encrypted file system in a single image file. A pure Go library: no cgo and no mounting into the OS.

```go
import "github.com/randstev/vdrv/vdrv"

v, err := vdrv.OpenOrCreate("data.img", 1<<30, vdrv.Password("password"), nil)
if err != nil {
	return err
}
defer v.Close()

err = v.Put("notes/today.txt", []byte("hello")) // creates the directory too
data, err := v.ReadFile("notes/today.txt")
err = v.PutJSON("settings.json", settings)
err = v.Append("log.txt", []byte("started\n"))
err = v.Import("/home/user/photos", "photos") // a file or directory of the host
err = v.Export("photos", "/tmp/photos")       // no longer encrypted there

// Several changes as a single unit:
err = v.Update(func(tx *vdrv.Tx) error {
	if err := tx.Put("balance/alice", []byte("90")); err != nil {
		return err
	}
	return tx.Put("balance/bob", []byte("110"))
})
```

- The methods mirror package `os`; for reading, the image implements `io/fs`.
- XChaCha20-Poly1305 for data and metadata, Argon2id for passwords.
- Changing a password does not re-encrypt the data. An image can have up to eight keys.
- If a password has leaked and the image may have been copied, move the files to a new image with `CopyTo`: it gets a new master key.
- For images from someone else, set `Options.MaxSize`.
- After a crash the image is in its last committed state.
- Metadata is stored in two copies and repairs itself. File data is stored in one copy.
- `WriteFile` and `Replace` replace the content of a file atomically.
- Copy an open image only with `Backup`: a plain copy of the file will be damaged.
- By default, data is saved once a file has been closed without an error, so always check the error from `Close`.

The image size is set at creation. Only one process can open an image for writing.

Format and limitations: [docs/format.md](docs/format.md). Threats and how they are tested: [docs/threats.md](docs/threats.md). The format is not frozen yet, and the cryptography has not been independently audited.
