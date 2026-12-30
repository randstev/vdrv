package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/randstev/vdrv/vdrv"
)

type extent struct{ log, phys, size uint64 }

// extents asks the file system where the file is on the disk.
func extents(path string) []extent {
	f, err := os.Open(path)
	die("open", err)
	defer f.Close()
	const max = 200
	b := make([]uint64, 4+max*7)
	b[1] = 1 << 62
	*(*uint32)(unsafe.Pointer(&b[2])) = 1 // sync first
	*(*uint32)(unsafe.Pointer(&b[3])) = max
	_, _, e := unix.Syscall(unix.SYS_IOCTL, f.Fd(), 0xC020660B, uintptr(unsafe.Pointer(&b[0])))
	if e != 0 {
		die("fiemap", e)
	}
	n := *(*uint32)(unsafe.Add(unsafe.Pointer(&b[2]), 4))
	var out []extent
	for i := range int(n) {
		x := b[4+i*7:]
		out = append(out, extent{x[0], x[1], x[2]})
	}
	return out
}

func dmsetup(table string, args ...string) {
	c := exec.Command("/bin/dmsetup", args...)
	c.Stdin = strings.NewReader(table)
	out, err := c.CombinedOutput()
	if err != nil {
		die(fmt.Sprint("dmsetup ", args, " ", string(out)), err)
	}
}

func setTable(table string) {
	dmsetup(table, "load", "fl", "--noudevsync")
	dmsetup("", "suspend", "--nolockfs", "--noflush", "fl")
	dmsetup("", "resume", "--noudevsync", "fl")
}

// failing makes a table where writes to a range of the file fail.
func failing(xs []extent, sectors, from, to uint64) string {
	var parts []extent
	for _, x := range xs {
		a, b := max(x.log, from), min(x.log+x.size, to)
		if a < b {
			parts = append(parts, extent{a, x.phys + a - x.log, b - a})
		}
	}
	slices.SortFunc(parts, func(a, b extent) int { return cmp.Compare(a.phys, b.phys) })
	var out strings.Builder
	pos := uint64(0)
	for _, x := range parts {
		a, n := x.phys/512, x.size/512
		if a > pos {
			fmt.Fprintf(&out, "%d %d linear /dev/vda %d\n", pos, a-pos, pos)
		}
		fmt.Fprintf(&out, "%d %d flakey /dev/vda %d 0 100000 1 error_writes\n", a, n, a)
		pos = a + n
	}
	fmt.Fprintf(&out, "%d %d linear /dev/vda %d\n", pos, sectors-pos, pos)
	return out.String()
}

// flaky lets writes to the image file fail, but not those of the file system.
func flaky() {
	f, err := os.Open("/dev/vda")
	die("disk", err)
	size, _ := f.Seek(0, 2)
	f.Close()
	sectors := uint64(size / 512)
	good := fmt.Sprintf("0 %d linear /dev/vda 0\n", sectors)
	os.MkdirAll("/dev/mapper", 0o755)
	dmsetup(good, "create", "fl", "--noudevsync", "--noudevrules")
	dmsetup("", "mknodes", "fl")
	die("mount", mount("/dev/mapper/fl"))
	o := *opts
	o.Fill = vdrv.FillZero
	v, err := vdrv.Create(image, 32<<20, raw, &o)
	die("create", err)
	_, err = v.AddKey(pw(0))
	die("key", err)
	die("close", v.Close())
	unix.Sync()
	xs := extents(image)
	all := failing(xs, sectors, 0, 1<<62)
	// Only the first header copy, both superblocks, or their second copies.
	tables := []string{all, failing(xs, sectors, 0, 3*4096), failing(xs, sectors, 256*4096, 259*4096),
		failing(xs, sectors, 4096, 3*4096), failing(xs, sectors, 0, 259*4096)}

	secs, _ := strconv.Atoi(arg["vm.secs"])
	r := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 1))
	var seq, pass int64
	failures, wrong, refused := 0, 0, 0
	open := func() *vdrv.Volume {
		v, err := vdrv.Open(image, raw, opts)
		die("open", err)
		s, _, err := verify(v)
		if err != nil || s < seq || s > seq+1 {
			fmt.Printf("\nRESULT flaky BAD reopened at %d, promised %d: %v\n", s, seq, err)
			off()
		}
		seq = s
		return v
	}
	one := func(v *vdrv.Volume) error {
		if r.IntN(4) == 0 {
			err := v.ChangePassword(pw(pass), pw(pass+1))
			if err == nil {
				pass++
			}
			return err
		}
		err := v.Update(func(tx *vdrv.Tx) error { return step(seq+1, model0(nil, tx), tx) })
		if err == nil {
			seq++
		}
		return err
	}
	truth := func(when string) {
		// What a machine would find after losing its memory: O_DIRECT reads the disk.
		d, err := os.OpenFile(image, os.O_RDONLY|unix.O_DIRECT, 0)
		die("direct", err)
		defer d.Close()
		b := make([]byte, 32<<20+4096)
		k := 4096 - int(uintptr(unsafe.Pointer(&b[0]))%4096)
		b = b[k%4096 : k%4096+32<<20]
		_, err = io.ReadFull(d, b)
		die("direct", err)
		v, err := vdrv.OpenStorage(vdrv.NewMemStorage(b), raw, opts)
		var s int64
		if err == nil {
			s, _, err = verify(v)
		}
		fits := false
		if err == nil {
			fits = second(vdrv.OpenStorage(vdrv.NewMemStorage(b), pw(pass), opts)) == nil
			if !fits {
				err = fmt.Errorf("password %d does not fit", pass)
			}
		}
		if err != nil || s != seq {
			wrong++
			fmt.Printf("\nBADDISK %s: the disk is at %d, the program saw %d: %v\n", when, s, seq, err)
		}
	}
	for stop := time.Now().Add(time.Duration(secs) * time.Second); time.Now().Before(stop); {
		v := open()
		for range r.IntN(4) {
			die("work", one(v))
		}
		kind := r.IntN(len(tables))
		setTable(tables[kind])
		// Sometimes the error comes only at a later Sync of the same commit.
		if r.IntN(2) == 0 {
			healed := make(chan bool)
			go func(d time.Duration) { time.Sleep(d); setTable(good); close(healed) }(time.Duration(r.IntN(3000)) * time.Microsecond)
			var err error
			for range 30 {
				if err = one(v); err != nil {
					break
				}
			}
			<-healed
			if err != nil {
				failures++
			}
		} else {
			err := one(v)
			setTable(good)
			if err == nil && kind != 0 {
				v.Close()
				continue // a header or superblock that this operation does not write
			}
			if err == nil {
				fmt.Println("\nRESULT flaky BAD a commit succeeded on a failing disk")
				off()
			}
			failures++
			if !errors.Is(one(v), vdrv.ErrFailed) {
				fmt.Println("\nRESULT flaky BAD writing continues after an error")
				off()
			}
			refused++
		}
		v.Close()
		v = open() // from the cache
		for p := pass; p <= pass+1; p++ {
			if k, err := vdrv.OpenStorage(readOnly(image), pw(p), &vdrv.Options{ReadOnly: true, KDF: opts.KDF}); err == nil {
				pass = p
				k.Close()
				break
			}
		}
		truth("after reopening")
		for range r.IntN(3) {
			die("work", one(v))
		}
		truth("after more work")
		die("close", v.Close())
	}
	kind := "OK"
	if wrong > 0 {
		kind = "BAD"
	}
	fmt.Printf("\nRESULT flaky %s failures=%d refused=%d wrong=%d seq=%d pw=%d\n", kind, failures, refused, wrong, seq, pass)
}

func second[T any](_ T, err error) error { return err }

// readOnly reads the image through the cache without its lock.
func readOnly(path string) vdrv.Storage {
	b, err := os.ReadFile(path)
	die("read", err)
	return vdrv.NewMemStorage(b)
}

func full() {
	die("mount", mount("/dev/vda"))
	v, err := vdrv.Create(image, imgSize, raw, opts)
	die("create", err)
	die("close", v.Close())
	r := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 1))
	var seq int64
	hits, refusedOpen, readOnlyOK := 0, 0, 0
	secs, _ := strconv.Atoi(arg["vm.secs"])
	filler := "/mnt/filler"
	for stop := time.Now().Add(time.Duration(secs) * time.Second); time.Now().Before(stop); {
		v, err := vdrv.Open(image, raw, opts)
		die("open", err)
		s, _, err := verify(v)
		if err != nil || s < seq || s > seq+1 {
			fmt.Printf("\nRESULT full BAD at %d, promised %d: %v\n", s, seq, err)
			off()
		}
		seq = s
		var st unix.Statfs_t
		die("statfs", unix.Statfs("/mnt", &st))
		free := int64(st.Bfree) * int64(st.Bsize)
		// Fill the disk almost or completely.
		f, err := os.Create(filler)
		die("filler", err)
		left := max(0, free-int64(r.IntN(2))*int64(4<<20+r.IntN(20<<20)))
		if err := unix.Fallocate(int(f.Fd()), 0, 0, max(left, 4096)); err != nil {
			buf := make([]byte, 1<<20)
			for range left >> 20 {
				if _, err := f.Write(buf); err != nil {
					break
				}
			}
			f.Sync()
		}
		f.Close()
		for range 300 {
			err = v.Update(func(tx *vdrv.Tx) error { return step(seq+1, model0(nil, tx), tx) })
			if err != nil {
				break
			}
			seq++
		}
		if err != nil {
			hits++
			if !errors.Is(err, syscall.ENOSPC) && !errors.Is(err, syscall.EIO) {
				fmt.Printf("\nRESULT full BAD unexpected error %v\n", err)
				off()
			}
			if err := v.Mkdir("x", 0); !errors.Is(err, vdrv.ErrFailed) {
				fmt.Printf("\nRESULT full BAD continues: %v\n", err)
				off()
			}
		}
		// A backup that does not fit leaves nothing behind.
		if err := v.Backup("/mnt/bk"); err != nil {
			if _, e := os.Stat("/mnt/bk"); e == nil {
				fmt.Println("\nRESULT full BAD a failed backup was left")
				off()
			}
		}
		os.Remove("/mnt/bk")
		v.Close()
		// The disk is still full.
		if v, err := vdrv.Open(image, raw, opts); err != nil {
			refusedOpen++
			v, err := vdrv.Open(image, raw, &vdrv.Options{ReadOnly: true, KDF: opts.KDF})
			if err == nil {
				_, _, err = verify(v)
				v.Close()
			}
			if err != nil {
				fmt.Printf("\nRESULT full BAD read-only on a full disk: %v\n", err)
				off()
			}
			readOnlyOK++
		} else {
			s, _, err := verify(v)
			if err != nil || s < seq || s > seq+1 {
				fmt.Printf("\nRESULT full BAD on a full disk at %d, promised %d: %v\n", s, seq, err)
				off()
			}
			seq = s
			v.Close()
		}
		os.Remove(filler)
		// A new sparse image, otherwise it stops growing.
		v, err = vdrv.Open(image, raw, opts)
		die("open", err)
		c, err := vdrv.Create("/mnt/copy", imgSize, raw, opts)
		die("create", err)
		die("copy", v.CopyTo(c))
		die("close", c.Close())
		v.Close()
		die("rename", os.Rename("/mnt/copy", image))
		unix.Sync()
	}
	fmt.Printf("\nRESULT full OK errors=%d refused to open=%d, read-only then=%d seq=%d\n", hits, refusedOpen, readOnlyOK, seq)
}
