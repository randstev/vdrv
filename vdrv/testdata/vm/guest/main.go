// Command guest is the only process of the virtual machine: it is the init of
// its initramfs. The host selects what it does with vm.mode.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/randstev/vdrv/vdrv"
)

const (
	ackBack  = 64 << 10 // the acknowledgement block is this far from the end of the disk
	fileCap  = 1500 << 10
	imgSize  = 64 << 20
	nameSeq  = "seq"
	nameSolo = "solo"
)

var (
	raw  = vdrv.RawKey(bytes.Repeat([]byte{7}, 32))
	opts = &vdrv.Options{KDF: vdrv.KDFParams{Time: 1, Memory: 8, Threads: 1}}
	arg  = map[string]string{}
)

func pw(n int64) vdrv.Key { return vdrv.Password(fmt.Sprint("password ", n)) }

func die(what string, err error) {
	if err != nil {
		fmt.Printf("\nFATAL %s: %v\n", what, err)
		off()
	}
}

func off() {
	os.Stdout.Sync()
	time.Sleep(50 * time.Millisecond)
	unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	select {}
}

func main() {
	os.MkdirAll("/proc", 0o755)
	os.MkdirAll("/dev", 0o755)
	os.MkdirAll("/mnt", 0o755)
	os.MkdirAll("/tmp", 0o755)
	os.MkdirAll("/sys", 0o755)
	unix.Mount("proc", "/proc", "proc", 0, "")
	unix.Mount("sysfs", "/sys", "sysfs", 0, "")
	unix.Mount("dev", "/dev", "devtmpfs", 0, "")
	unix.Mount("tmp", "/tmp", "tmpfs", 0, "")
	if f, err := os.OpenFile("/dev/console", os.O_RDWR, 0); err == nil {
		os.Stdout, os.Stderr = f, f
	}
	os.Setenv("PATH", "/bin")
	b, _ := os.ReadFile("/proc/cmdline")
	for _, w := range strings.Fields(string(b)) {
		if k, v, ok := strings.Cut(w, "="); ok {
			arg[k] = v
		}
	}
	list, _ := os.ReadFile("/modules/order")
	for _, m := range strings.Fields(string(list)) {
		f, err := os.Open("/modules/" + m)
		die(m, err)
		if err := unix.FinitModule(int(f.Fd()), "", 0); err != nil && err != unix.EEXIST && !strings.Contains(m, "intel") {
			fmt.Println("module", m, err)
		}
		f.Close()
	}
	for range 100 {
		if _, err := os.Stat("/dev/vda"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer func() {
		if p := recover(); p != nil {
			fmt.Printf("\nFATAL panic: %v\n", p)
			off()
		}
	}()
	switch arg["vm.mode"] {
	case "work":
		work()
	case "check":
		devs, _ := filepath.Glob("/dev/vd?")
		for _, d := range devs {
			fmt.Printf("\nRESULT %s %s\n", filepath.Base(d), check(d))
		}
	case "flaky":
		flaky()
	case "full":
		full()
	}
	fmt.Println("\nDONE")
	off()
}

func mount(dev string) error {
	opt := strings.ReplaceAll(arg["vm.opt"], ";", ",")
	return unix.Mount(dev, "/mnt", arg["vm.fs"], 0, opt)
}

// ack is what the program has been promised.
type ack struct{ Magic, Seq, Pw, Solo, Backup int64 }

const ackMagic = 0x41434b31

func aligned() []byte {
	b := make([]byte, 8192)
	off := 4096 - int(uintptr(unsafe.Pointer(&b[0]))%4096)
	return b[off : off+4096]
}

func ackPos(f *os.File) int64 {
	n, err := f.Seek(0, 2)
	die("seek", err)
	return n - ackBack
}

func readAck(dev string) (a ack) {
	f, err := os.OpenFile(dev, os.O_RDONLY|unix.O_DIRECT, 0)
	die("ack", err)
	defer f.Close()
	b := aligned()
	_, err = f.ReadAt(b, ackPos(f))
	die("ack", err)
	binary.Read(bytes.NewReader(b), binary.LittleEndian, &a)
	if a.Magic != ackMagic {
		return ack{Seq: -1, Pw: -1, Solo: -1, Backup: -1}
	}
	return a
}

func rng(n int64) *rand.Rand { return rand.New(rand.NewPCG(uint64(n), 99)) }

// step applies transaction n to the model and, if tx is not nil, to the image.
func step(n int64, model map[string][]byte, tx *vdrv.Tx) error {
	r := rng(n)
	data := func() []byte {
		size := r.IntN(3000)
		switch r.IntN(12) {
		case 0:
			size = r.IntN(fileCap)
		case 1, 2, 3:
			size = r.IntN(60 << 10)
		}
		b := make([]byte, size)
		var seed [32]byte
		binary.LittleEndian.PutUint64(seed[:], uint64(n))
		binary.LittleEndian.PutUint32(seed[8:], r.Uint32())
		rand.NewChaCha8(seed).Read(b)
		return b
	}
	for range 1 + r.IntN(4) {
		name := fmt.Sprint("f", r.IntN(20))
		old, exists := model[name]
		var err error
		switch op := r.IntN(6); {
		case !exists || op < 2:
			b := data()
			model[name] = b
			if tx != nil {
				err = tx.WriteFile(name, b, 0)
			}
		case op == 2:
			delete(model, name)
			if tx != nil {
				err = tx.Remove(name)
			}
		case op == 3:
			to := fmt.Sprint("f", r.IntN(20))
			delete(model, name)
			model[to] = old
			if tx != nil {
				err = tx.Rename(name, to)
			}
		case op == 4:
			b := make([]byte, min(r.IntN(len(old)*2+1), fileCap))
			copy(b, old)
			model[name] = b
			if tx != nil {
				err = tx.Truncate(name, int64(len(b)))
			}
		default:
			p, off := data(), r.IntN(len(old)+1)
			b := make([]byte, max(len(old), off+len(p)))
			copy(b, old)
			copy(b[off:], p)
			model[name] = b
			if tx != nil {
				var f *vdrv.File
				if f, err = tx.OpenFile(name, os.O_RDWR, 0); err == nil {
					_, err = f.WriteAt(p, int64(off))
					err = errors.Join(err, f.Close())
				}
			}
		}
		if err != nil {
			return fmt.Errorf("transaction %d: %w", n, err)
		}
	}
	if tx != nil {
		return tx.WriteFile(nameSeq, []byte(strconv.FormatInt(n, 10)), 0)
	}
	return nil
}

func soloData(n int64) []byte {
	r := rng(n + 1<<40)
	return bytes.Repeat([]byte(fmt.Sprintf("%016d", n)), 1+r.IntN(3000))
}

// verify compares an image with the model of the transaction it says it is at.
func verify(v *vdrv.Volume) (seq, solo int64, err error) {
	if err := v.Check(); err != nil {
		return 0, 0, fmt.Errorf("Check: %w", err)
	}
	b, err := v.ReadFile(nameSeq)
	if err == nil {
		seq, err = strconv.ParseInt(string(b), 10, 64)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return 0, 0, err
	}
	model := map[string][]byte{}
	for n := int64(1); n <= seq; n++ {
		step(n, model, nil)
	}
	list, err := v.ReadDir(".")
	if err != nil {
		return seq, 0, err
	}
	for _, e := range list {
		b, err := v.ReadFile(e.Name())
		if err != nil {
			return seq, 0, err
		}
		switch e.Name() {
		case nameSeq:
		case nameSolo:
			if len(b) < 16 {
				return seq, 0, errors.New("solo is cut")
			}
			solo, _ = strconv.ParseInt(string(b[:16]), 10, 64)
			if !bytes.Equal(b, soloData(solo)) {
				return seq, solo, errors.New("solo is mixed")
			}
		default:
			if want, ok := model[e.Name()]; !ok || !bytes.Equal(b, want) {
				return seq, 0, fmt.Errorf("%s differs at transaction %d", e.Name(), seq)
			}
			delete(model, e.Name())
		}
	}
	if len(model) > 0 {
		return seq, solo, fmt.Errorf("%d files are missing", len(model))
	}
	return seq, solo, nil
}

const image = "/mnt/data.img"

func work() {
	die("mount", mount("/dev/vda"))
	if _, err := os.Stat(image); err != nil {
		v, err := vdrv.Create(image, imgSize, raw, opts)
		die("create", err)
		_, err = v.AddKey(pw(0))
		die("add key", err)
		die("close", v.Close())
	}
	v, err := vdrv.Open(image, raw, opts)
	die("open", err)
	seq, solo, err := verify(v)
	die("verify", err)
	model := map[string][]byte{}
	var a ack
	a.Magic, a.Seq, a.Solo = ackMagic, seq, solo
	for a.Pw = 0; ; a.Pw++ {
		if k, err := vdrv.Open(image, pw(a.Pw), &vdrv.Options{ReadOnly: true}); err == nil {
			k.Close()
			break
		} else if errors.Is(err, vdrv.ErrLocked) {
			die("close", v.Close())
			v = nil
			for a.Pw = 0; ; a.Pw++ {
				if v, err = vdrv.Open(image, pw(a.Pw), opts); err == nil {
					break
				}
				if a.Pw > 100000 {
					die("password", err)
				}
			}
			break
		}
	}
	dev, err := os.OpenFile("/dev/vda", os.O_RDWR|unix.O_DIRECT, 0)
	die("ack", err)
	pos := ackPos(dev)
	confirm := func() {
		b := aligned()
		clear(b)
		var w bytes.Buffer
		binary.Write(&w, binary.LittleEndian, a)
		copy(b, w.Bytes())
		_, err := dev.WriteAt(b, pos)
		die("ack", err)
	}
	unix.Sync()
	confirm() // no backup is promised from here on
	old, _ := filepath.Glob("/mnt/bk*")
	for _, f := range old {
		os.Remove(f)
	}
	fmt.Printf("\nSTART seq=%d pw=%d\n", a.Seq, a.Pw)
	secs, _ := strconv.Atoi(arg["vm.secs"])
	backups := arg["vm.backup"] != "0"
	for stop := time.Now().Add(time.Duration(secs) * time.Second); time.Now().Before(stop); {
		n := a.Seq + 1
		die("update", v.Update(func(tx *vdrv.Tx) error { return step(n, model0(model, tx), tx) }))
		a.Seq = n
		confirm()
		if n%3 == 0 {
			die("solo", v.WriteFile(nameSolo, soloData(a.Solo+1), 0))
			a.Solo++
			confirm()
		}
		if n%25 == 0 {
			die("password", v.ChangePassword(pw(a.Pw), pw(a.Pw+1)))
			a.Pw++
			confirm()
		}
		if n%40 == 0 {
			die("close", v.Close())
			v, err = vdrv.Open(image, raw, opts)
			die("open", err)
		}
		if backups && n%70 == 0 {
			die("backup", v.Backup(fmt.Sprint("/mnt/bk", n)))
			if a.Backup != 0 {
				prev := a.Backup
				a.Backup = n
				confirm()
				os.Remove(fmt.Sprint("/mnt/bk", prev))
			} else {
				a.Backup = n
				confirm()
			}
		}
	}
	fmt.Printf("\nEND seq=%d solo=%d pw=%d\n", a.Seq, a.Solo, a.Pw)
}

// model0 fills the model from the image: transactions depend on sizes of files.
func model0(_ map[string][]byte, tx *vdrv.Tx) map[string][]byte {
	m := map[string][]byte{}
	list, err := tx.ReadDir(".")
	die("list", err)
	for _, e := range list {
		if e.Name() == nameSeq || e.Name() == nameSolo {
			continue
		}
		fi, err := e.Info()
		die("info", err)
		m[e.Name()] = make([]byte, fi.Size())
	}
	return m
}

func check(dev string) string {
	a := readAck(dev)
	if err := mount(dev); err != nil {
		return "MOUNT " + err.Error()
	}
	defer unix.Unmount("/mnt", 0)
	v, err := vdrv.Open(image, raw, opts)
	if err != nil {
		if a.Seq < 0 {
			return fmt.Sprintf("OK not created yet: %v", err)
		}
		return fmt.Sprintf("BAD open after %+v: %v", a, err)
	}
	defer v.Close()
	seq, solo, err := verify(v)
	if err != nil {
		return fmt.Sprintf("BAD after %+v: %v", a, err)
	}
	if seq < a.Seq || seq > a.Seq+1 && a.Seq >= 0 || solo < a.Solo || solo > a.Solo+1 && a.Seq >= 0 {
		return fmt.Sprintf("BAD seq %d, solo %d, promised %+v", seq, solo, a)
	}
	if a.Seq >= 0 {
		die("close", v.Close())
		var fit []int64
		for n := max(0, a.Pw-3); n <= a.Pw+2; n++ {
			if k, err := vdrv.Open(image, pw(n), opts); err == nil {
				fit = append(fit, n)
				k.Close()
			}
		}
		if len(fit) != 1 || fit[0] < a.Pw || fit[0] > a.Pw+1 {
			return fmt.Sprintf("BAD passwords %v fit, promised %d", fit, a.Pw)
		}
	}
	list, _ := filepath.Glob("/mnt/bk*")
	good := 0
	for _, p := range list {
		n, _ := strconv.ParseInt(strings.TrimPrefix(p, "/mnt/bk"), 10, 64)
		b, err := vdrv.Open(p, raw, opts)
		if err != nil {
			if n == a.Backup {
				return fmt.Sprintf("BAD finished backup %s: %v", p, err)
			}
			continue
		}
		s, _, err := verify(b)
		b.Close()
		if err != nil || s != n {
			return fmt.Sprintf("BAD backup %s is at %d: %v", p, s, err)
		}
		good++
	}
	if a.Backup > 0 && good == 0 {
		return fmt.Sprintf("BAD backup %d is lost", a.Backup)
	}
	return fmt.Sprintf("OK seq=%d+%d backups=%d/%d", a.Seq, seq-a.Seq, good, len(list))
}
