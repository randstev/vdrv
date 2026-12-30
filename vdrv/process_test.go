package vdrv

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests run separate processes that work with a real image file and are
// killed at random moments. The page cache survives a killed process, so this
// is not a power failure; TestCrash simulates those.
//
// VDRV_KILLS sets the number of kills per test, 12 by default.

const childEnv = "VDRV_CHILD"

// childStarted is the first line a child prints.
const childStarted = "started"

// startWatch collects output and closes started at the first of it.
type startWatch struct {
	buf     bytes.Buffer // not embedded: its ReadFrom would bypass Write
	once    sync.Once
	started chan struct{}
}

func (w *startWatch) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.started) })
	return w.buf.Write(p)
}

func TestMain(m *testing.M) {
	if mode := os.Getenv(childEnv); mode != "" {
		fmt.Println(childStarted)
		if err := children[mode](os.Args[1], os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "child:", err)
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

var children = map[string]func(path string, args []string) error{
	"tx": childTx, "files": childFiles, "keys": childKeys, "backup": childBackup,
	"create": childCreate, "hold": childHold,
	"tx-new": childTxNew, "tx-check": childTxCheck,
}

func kills() int {
	if n, err := strconv.Atoi(os.Getenv("VDRV_KILLS")); err == nil {
		return n
	}
	return 12
}

// runAndKill starts a child, kills it at a random moment of its work, which
// begins when the process is up, and returns the lines it printed. A child that
// fails by itself fails the test.
func runAndKill(t *testing.T, r *rand.Rand, maxDelay time.Duration, mode string, args ...string) []string {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), childEnv+"="+mode)
	out := startWatch{started: make(chan struct{})}
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	must(t, cmd.Start())
	select {
	case <-out.started:
	case <-time.After(time.Minute):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("child %s did not start: %s", mode, stderr.String())
	}
	time.Sleep(time.Duration(r.Int64N(int64(maxDelay))))
	must(t, cmd.Process.Kill())
	_ = cmd.Wait()
	code := cmd.ProcessState.ExitCode()
	if runtime.GOOS == "windows" && code == 1 {
		code = 0 // killed; a child that fails by itself exits with another code
	}
	if cmd.ProcessState.Exited() && code != 0 || stderr.Len() > 0 {
		t.Fatalf("child %s: %v\n%s", mode, cmd.ProcessState, stderr.String())
	}
	// The last line may be cut short.
	s := out.buf.String()
	lines := strings.Fields(s[:strings.LastIndexByte(s, '\n')+1])
	if len(lines) == 0 || lines[0] != childStarted {
		t.Fatalf("child %s printed %q", mode, s)
	}
	return lines[1:]
}

func lastNumber(t *testing.T, lines []string, otherwise int) int {
	t.Helper()
	if len(lines) == 0 {
		return otherwise
	}
	n, err := strconv.Atoi(lines[len(lines)-1])
	must(t, err)
	return n
}

// ---- transactions

const seqFile = "seq"

func readSeq(v *Volume) (int, error) {
	b, err := v.ReadFile(seqFile)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(string(b))
}

// txStep applies transaction n to the model and, if tx is not nil, to the image.
func txStep(n int, model map[string][]byte, tx *Tx) error {
	r := newRand(uint64(n) + 1_000_000)
	data := func() []byte {
		size := r.IntN(3000)
		switch r.IntN(12) {
		case 0:
			size = r.IntN(1500 << 10)
		case 1, 2, 3:
			size = r.IntN(60 << 10)
		}
		b := make([]byte, size)
		rand.NewChaCha8([32]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(r.Uint32())}).Read(b)
		return b
	}
	for range 1 + r.IntN(5) {
		name := fmt.Sprint("f", r.IntN(25))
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
			to := fmt.Sprint("f", r.IntN(25))
			delete(model, name)
			model[to] = old
			if tx != nil {
				err = tx.Rename(name, to)
			}
		case op == 4:
			size := r.IntN(len(old)*2 + 1)
			b := make([]byte, size)
			copy(b, old)
			model[name] = b
			if tx != nil {
				err = tx.Truncate(name, int64(size))
			}
		default:
			p, off := data(), r.IntN(len(old)+1)
			b := make([]byte, max(len(old), off+len(p)))
			copy(b, old)
			copy(b[off:], p)
			model[name] = b
			if tx != nil {
				var f *File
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
	model[seqFile] = []byte(strconv.Itoa(n))
	if tx != nil {
		return tx.WriteFile(seqFile, model[seqFile], 0)
	}
	return nil
}

func childTx(path string, _ []string) error {
	v, err := Open(path, testKey, nil)
	if err != nil {
		return err
	}
	n, err := readSeq(v)
	if err != nil {
		return err
	}
	model := map[string][]byte{}
	list, err := v.ReadDir(".")
	if err != nil {
		return err
	}
	for _, e := range list {
		if model[e.Name()], err = v.ReadFile(e.Name()); err != nil {
			return err
		}
	}
	for {
		n++
		if err := v.Update(func(tx *Tx) error { return txStep(n, model, tx) }); err != nil {
			return err
		}
		fmt.Println(n)
	}
}

// childTxNew and childTxCheck are for testdata/vm/windows.sh, which runs childTx
// and cuts the power. The check gets the last transaction reported as saved.
func childTxNew(path string, _ []string) error {
	v, err := Create(path, 96*mib, testKey, nil)
	if err != nil {
		return err
	}
	return v.Close()
}

func childTxCheck(path string, args []string) error {
	acked, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	v, err := Open(path, testKey, nil)
	if err != nil {
		return err
	}
	defer v.Close()
	if err := v.Check(); err != nil {
		return err
	}
	n, err := readSeq(v)
	if err != nil {
		return err
	}
	if n < acked || n > acked+1 {
		return fmt.Errorf("transaction %d on disk, %d reported as saved", n, acked)
	}
	model := map[string][]byte{}
	for i := range n {
		if err := txStep(i+1, model, nil); err != nil {
			return err
		}
	}
	if err := verify(v, model); err != nil {
		return err
	}
	fmt.Printf("OK: transaction %d on disk, %d reported\n", n, acked)
	return nil
}

func TestKillTransactions(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "disk.img")
	v, err := Create(p, 96*mib, testKey, nil)
	must(t, err)
	must(t, v.Close())
	r := newRand(uint64(time.Now().UnixNano()))
	model, done := map[string][]byte{}, 0
	for range kills() {
		acked := lastNumber(t, runAndKill(t, r, 400*time.Millisecond, "tx", p), done)
		v, err := Open(p, testKey, nil)
		must(t, err)
		n := must2(readSeq(v))
		if n < acked || n > acked+1 && acked > done {
			t.Fatalf("transaction %d on disk, %d reported as saved", n, acked)
		}
		for ; done < n; done++ {
			must(t, txStep(done+1, model, nil))
		}
		must(t, v.Check())
		must(t, verify(v, model))
		must(t, v.Close())
	}
	if done == 0 {
		t.Fatal("no transactions completed")
	}
	t.Logf("%d transactions survived %d kills", done, kills())
}

// ---- independent files written by several goroutines

// stamped returns content that carries its own number and is fully checkable.
func stamped(who, n int) []byte {
	r := newRand(uint64(who)<<32 | uint64(n))
	size := 16 + r.IntN(20_000)
	if r.IntN(6) == 0 {
		size = r.IntN(3 * mib)
	}
	b := make([]byte, max(size, 16))
	rand.NewChaCha8([32]byte{byte(who), byte(n), byte(n >> 8), byte(n >> 16)}).Read(b)
	binary.LittleEndian.PutUint64(b, uint64(n))
	return b
}

func childFiles(path string, _ []string) error {
	v, err := Open(path, testKey, nil)
	if err != nil {
		return err
	}
	errs := make(chan error)
	var out sync.Mutex
	for who := range 4 {
		go func() {
			name := fmt.Sprint("dir/", who)
			n := 0
			if b, err := v.ReadFile(name); err == nil {
				n = int(binary.LittleEndian.Uint64(b))
			}
			for {
				n++
				b := stamped(who, n)
				var err error
				if who%2 == 0 {
					err = v.WriteFile(name, b, 0)
				} else {
					var f *File
					if f, err = v.Replace(name); err == nil {
						for len(b) > 0 && err == nil {
							k := min(len(b), 100_000)
							_, err = f.Write(b[:k])
							b = b[k:]
						}
						err = errors.Join(err, f.Close())
					}
				}
				if err != nil {
					errs <- err
					return
				}
				out.Lock()
				fmt.Printf("%d:%d\n", who, n)
				out.Unlock()
			}
		}()
	}
	return <-errs
}

func TestKillConcurrentFiles(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "disk.img")
	v, err := Create(p, 64*mib, testKey, nil)
	must(t, err)
	must(t, v.Mkdir("dir", 0))
	must(t, v.Close())
	r := newRand(uint64(time.Now().UnixNano()))
	var saved [4]int
	for range kills() {
		for _, l := range runAndKill(t, r, 400*time.Millisecond, "files", p) {
			var who, n int
			must2(fmt.Sscanf(l, "%d:%d", &who, &n))
			saved[who] = n
		}
		v, err := Open(p, testKey, nil)
		must(t, err)
		must(t, v.Check())
		for who := range saved {
			b, err := v.ReadFile(fmt.Sprint("dir/", who))
			if errors.Is(err, fs.ErrNotExist) && saved[who] == 0 {
				continue
			}
			must(t, err)
			n := int(binary.LittleEndian.Uint64(b))
			if n < saved[who] || !bytes.Equal(b, stamped(who, n)) {
				t.Fatalf("file %d: version %d is damaged or older than %d", who, n, saved[who])
			}
			saved[who] = n
		}
		must(t, v.Close())
	}
	t.Logf("versions on disk: %v", saved)
}

// ---- password changes

func childKeys(path string, args []string) error {
	n, _ := strconv.Atoi(args[0])
	opt := &Options{KDF: fastKDF}
	v, err := Open(path, Password(fmt.Sprint("p", n)), opt)
	if err != nil {
		return err
	}
	for ; ; n++ {
		if err := v.ChangePassword(Password(fmt.Sprint("p", n)), Password(fmt.Sprint("p", n+1))); err != nil {
			return err
		}
		fmt.Println(n + 1)
	}
}

func TestKillPasswordChange(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "disk.img")
	opt := &Options{KDF: fastKDF}
	v, err := Create(p, 4*mib, Password("p0"), opt)
	must(t, err)
	must(t, v.WriteFile("f", []byte("data"), 0))
	must(t, v.Close())
	r := newRand(uint64(time.Now().UnixNano()))
	cur := 0
	for range kills() {
		acked := lastNumber(t, runAndKill(t, r, 200*time.Millisecond, "keys", p, strconv.Itoa(cur)), cur)
		var works []int
		for n := max(acked-2, 0); n <= acked+2; n++ {
			v, err := Open(p, Password(fmt.Sprint("p", n)), opt)
			if errors.Is(err, ErrWrongKey) {
				continue
			}
			must(t, err)
			must(t, v.Check())
			works = append(works, n)
			must(t, v.Close())
		}
		if len(works) != 1 || works[0] < acked || works[0] > acked+1 {
			t.Fatalf("password %d was reported as set, but these work: %v", acked, works)
		}
		cur = works[0]
	}
	t.Logf("%d password changes", cur)
}

// ---- backups

func childBackup(path string, args []string) error {
	v, err := Open(path, testKey, nil)
	if err != nil {
		return err
	}
	for {
		if err := os.Remove(args[0]); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := v.Backup(args[0]); err != nil {
			return err
		}
		time.Sleep(30 * time.Millisecond) // let some kills hit a finished backup
	}
}

// An interrupted backup must not look like a good one.
func TestKillBackup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p, b := filepath.Join(dir, "disk.img"), filepath.Join(dir, "backup.img")
	v, err := Create(p, 48*mib, testKey, nil)
	must(t, err)
	want := map[string][]byte{}
	r := newRand(uint64(time.Now().UnixNano()))
	for i := range 12 {
		name := fmt.Sprint(i)
		want[name] = pattern(r, 2*mib)
		must(t, v.WriteFile(name, want[name], 0))
	}
	must(t, v.Close())
	complete := 0
	for range kills() {
		runAndKill(t, r, 300*time.Millisecond, "backup", p, b)
		v, err := Open(b, testKey, nil)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNotImage) {
			continue
		}
		if err == nil {
			err = errors.Join(v.Check(), verify(v, want), v.Close())
		}
		if err != nil {
			t.Fatalf("a partial backup opens as a good image: %v", err)
		}
		complete++
	}
	t.Logf("%d of %d kills left a complete backup", complete, kills())
}

// ---- creation

func childCreate(path string, args []string) error {
	fill, _ := strconv.Atoi(args[0])
	v, err := Create(path, 32*mib, testKey, &Options{Fill: FillMode(fill)})
	if err != nil {
		return err
	}
	if err := v.WriteFile("f", []byte("data"), 0); err != nil {
		return err
	}
	fmt.Println(1)
	time.Sleep(time.Minute) // until killed
	return nil
}

// A partly created image either does not open or is a good empty image.
func TestKillCreate(t *testing.T) {
	t.Parallel()
	r := newRand(uint64(time.Now().UnixNano()))
	opened := 0
	for i := range kills() * 2 {
		p := filepath.Join(t.TempDir(), "disk.img")
		acked := lastNumber(t, runAndKill(t, r, 150*time.Millisecond, "create", p, strconv.Itoa(i%3)), 0)
		v, err := Open(p, testKey, nil)
		if err != nil {
			if acked == 1 {
				t.Fatal("a created image does not open:", err)
			}
			if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrNotImage) {
				t.Fatal("unexpected error for a partly created image:", err)
			}
			_ = os.Remove(p)
			continue
		}
		opened++
		must(t, v.Check())
		if _, err := v.ReadFile("f"); err != nil && (acked == 1 || !errors.Is(err, fs.ErrNotExist)) {
			t.Fatal(err)
		}
		must(t, v.Close())
		_ = os.Remove(p)
	}
	t.Logf("%d of %d images were usable", opened, kills()*2)
}

// ---- locking between processes

func childHold(path string, _ []string) error {
	v, err := Open(path, testKey, nil)
	if err != nil {
		return err
	}
	if err := v.WriteFile("f", nil, 0); err != nil {
		return err
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return v.Close()
}

func TestLockBetweenProcesses(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "disk.img")
	v, err := Create(p, 4*mib, testKey, nil)
	must(t, err)
	must(t, v.Close())
	cmd := exec.Command(os.Args[0], p)
	cmd.Env = append(os.Environ(), childEnv+"=hold")
	in, err := cmd.StdinPipe()
	must(t, err)
	defer in.Close()
	out, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	lines := bufio.NewReader(out)
	must2(lines.ReadString('\n')) // started
	must2(lines.ReadString('\n')) // ready
	for _, opt := range []*Options{nil, {ReadOnly: true}} {
		_, err = Open(p, testKey, opt)
		wantErr(t, err, ErrLocked)
	}
	must(t, cmd.Process.Kill())
	_ = cmd.Wait()
	v, err = Open(p, testKey, nil) // the OS releases the lock of a dead process
	must(t, err)
	must(t, v.Close())
}
