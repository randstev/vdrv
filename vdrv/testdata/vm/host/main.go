// Command host runs the virtual machine and checks what is left on its disk.
//
//	host FS[:MOUNTOPTIONS] SEED SECS POINTS GENS
//
// It records every write of the machine, then builds disks as a power failure
// could have left them and lets the machine check them. A disk that passed is
// where the next of GENS generations starts. With MODE=flaky or MODE=full it
// runs that mode of the guest for SECS seconds instead. VMDIR is the directory
// made by build.sh.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	diskSize = 400 << 20
	fsSize   = diskSize - 1<<20
	ackPos   = diskSize - 64<<10
	batch    = 8
)

var (
	vm  = os.Getenv("VMDIR")
	dir string
	r   *rand.Rand
	fsn string
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func sh(name string, args ...string) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		panic(fmt.Sprintf("%s %v: %v\n%s", name, args, err, out))
	}
}

func fsType() (string, string) {
	t, opt, _ := strings.Cut(fsn, ":")
	return t, strings.ReplaceAll(opt, ",", ";")
}

func mkfs(path string) {
	f, err := os.Create(path)
	must(err)
	must(f.Truncate(diskSize))
	f.Close()
	t, _ := fsType()
	switch t {
	case "ext4":
		sh("mkfs.ext4", "-q", "-F", "-b", "4096", "-E", "lazy_itable_init=0,lazy_journal_init=0,nodiscard", path, fmt.Sprint(fsSize>>10, "k"))
	case "xfs":
		sh("mkfs.xfs", "-q", "-K", "-f", "-s", "size=4096", "-d", fmt.Sprint("size=", fsSize), path)
	case "btrfs":
		sh("mkfs.btrfs", "-q", "-K", "-f", "-b", fmt.Sprint(fsSize), path)
	case "vfat":
		sh("mkfs.vfat", "-F", "32", "-S", "4096", path, strconv.Itoa(fsSize>>10))
	}
}

// qemu runs the machine until it switches itself off and returns its output.
// If log is not empty, all writes to the first disk are recorded there.
func qemu(mode, extra string, disks []string, log string) string {
	t, opt := fsType()
	args := []string{"-enable-kvm", "-cpu", "host", "-m", "900", "-smp", "2", "-nographic", "-nodefaults", "-no-reboot", "-serial", "stdio",
		"-kernel", vm + "/vmlinuz", "-initrd", vm + "/initrd",
		"-append", fmt.Sprintf("console=ttyS0 quiet panic=-1 vm.mode=%s vm.fs=%s vm.opt=%s %s", mode, t, opt, extra)}
	for i, d := range disks {
		args = append(args, "-blockdev", fmt.Sprintf("driver=raw,node-name=d%d,file.driver=file,file.filename=%s,discard=ignore", i, d))
		node := fmt.Sprint("d", i)
		if log != "" {
			args = append(args, "-blockdev", "driver=raw,node-name=l,file.driver=file,file.filename="+log,
				"-blockdev", "driver=blklogwrites,node-name=w,file=d0,log=l,log-sector-size=512")
			node = "w"
		}
		args = append(args, "-device", fmt.Sprintf("virtio-blk-pci,drive=%s,write-cache=on,request-merging=off,discard=off,write-zeroes=off,logical_block_size=%d,physical_block_size=4096", node, sector()))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	p, err := c.StdoutPipe()
	must(err)
	c.Stderr = os.Stderr
	must(c.Start())
	var all strings.Builder
	s := bufio.NewScanner(p)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		all.WriteString(s.Text() + "\n")
	}
	c.Wait()
	if ctx.Err() != nil {
		all.WriteString("\nTIMEOUT\n")
	}
	return all.String()
}

func sector() int {
	if t, _ := fsType(); t == "vfat" || t == "xfs" {
		return 4096
	}
	return 512
}

type entry struct {
	off   int64
	size  int64
	pos   int64 // position of the data in the log
	flush bool
}

func readLog(path string) (*os.File, []entry) {
	f, err := os.Open(path)
	must(err)
	st, _ := f.Stat()
	h := make([]byte, 512)
	f.ReadAt(h, 0)
	le := binary.LittleEndian
	ss := int64(le.Uint32(h[24:]))
	if le.Uint64(h) != 0x6a736677736872 || ss != 512 {
		panic("not a write log")
	}
	var out []entry
	for p := ss; p+ss <= st.Size(); {
		if _, err := f.ReadAt(h[:32], p); err != nil {
			break
		}
		sec, n, flags := int64(le.Uint64(h)), int64(le.Uint64(h[8:])), le.Uint64(h[16:])
		if n == 0 && flags == 0 || flags > 15 || (sec+n)*ss > diskSize {
			break
		}
		out = append(out, entry{sec * ss, n * ss, p + ss, flags&1 != 0})
		p += ss + n*ss
	}
	return f, out
}

func apply(log *os.File, disk *os.File, e entry, torn bool) {
	b := make([]byte, e.size)
	_, err := log.ReadAt(b, e.pos)
	must(err)
	if !torn {
		_, err = disk.WriteAt(b, e.off)
		must(err)
		return
	}
	for o := int64(0); o < e.size; o += 4096 {
		if r.IntN(2) == 0 {
			_, err = disk.WriteAt(b[o:min(o+4096, e.size)], e.off+o)
			must(err)
		}
	}
}

var result = regexp.MustCompile(`(?m)^RESULT (vd.) (.*)$`)

func main() {
	fsn = os.Args[1]
	seed, _ := strconv.Atoi(os.Args[2])
	secs, _ := strconv.Atoi(os.Args[3])
	points, _ := strconv.Atoi(os.Args[4])
	gens, _ := strconv.Atoi(os.Args[5])
	r = rand.New(rand.NewPCG(uint64(seed), 1))
	var err error
	dir, err = os.MkdirTemp("/dev/shm", "vdrvvm")
	must(err)
	defer os.RemoveAll(dir)
	base, disk, log, durable := dir+"/base", dir+"/disk", dir+"/log", dir+"/durable"
	mkfs(base)
	extra := fmt.Sprintf("vm.secs=%d", secs)
	if strings.HasPrefix(fsn, "vfat") {
		extra += " vm.backup=0"
	}
	if mode := os.Getenv("MODE"); mode != "" {
		out := qemu(mode, extra, []string{base}, "")
		if m := regexp.MustCompile(`(?m)^(RESULT|BADDISK|FATAL).*$`).FindAllString(out, 6); len(m) > 0 && !strings.Contains(out, "FATAL") {
			fmt.Println(fsn, strings.Join(m, "\n   "))
		} else {
			fmt.Println(fsn, "failed:\n"+out)
			os.RemoveAll(dir)
			os.Exit(1)
		}
		return
	}
	counts := map[string]int{}
	for gen := range gens {
		sh("cp", "--sparse=always", base, disk)
		os.Remove(log)
		f, err := os.Create(log)
		must(err)
		must(f.Truncate(16 << 30)) // sparse
		f.Close()
		out := qemu("work", extra, []string{disk}, log)
		if strings.Contains(out, "FATAL") || strings.Contains(out, "TIMEOUT") || !strings.Contains(out, "END") {
			fmt.Println(fsn, "gen", gen, "work failed:\n"+out)
			os.RemoveAll(dir)
			os.Exit(1)
		}
		end := regexp.MustCompile(`END.*`).FindString(out)
		lf, es := readLog(log)
		flushes := []int{}
		first := 0 // before the first promise the image is being created
		for i, e := range es {
			if e.flush {
				flushes = append(flushes, i)
			}
			if e.off == ackPos && first == 0 {
				first = i
			}
		}
		fmt.Printf("%s gen %d: %d log entries, %d flushes, first promise at %d, %s\n", fsn, gen, len(es), len(flushes), first, end)
		var ps []int
		for range points {
			switch r.IntN(8) {
			case 0:
				ps = append(ps, r.IntN(first+1)) // creation or recovery
			case 1, 2, 3, 4:
				ps = append(ps, flushes[r.IntN(len(flushes))])
			default:
				ps = append(ps, r.IntN(len(es)+1))
			}
		}
		ps[0] = len(es)
		// sorted, so that the durable state is built once
		for i := range ps {
			for j := i; j > 0 && ps[j] < ps[j-1]; j-- {
				ps[j], ps[j-1] = ps[j-1], ps[j]
			}
		}
		sh("cp", "--sparse=always", base, durable)
		df, err := os.OpenFile(durable, os.O_RDWR, 0)
		must(err)
		done, next := 0, 0
		lastAck := -1
		var survivor string
		for start := 0; start < len(ps); start += batch {
			var disks, desc []string
			for i, p := range ps[start:min(start+batch, len(ps))] {
				f := done
				for next = f; next < p; next++ {
					if es[next].flush {
						f = next + 1
					}
				}
				for ; done < f; done++ {
					if e := es[done]; e.size > 0 {
						apply(lf, df, e, false)
						if e.off == ackPos {
							lastAck = done
						}
					}
				}
				name := fmt.Sprintf("%s/v%d", dir, i)
				sh("cp", "--sparse=always", durable, name)
				vf, err := os.OpenFile(name, os.O_RDWR, 0)
				must(err)
				mode, ack := r.IntN(5), lastAck
				lose := done + r.IntN(max(1, p-done))
				for k := done; k < p; k++ {
					e := es[k]
					if e.size == 0 {
						continue
					}
					if e.off == ackPos {
						ack = k
						continue
					}
					switch mode {
					case 0: // everything pending is lost
					case 1:
						apply(lf, vf, e, false)
					case 2:
						if r.IntN(2) == 0 {
							apply(lf, vf, e, false)
						}
					case 3:
						apply(lf, vf, e, r.IntN(2) == 0)
					case 4:
						if k != lose {
							apply(lf, vf, e, false)
						}
					}
				}
				if ack >= 0 {
					apply(lf, vf, es[ack], false)
				}
				vf.Close()
				disks = append(disks, name)
				desc = append(desc, fmt.Sprintf("point %d, durable to %d, mode %d", p, done, mode))
			}
			out := qemu("check", "", disks, "")
			res := result.FindAllStringSubmatch(out, -1)
			if len(res) != len(disks) {
				fmt.Println(fsn, "gen", gen, "check failed:", desc, "\n"+out)
				os.RemoveAll(dir)
				os.Exit(1)
			}
			for i, m := range res {
				kind, _, _ := strings.Cut(m[2], " ")
				if strings.Contains(m[2], "not created") {
					kind = "OK(not created)"
				}
				counts[kind]++
				if kind == "BAD" || kind == "MOUNT" {
					fmt.Printf("%s gen %d, %s: %s\n", fsn, gen, desc[i], m[2])
				} else if kind == "OK" && r.IntN(3) == 0 {
					survivor = dir + "/next"
					os.Rename(disks[i], survivor)
				}
			}
			for _, d := range disks {
				os.Remove(d)
			}
		}
		df.Close()
		lf.Close()
		if survivor == "" {
			break
		}
		// The next generation continues from a disk that already survived a crash.
		must(os.Rename(survivor, base))
	}
	fmt.Println(fsn, "seed", seed, "result:", counts)
	if counts["BAD"] > 0 {
		os.RemoveAll(dir)
		os.Exit(1)
	}
}
