package vdrv

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

// world applies the same random operations to an image and to a model.
type world struct {
	r       *rand.Rand
	v       *Volume
	model   map[string][]byte
	maxSize int
	noSpace int
	// An operation that failed with this error must have changed nothing.
	tolerate  error
	tolerated int
	heal      func() // makes errors stop until the end of the step
}

func (w *world) pick(dirs bool) string {
	var c []string
	for p, b := range w.model {
		if (b == nil) == dirs {
			c = append(c, p)
		}
	}
	if dirs {
		c = append(c, ".")
	}
	if len(c) == 0 {
		return ""
	}
	slices.Sort(c)
	return c[w.r.IntN(len(c))]
}

func (w *world) newName() string {
	return path.Join(w.pick(true), fmt.Sprintf("n%d%s", w.r.IntN(40), strings.Repeat("x", w.r.IntN(3)*70)))
}

func (w *world) under(dir string) []string {
	var out []string
	for p := range w.model {
		if p == dir || strings.HasPrefix(p, dir+"/") {
			out = append(out, p)
		}
	}
	return out
}

// size picks sizes around the placement thresholds.
func (w *world) size() int {
	switch w.r.IntN(6) {
	case 0:
		return w.r.IntN(50)
	case 1:
		return maxInline - 2 + w.r.IntN(5)
	case 2:
		return w.r.IntN(3) * blockSize
	case 3:
		return min(maxSmallFile-3+w.r.IntN(6), w.maxSize)
	}
	return w.r.IntN(w.maxSize)
}

func (w *world) step() error {
	ok := func(err error) (bool, error) {
		if errors.Is(err, ErrNoSpace) {
			w.noSpace++
			return false, nil
		}
		if err != nil && w.tolerate != nil && errors.Is(err, w.tolerate) {
			w.tolerated++
			return false, nil
		}
		return err == nil, err
	}
	switch w.r.IntN(14) {
	case 12, 13:
		// Whole replacement: when space runs out, the previous file stays.
		name := w.newName()
		if b, exists := w.model[name]; exists && b == nil {
			return nil
		}
		b := pattern(w.r, w.size())
		if w.r.IntN(2) == 0 {
			if done, err := ok(w.v.WriteFile(name, b, 0)); !done {
				return err
			}
			w.model[name] = b
			return nil
		}
		f, err := w.v.Replace(name)
		if done, err := ok(err); !done {
			return err
		}
		if done, err := ok(second(f.Write(b))); !done || w.r.IntN(4) == 0 {
			return errors.Join(err, f.Discard())
		}
		if done, err := ok(f.Close()); !done {
			return err
		}
		w.model[name] = b
	case 0, 1, 2:
		name := w.newName()
		if b, exists := w.model[name]; exists && b == nil {
			return nil
		}
		f, err := w.v.OpenFile(name, os.O_RDWR|os.O_CREATE, 0)
		if done, err := ok(err); !done {
			return err
		}
		b := slices.Clone(w.model[name])
		if b == nil {
			b = []byte{}
		}
		for range 1 + w.r.IntN(3) {
			off, data := min(w.size(), w.maxSize), pattern(w.r, w.r.IntN(w.maxSize/8+1))
			n, err := f.WriteAt(data, int64(off))
			if n > 0 {
				if len(b) < off+n {
					b = append(b, make([]byte, off+n-len(b))...)
				}
				copy(b[off:], data[:n])
			}
			w.model[name] = b
			if done, err := ok(err); err != nil {
				return err
			} else if !done && w.tolerate != nil && w.v.failed == nil {
				// A part of the range may be written, but nothing outside it.
				w.heal()
				got, err := w.v.ReadFile(name)
				if err != nil {
					return err
				}
				end := min(off+len(data), len(got))
				if len(got) < len(b) || !bytes.Equal(got[:min(off, len(b))], b[:min(off, len(b))]) ||
					end < len(b) && !bytes.Equal(got[end:], b[end:]) {
					return fmt.Errorf("a failed write changed %s outside its range", name)
				}
				if off < end && len(b) < off && len(bytes.Trim(got[len(b):off], "\x00")) > 0 {
					return fmt.Errorf("a failed write left garbage in %s", name)
				}
				w.model[name] = got
				return nil
			}
		}
		_, err = ok(f.Close())
		return err
	case 3, 4:
		name := w.pick(false)
		if name == "" {
			return nil
		}
		n := w.size()
		if done, err := ok(w.v.Truncate(name, int64(n))); !done {
			return err
		}
		b := slices.Clone(w.model[name])
		if n > len(b) {
			b = append(b, make([]byte, n-len(b))...)
		}
		w.model[name] = b[:n:n]
	case 5, 6:
		name := w.newName()
		_, exists := w.model[name]
		done, err := ok(w.v.Mkdir(name, 0))
		if exists {
			if err == nil && done {
				return fmt.Errorf("mkdir over existing %s", name)
			}
			return nil
		}
		if !done {
			return err
		}
		w.model[name] = nil
	case 7, 8:
		if name := w.pick(false); name != "" {
			if done, err := ok(w.v.Remove(name)); !done {
				return err
			}
			delete(w.model, name)
		}
	case 9:
		if name := w.pick(true); name != "." && w.r.IntN(3) == 0 {
			done, err := ok(w.v.RemoveAll(name))
			if err != nil {
				return err
			}
			if !done && w.heal != nil {
				w.heal()
			}
			for _, p := range w.under(name) {
				// After an error a part may be gone.
				if done || errors.Is(second(w.v.Stat(p)), fs.ErrNotExist) {
					delete(w.model, p)
				}
			}
		}
	default:
		from, to := w.pick(w.r.IntN(2) == 0), w.newName()
		if from == "" || from == "." || from == to {
			return nil
		}
		src := w.model[from]
		dst, exists := w.model[to]
		bad := strings.HasPrefix(to, from+"/") || exists && ((src == nil) != (dst == nil) || dst == nil && len(w.under(to)) > 1)
		done, err := ok(w.v.Rename(from, to))
		if bad {
			if done {
				return fmt.Errorf("bad rename %s to %s succeeded", from, to)
			}
			return nil
		}
		if !done {
			return err
		}
		moved := map[string][]byte{}
		for _, p := range w.under(from) {
			moved[to+strings.TrimPrefix(p, from)] = w.model[p]
			delete(w.model, p)
		}
		maps.Copy(w.model, moved)
	}
	return nil
}

func TestModel(t *testing.T) {
	for _, c := range []struct {
		name    string
		size    int64
		maxSize int
		steps   int
		mode    CommitMode
		cache   int
	}{
		{"sync", 32 * mib, 1500 << 10, 400, CommitOnSync, 0},
		{"close", 32 * mib, 1500 << 10, 250, CommitOnClose, 0},
		{"each", 16 * mib, 200 << 10, 250, CommitEachWrite, -1},
		{"full", 4 * mib, 1500 << 10, 700, CommitOnSync, 1 << 18},
		{"names", 8 * mib, 2000, 2500, CommitOnSync, 0},
	} {
		for seed := range uint64(3) {
			t.Run(fmt.Sprintf("%s/%d", c.name, seed), func(t *testing.T) {
				t.Parallel()
				opt := &Options{Commit: c.mode, CacheSize: c.cache}
				v, s := newMem(t, c.size, opt)
				w := &world{r: newRand(seed), v: v, model: map[string][]byte{}, maxSize: c.maxSize}
				for i := range c.steps {
					if err := w.step(); err != nil {
						t.Fatalf("step %d: %v", i, err)
					}
					switch {
					case i%50 == 49:
						w.v = reopen(t, w.v, s, opt)
						must(t, w.v.Check())
						must(t, verify(w.v, w.model))
					case i%17 == 0:
						must(t, w.v.Sync())
					case i%29 == 0:
						// Rollback restores everything as it was.
						before := w.model
						w.model = maps.Clone(before)
						stop := errors.New("stop")
						wantErr(t, w.v.Update(func(tx *Tx) error {
							for p, b := range before {
								if b != nil && w.r.IntN(2) == 0 {
									if err := tx.Remove(p); err != nil {
										return err
									}
								}
							}
							if err := tx.WriteFile("tx", make([]byte, 100_000), 0); err != nil && !errors.Is(err, ErrNoSpace) {
								return err
							}
							return stop
						}), stop)
						w.model = before
						must(t, verify(w.v, w.model))
					}
				}
				if c.name == "full" && w.noSpace == 0 {
					t.Error("image never filled up")
				}
				// After removing everything, all the space comes back.
				for _, e := range must2(w.v.ReadDir(".")) {
					must(t, w.v.RemoveAll(e.Name()))
				}
				must(t, w.v.Sync())
				must(t, w.v.Check())
				if st := must2(w.v.Stats()); st.Used > 12*blockSize {
					t.Errorf("%d blocks used in an empty image", st.Used/blockSize)
				}
			})
		}
	}
}

func second[T any](_ T, err error) error { return err }

func must2[T any](x T, err error) T {
	if err != nil {
		panic(err)
	}
	return x
}

// TestCrash interrupts writing at random points, losing some of the unsynced
// writes and tearing them at sector boundaries.
func TestCrash(t *testing.T) {
	for seed := range uint64(4) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			s := &logStorage{MemStorage: NewMemStorage(nil)}
			v, err := CreateStorage(s, 8*mib, testKey, &Options{Commit: CommitOnSync})
			must(t, err)
			base := s.Bytes()
			s.events = nil
			r := newRand(seed + 100)
			w := &world{r: r, v: v, model: map[string][]byte{}, maxSize: 60_000}
			states := map[uint64]map[string][]byte{v.last.gen: {}}
			ends := map[int]uint64{} // number of events at the end of a commit: generation
			for range 120 {
				must(t, w.step())
				if r.IntN(3) == 0 {
					must(t, v.Sync())
				}
				if _, ok := states[v.last.gen]; !ok {
					states[v.last.gen] = maps.Clone(w.model)
					ends[len(s.events)] = v.last.gen
				}
			}
			if w.noSpace > 0 {
				t.Fatal("image is too small for this test")
			}
			durable, synced, committed := base, 0, uint64(1)
			tried := 0
			for i := range s.events {
				if g, ok := ends[i]; ok {
					committed = g
				}
				// A crash right before Sync is the most dangerous: the order of writes is
				// not guaranteed yet. All such points are tested, others are sampled.
				isSync := s.events[i].data == nil
				pending := s.events[synced:i]
				if isSync {
					synced = i + 1
				} else if r.IntN(len(s.events)/20+1) != 0 {
					continue
				}
				tried++
				img := bytes.Clone(durable)
				for _, e := range pending {
					// The write arrived completely, not at all, or torn at sector boundaries.
					how := r.IntN(3)
					for o := 0; o < len(e.data); o += 512 {
						if how == 0 || how == 1 && r.IntN(2) == 0 {
							copy(img[e.off+int64(o):], e.data[o:min(o+512, len(e.data))])
						}
					}
				}
				if isSync {
					for _, e := range pending {
						copy(durable[e.off:], e.data)
					}
				}
				rv, err := OpenStorage(NewMemStorage(img), testKey, nil)
				if err != nil {
					t.Fatalf("event %d: %v", i, err)
				}
				if g := rv.last.gen; g != committed && g != committed+1 {
					t.Fatalf("event %d: generation %d, committed %d", i, g, committed)
				}
				must(t, rv.Check())
				must(t, verify(rv, states[rv.last.gen]))
				must(t, rv.WriteFile("after", []byte("crash"), 0))
				must(t, rv.Check())
			}
			if tried < 20 {
				t.Fatalf("only %d crash points", tried)
			}
		})
	}
}
