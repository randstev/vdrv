package vdrv

import (
	"encoding/binary"
	"math/bits"
	"slices"
)

const (
	bitmapLeafBlocks = blockSize * 8
	bitmapLeafGroups = bitmapLeafBlocks / largeBlocks
)

type extent struct {
	addr uint64
	n    uint8 // 1 or 16
}

// valid reports whether the allocator could have handed out this extent.
func (e extent) valid(blocks uint64) bool {
	return (e.n == 1 || e.n == largeBlocks && e.addr%largeBlocks == 0) &&
		e.addr < blocks && uint64(e.n) <= blocks-e.addr && !slices.Contains(reservedAddr[:], e.addr)
}

const (
	// Try to keep the copies of a block at least 1 MiB apart.
	mirrorDistance = 256
	// How many groups to scan for a partially used one before taking a free
	// group. Without a limit the search would be slow on a large image.
	scanWindow = 1024
)

// allocator hands out base blocks. A group is 16 consecutive blocks, one word.
//
// used is what goes into the bitmap of the next commit. busy also contains
// blocks released since the last commit: the state on disk still refers to
// them, so they must not be handed out.
type allocator struct {
	blocks     uint64
	used, busy []uint16
	usedN      int64 // used blocks according to used
	free       int64 // free blocks according to busy
	freeGroups int
	curSmall   int
	curLarge   int
	curMirror  int
	dirty      map[uint64]struct{} // modified bitmap leaves
	freed      []extent            // waiting for a commit
	allocated  []extent            // handed out since the last commit, needed for rollback
	broken     bool                // invalid release: the map can no longer be trusted
}

func newAllocator(blocks uint64) *allocator {
	groups := int((blocks + largeBlocks - 1) / largeBlocks)
	a := &allocator{
		blocks: blocks,
		used:   make([]uint16, groups),
		busy:   make([]uint16, groups),
		dirty:  map[uint64]struct{}{},
	}
	a.curMirror = groups / 2
	return a
}

func (a *allocator) leaves() uint64 {
	return (a.blocks + bitmapLeafBlocks - 1) / bitmapLeafBlocks
}

// tailMask returns the bits of the last group that lie past the end of the image.
func (a *allocator) tailMask() uint16 {
	if r := a.blocks % largeBlocks; r != 0 {
		return ^uint16(0) << r
	}
	return 0
}

// format lays out an empty image.
func (a *allocator) format() {
	for _, x := range reservedAddr {
		a.used[x/largeBlocks] |= 1 << (x % largeBlocks)
	}
	a.used[len(a.used)-1] |= a.tailMask()
	for i := uint64(0); i < a.leaves(); i++ {
		a.dirty[i] = struct{}{}
	}
	a.recount()
}

func (a *allocator) loadLeaf(leaf uint64, p []byte) {
	g := a.used[leaf*bitmapLeafGroups:]
	for i := 0; i < bitmapLeafGroups && i < len(g); i++ {
		g[i] = binary.LittleEndian.Uint16(p[i*2:])
	}
}

func (a *allocator) encodeLeaf(leaf uint64) []byte {
	p := make([]byte, blockSize)
	g := a.used[leaf*bitmapLeafGroups:]
	for i := 0; i < bitmapLeafGroups; i++ {
		w := ^uint16(0)
		if i < len(g) {
			w = g[i]
		}
		binary.LittleEndian.PutUint16(p[i*2:], w)
	}
	return p
}

// recount recomputes everything derived from used. Called after loading.
func (a *allocator) recount() {
	copy(a.busy, a.used)
	a.free, a.freeGroups = 0, 0
	for _, w := range a.used {
		a.free += int64(16 - bits.OnesCount16(w))
		if w == 0 {
			a.freeGroups++
		}
	}
	a.usedN = int64(a.blocks) - a.free
}

func (e extent) mask() (group int, m uint16) {
	if e.n == largeBlocks {
		return int(e.addr / largeBlocks), 0xffff
	}
	return int(e.addr / largeBlocks), 1 << (e.addr % largeBlocks)
}

func (a *allocator) setBusy(g int, w uint16) {
	old := a.busy[g]
	a.free += int64(bits.OnesCount16(old) - bits.OnesCount16(w))
	if old == 0 {
		a.freeGroups--
	}
	if w == 0 {
		a.freeGroups++
	}
	a.busy[g] = w
}

func (a *allocator) take(e extent) uint64 {
	g, m := e.mask()
	a.setBusy(g, a.busy[g]|m)
	a.used[g] |= m
	a.usedN += int64(e.n)
	a.dirty[e.addr/bitmapLeafBlocks] = struct{}{}
	a.allocated = append(a.allocated, e)
	return e.addr
}

// small hands out one block, preferably from a partially used group.
func (a *allocator) small() (uint64, bool) {
	return a.pick(&a.curSmall, func(int) bool { return true })
}

// mirror hands out a block for the second copy, preferably far from the first.
func (a *allocator) mirror(of uint64) (uint64, bool) {
	addr, ok := a.pick(&a.curMirror, func(g int) bool {
		d := int64(g)*largeBlocks - int64(of)
		return d >= mirrorDistance || d <= -mirrorDistance
	})
	if !ok {
		return a.small()
	}
	return addr, true
}

func (a *allocator) pick(cur *int, fit func(group int) bool) (uint64, bool) {
	if a.free == 0 {
		return 0, false
	}
	found := -1
	for i := range a.busy {
		g := (*cur + i) % len(a.busy)
		w := a.busy[g]
		if w != 0xffff && fit(g) {
			if w != 0 {
				found = g
				break
			}
			if found < 0 {
				found = g
			}
		}
		if i >= scanWindow && found >= 0 {
			break
		}
	}
	if found < 0 {
		return 0, false
	}
	*cur = found
	bit := bits.TrailingZeros16(^a.busy[found])
	return a.take(extent{uint64(found)*largeBlocks + uint64(bit), 1}), true
}

// large hands out 16 consecutive blocks if there is a completely free group.
func (a *allocator) large() (uint64, bool) {
	if a.freeGroups == 0 {
		return 0, false
	}
	return a.take(extent{uint64(a.findFree()) * largeBlocks, largeBlocks}), true
}

func (a *allocator) findFree() int {
	for a.busy[a.curLarge] != 0 {
		a.curLarge = (a.curLarge + 1) % len(a.busy)
	}
	return a.curLarge
}

// release frees blocks. fresh means they were handed out since the last commit:
// the state on disk does not know them, so they can be reused right away.
func (a *allocator) release(e extent, fresh bool) {
	if !e.valid(a.blocks) {
		a.broken = true
		return
	}
	g, m := e.mask()
	if a.used[g]&m != m {
		a.broken = true
		return
	}
	a.used[g] &^= m
	a.usedN -= int64(e.n)
	a.dirty[e.addr/bitmapLeafBlocks] = struct{}{}
	if fresh {
		a.setBusy(g, a.busy[g]&^m)
	} else {
		a.freed = append(a.freed, e)
	}
}

// committed is called once the superblock is durably written.
func (a *allocator) committed() {
	for _, e := range a.freed {
		g, m := e.mask()
		a.setBusy(g, a.busy[g]&^m)
	}
	a.reset()
}

// rollback restores the state of the last commit.
func (a *allocator) rollback() {
	for _, e := range a.allocated {
		// A block may have been taken, released and taken again: count it once.
		g, m := e.mask()
		a.usedN -= int64(bits.OnesCount16(a.used[g] & m))
		a.used[g] &^= m
		a.setBusy(g, a.busy[g]&^m)
	}
	for _, e := range a.freed {
		g, m := e.mask()
		a.used[g] |= m
		a.usedN += int64(e.n)
	}
	a.broken = false
	a.reset()
}

func (a *allocator) reset() {
	a.freed, a.allocated = a.freed[:0], a.allocated[:0]
	clear(a.dirty)
}
