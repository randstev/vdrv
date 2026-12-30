package vdrv

import (
	"container/list"
	"sync"
)

type cacheKey [nonceSize]byte

// cache is an LRU of decrypted blocks and nodes. The key is the block nonce: it
// is unique for every write, so stale entries never need to be invalidated.
// Values are immutable.
type cache struct {
	mu    sync.Mutex
	limit int
	size  int
	items map[cacheKey]*list.Element
	order list.List
}

type cacheItem struct {
	key  cacheKey
	val  any
	size int
}

func newCache(limit int) *cache {
	return &cache{limit: limit, items: map[cacheKey]*list.Element{}}
}

func (c *cache) get(k cacheKey) any {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.items[k]
	if e == nil {
		return nil
	}
	c.order.MoveToFront(e)
	return e.Value.(*cacheItem).val
}

func (c *cache) put(k cacheKey, v any, size int) {
	if size > c.limit {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items[k] != nil {
		return
	}
	c.items[k] = c.order.PushFront(&cacheItem{k, v, size})
	c.size += size
	for c.size > c.limit {
		e := c.order.Back()
		it := e.Value.(*cacheItem)
		c.order.Remove(e)
		delete(c.items, it.key)
		c.size -= it.size
	}
}
