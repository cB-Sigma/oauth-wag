package cimd

import "container/list"

// boundedMap holds at most max entries; storing an entry makes it the
// newest, and the oldest is evicted first. Every operation is O(1). It is
// not safe for concurrent use.
type boundedMap[K comparable, V any] struct {
	max int
	m   map[K]*list.Element
	l   list.List // of *boundedItem, oldest first
}

type boundedItem[K comparable, V any] struct {
	key K
	val V
}

func newBoundedMap[K comparable, V any](max int) *boundedMap[K, V] {
	return &boundedMap[K, V]{max: max, m: map[K]*list.Element{}}
}

func (b *boundedMap[K, V]) get(k K) (V, bool) {
	if e, ok := b.m[k]; ok {
		return e.Value.(*boundedItem[K, V]).val, true
	}
	var zero V
	return zero, false
}

// put stores v under k as the newest entry and evicts the oldest entries
// beyond the bound.
func (b *boundedMap[K, V]) put(k K, v V) {
	if e, ok := b.m[k]; ok {
		e.Value.(*boundedItem[K, V]).val = v
		b.l.MoveToBack(e)
		return
	}
	b.m[k] = b.l.PushBack(&boundedItem[K, V]{key: k, val: v})
	for b.l.Len() > b.max {
		b.remove(b.l.Front().Value.(*boundedItem[K, V]).key)
	}
}

func (b *boundedMap[K, V]) remove(k K) {
	if e, ok := b.m[k]; ok {
		b.l.Remove(e)
		delete(b.m, k)
	}
}

func (b *boundedMap[K, V]) len() int { return b.l.Len() }
