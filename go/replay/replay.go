// Package replay provides single-use caches for assertion identifiers (jti).
//
// A Cache records a key until a deadline and reports whether the key was seen
// before. Implementations must be atomic: two concurrent Claim calls for the
// same key must not both report fresh. Any error must be treated by callers as
// a refusal (fail closed).
package replay

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrFull is returned by Memory when its capacity is exhausted.
var ErrFull = errors.New("replay: cache is full")

// Cache is a single-use store. It is the same interface as
// wag.ReplayCache, declared here so this package does not import wag.
type Cache interface {
	// Claim records key until the given time. It returns fresh=true if the
	// key was not already recorded (and is now), false if it was.
	Claim(ctx context.Context, key string, until time.Time) (fresh bool, err error)
}

// DefaultMemoryCapacity bounds a Memory cache.
const DefaultMemoryCapacity = 1_000_000

// Memory is an in-process Cache. It is only correct for a single gateway
// instance; run several instances against Redis instead. The zero value is
// usable.
type Memory struct {
	mu        sync.Mutex
	entries   map[string]time.Time
	capacity  int
	now       func() time.Time
	lastSweep time.Time
}

// NewMemory returns a Memory cache holding at most capacity live entries
// (DefaultMemoryCapacity if capacity <= 0).
func NewMemory(capacity int) *Memory {
	if capacity <= 0 {
		capacity = DefaultMemoryCapacity
	}
	return &Memory{entries: make(map[string]time.Time), capacity: capacity, now: time.Now}
}

// SetClock overrides the clock (tests).
func (m *Memory) SetClock(now func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = now
}

// Claim implements Cache.
func (m *Memory) Claim(_ context.Context, key string, until time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries == nil {
		m.entries = make(map[string]time.Time)
	}
	if m.capacity <= 0 {
		m.capacity = DefaultMemoryCapacity
	}
	now := time.Now()
	if m.now != nil {
		now = m.now()
	}
	if !until.After(now) {
		return false, errors.New("replay: deadline is in the past")
	}
	if exp, ok := m.entries[key]; ok && now.Before(exp) {
		return false, nil
	}
	// Sweep at most once a second, so a cache full of live entries does not
	// cost a full scan on every request.
	if (len(m.entries) >= m.capacity && now.Sub(m.lastSweep) > time.Second) || now.Sub(m.lastSweep) > time.Minute {
		m.sweep(now)
	}
	if len(m.entries) >= m.capacity {
		return false, ErrFull
	}
	m.entries[key] = until
	return true, nil
}

func (m *Memory) sweep(now time.Time) {
	for k, exp := range m.entries {
		if !now.Before(exp) {
			delete(m.entries, k)
		}
	}
	m.lastSweep = now
}

// Len returns the number of entries, including expired ones not yet swept.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}
