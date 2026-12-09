package replay

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestMemory(t *testing.T) {
	m := NewMemory(2)
	clock := time.Unix(1_800_000_000, 0)
	m.SetClock(func() time.Time { return clock })
	ctx := context.Background()
	until := clock.Add(time.Minute)
	if fresh, err := m.Claim(ctx, "a", until); !fresh || err != nil {
		t.Fatal(fresh, err)
	}
	if fresh, _ := m.Claim(ctx, "a", until); fresh {
		t.Fatal("replay not detected")
	}
	if fresh, _ := m.Claim(ctx, "b", until); !fresh {
		t.Fatal("b")
	}
	if _, err := m.Claim(ctx, "c", until); !errors.Is(err, ErrFull) {
		t.Fatalf("expected ErrFull, got %v", err)
	}
	// After expiry, entries are swept and keys may be reused.
	clock = clock.Add(2 * time.Minute)
	if fresh, err := m.Claim(ctx, "c", clock.Add(time.Minute)); !fresh || err != nil {
		t.Fatal(fresh, err)
	}
	if fresh, _ := m.Claim(ctx, "a", clock.Add(time.Minute)); !fresh {
		t.Fatal("expired key should be claimable again")
	}
}

func TestMemoryConcurrent(t *testing.T) {
	m := NewMemory(0)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if fresh, _ := m.Claim(context.Background(), "k", time.Now().Add(time.Minute)); fresh {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d winners", wins.Load())
	}
}

func TestRedis(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	r := NewRedis(client, "")
	ctx := context.Background()
	until := time.Now().Add(time.Minute)
	if fresh, err := r.Claim(ctx, "a", until); !fresh || err != nil {
		t.Fatal(fresh, err)
	}
	if fresh, err := r.Claim(ctx, "a", until); fresh || err != nil {
		t.Fatal(fresh, err)
	}
	if ttl := mr.TTL("a"); ttl <= 0 || ttl > time.Minute {
		t.Fatalf("ttl %s", ttl)
	}
	if _, err := r.Claim(ctx, "b", time.Now().Add(-time.Second)); err == nil {
		t.Fatal("past deadline accepted")
	}
	mr.Close()
	if _, err := r.Claim(ctx, "c", until); err == nil {
		t.Fatal("expected error with redis down")
	}
}
