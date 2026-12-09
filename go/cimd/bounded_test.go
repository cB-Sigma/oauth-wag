package cimd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The resolver's failure records and cache are bounded by max_entries,
// evicting the oldest first.
func TestResolverStateBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }))
	defer srv.Close()
	s := DefaultSettings("https://as.example.com")
	s.AllowLoopback = true
	s.MaxEntries = 10
	r, err := NewResolver(&s, ResolverOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 500 {
		_, _ = r.Resolve(context.Background(), fmt.Sprintf("%s/c%d", srv.URL, i))
	}
	if n := r.failures.len(); n != 10 {
		t.Fatalf("failures %d; want 10", n)
	}
	if _, ok := r.failures.get(srv.URL + "/c499"); !ok {
		t.Fatal("newest failure evicted")
	}
	if _, ok := r.failures.get(srv.URL + "/c0"); ok {
		t.Fatal("oldest failure kept")
	}
}

func TestBoundedMap(t *testing.T) {
	b := newBoundedMap[string, int](2)
	b.put("a", 1)
	b.put("b", 2)
	b.put("a", 3) // a is now the newest
	b.put("c", 4)
	if _, ok := b.get("b"); ok || b.len() != 2 {
		t.Fatal("b should be evicted")
	}
	if v, _ := b.get("a"); v != 3 {
		t.Fatal(v)
	}
	b.remove("a")
	if b.len() != 1 {
		t.Fatal(b.len())
	}
}
