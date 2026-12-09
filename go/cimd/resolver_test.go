package cimd_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/cimd"
	"github.com/cB-Sigma/oauth-wag/go/wag"
)

// docServer serves a client metadata document whose behaviour the test switches.
type docServer struct {
	srv     *httptest.Server
	fetches atomic.Int32
	mu      sync.Mutex
	status  int
	body    func(clientID string) string
	cc      string
	delay   time.Duration
}

func newDocServer(t *testing.T) *docServer {
	d := &docServer{status: 200, cc: "max-age=600"}
	d.body = func(id string) string {
		return fmt.Sprintf(`{"client_id":%q,"token_endpoint_auth_method":"none","redirect_uris":["http://127.0.0.1/cb"]}`, id)
	}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.fetches.Add(1)
		d.mu.Lock()
		status, body, cc, delay := d.status, d.body, d.cc, d.delay
		d.mu.Unlock()
		time.Sleep(delay)
		w.Header().Set("Cache-Control", cc)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body("http://"+r.Host+r.URL.Path))
	}))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *docServer) set(f func(d *docServer)) { d.mu.Lock(); f(d); d.mu.Unlock() }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func newResolver(t *testing.T) (*cimd.Resolver, *clock) {
	t.Helper()
	s := cimd.DefaultSettings("https://as.example.com")
	s.AllowLoopback = true
	s.FetchTimeout = 2 * time.Second
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	r, err := cimd.NewResolver(&s, cimd.ResolverOptions{Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	return r, clk
}

func reason(err error) string {
	if err == nil {
		return "ok"
	}
	return string(wag.AsError(err).Reason)
}

func TestResolverCachesValidDocuments(t *testing.T) {
	d := newDocServer(t)
	r, clk := newResolver(t)
	id := d.srv.URL + "/client.json"
	ctx := context.Background()
	md, err := r.Resolve(ctx, id)
	if err != nil || md.AuthMethod != cimd.AuthNone || !md.MatchesRedirectURI("http://127.0.0.1:5555/cb") {
		t.Fatalf("%+v %v", md, err)
	}
	clk.add(599 * time.Second)
	if _, err := r.Resolve(ctx, id); err != nil || d.fetches.Load() != 1 {
		t.Fatalf("cached: %v, %d fetches", err, d.fetches.Load())
	}
	clk.add(2 * time.Second) // past max-age=600
	if _, err := r.Resolve(ctx, id); err != nil || d.fetches.Load() != 2 {
		t.Fatalf("refetch: %v, %d fetches", err, d.fetches.Load())
	}
}

func TestResolverChecksClientIDBeforeFetching(t *testing.T) {
	d := newDocServer(t)
	r, _ := newResolver(t)
	if got := reason(firstErr(r.Resolve(context.Background(), d.srv.URL+"/"))); got != "client_id_invalid" {
		t.Fatalf("%s", got)
	}
	if d.fetches.Load() != 0 {
		t.Fatal("fetched an invalid client_id")
	}
}

func firstErr(_ *cimd.Metadata, err error) error { return err }

func TestResolverNeverCachesErrorsAndRateLimitsRefetch(t *testing.T) {
	d := newDocServer(t)
	d.set(func(d *docServer) { d.body = func(string) string { return `{"client_id":"https://other.example/c"}` } })
	r, clk := newResolver(t)
	id := d.srv.URL + "/client.json"
	ctx := context.Background()
	if got := reason(firstErr(r.Resolve(ctx, id))); got != "client_id_mismatch" {
		t.Fatalf("first: %s", got)
	}
	d.set(func(d *docServer) {
		d.body = func(id string) string { return fmt.Sprintf(`{"client_id":%q,"token_endpoint_auth_method":"none"}`, id) }
	})
	// Within min_fetch_interval: the same refusal, no fetch.
	clk.add(5 * time.Second)
	if got := reason(firstErr(r.Resolve(ctx, id))); got != "client_id_mismatch" || d.fetches.Load() != 1 {
		t.Fatalf("rate limited: %s, %d fetches", got, d.fetches.Load())
	}
	// After it, the fixed document is fetched: the error was not cached.
	clk.add(6 * time.Second)
	if _, err := r.Resolve(ctx, id); err != nil || d.fetches.Load() != 2 {
		t.Fatalf("after interval: %v, %d fetches", err, d.fetches.Load())
	}
}

func TestResolverServesStaleOnTransientFailure(t *testing.T) {
	d := newDocServer(t)
	r, clk := newResolver(t)
	id := d.srv.URL + "/client.json"
	ctx := context.Background()
	if _, err := r.Resolve(ctx, id); err != nil {
		t.Fatal(err)
	}
	d.set(func(d *docServer) { d.status = 503 })
	clk.add(700 * time.Second) // stale
	if md, err := r.Resolve(ctx, id); err != nil || md == nil {
		t.Fatalf("stale not served: %v", err)
	}
	clk.add(86400 * time.Second) // past max_cache_ttl since the fetch
	_, err := r.Resolve(ctx, id)
	if reason(err) != "client_metadata_unavailable" {
		t.Fatalf("%v", err)
	}
	we := wag.AsError(err)
	if we.Code != wag.CodeInvalidClient || we.StatusCode() != 503 || !we.Retryable() {
		t.Fatalf("unavailable maps to %s/%d", we.Code, we.StatusCode())
	}
}

func TestResolverTerminalFailureDropsCache(t *testing.T) {
	d := newDocServer(t)
	r, clk := newResolver(t)
	id := d.srv.URL + "/client.json"
	ctx := context.Background()
	if _, err := r.Resolve(ctx, id); err != nil {
		t.Fatal(err)
	}
	d.set(func(d *docServer) { d.status = 404 })
	clk.add(700 * time.Second)
	if got := reason(firstErr(r.Resolve(ctx, id))); got != "client_metadata_invalid" {
		t.Fatalf("404: %s", got)
	}
	d.set(func(d *docServer) { d.status = 503 })
	clk.add(11 * time.Second)
	if got := reason(firstErr(r.Resolve(ctx, id))); got != "client_metadata_unavailable" {
		t.Fatalf("after a terminal failure the stale document must be gone: %s", got)
	}
}

func TestResolverSharesConcurrentFetches(t *testing.T) {
	d := newDocServer(t)
	d.set(func(d *docServer) { d.delay = 200 * time.Millisecond })
	r, _ := newResolver(t)
	id := d.srv.URL + "/client.json"
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.Resolve(context.Background(), id)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := d.fetches.Load(); n != 1 {
		t.Fatalf("%d fetches; want 1", n)
	}
}

func TestResolverDefaultClientRefusesPrivateHosts(t *testing.T) {
	// Without allow_loopback the client_id check refuses loopback before any fetch.
	s := cimd.DefaultSettings("https://as.example.com")
	r, err := cimd.NewResolver(&s, cimd.ResolverOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := reason(firstErr(r.Resolve(context.Background(), "https://127.0.0.1/client.json"))); got != "client_id_invalid" {
		t.Fatal(got)
	}
}
