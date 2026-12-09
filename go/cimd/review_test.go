package cimd_test

// Regression tests for the Go CIMD security review and the round-3/round-4
// contract changes (key revocation, no compression, error classification,
// bounded state, settings limits).

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/oauth-wag/go/cimd"
	"github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/replay"
	"github.com/cB-Sigma/oauth-wag/go/wag"
)

const (
	jwksServe int32 = iota
	jwksEmpty
	jwks404
	jwks503
)

type jwksFixture struct {
	t    *testing.T
	key  *ecdsa.PrivateKey
	mode atomic.Int32
	hits atomic.Int32
	clk  *clock
	auth *cimd.Authenticator
	md   *cimd.Metadata
	n    int
}

func newJWKSFixture(t *testing.T) *jwksFixture {
	f := &jwksFixture{t: t, clk: &clock{t: time.Unix(1_800_000_000, 0)}}
	f.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := json.Marshal(map[string]any{"keys": []any{jose.JSONWebKey{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.hits.Add(1)
		switch f.mode.Load() {
		case jwksServe:
			_, _ = w.Write(pub)
		case jwksEmpty:
			_, _ = io.WriteString(w, `{"keys":[]}`)
		case jwks404:
			w.WriteHeader(404)
		case jwks503:
			w.WriteHeader(503)
		}
	}))
	t.Cleanup(srv.Close)
	s := cimd.DefaultSettings("https://as.example.com")
	s.AllowLoopback = true
	store := replay.NewMemory(0)
	store.SetClock(f.clk.now)
	var err error
	f.auth, err = cimd.NewAuthenticator(&s, store, cimd.AuthOptions{Now: f.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	cid := "https://client.example/app"
	f.md = &cimd.Metadata{ClientID: cid, AuthMethod: cimd.AuthPrivateKeyJWT, JWKSURI: srv.URL + "/jwks"}
	return f
}

func (f *jwksFixture) try() (cimd.Client, error) {
	f.t.Helper()
	f.n++
	now := f.clk.now().Unix()
	cid := f.md.ClientID
	claims, _ := json.Marshal(map[string]any{"iss": cid, "sub": cid, "aud": "https://as.example.com",
		"exp": now + 60, "iat": now, "jti": fmt.Sprint(f.n)})
	sg, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: f.key, KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		f.t.Fatal(err)
	}
	o, err := sg.Sign(claims)
	if err != nil {
		f.t.Fatal(err)
	}
	tok, _ := o.CompactSerialize()
	form := url.Values{"client_assertion_type": {cimd.ClientAssertionType}, "client_assertion": {tok}}
	return f.auth.Authenticate(context.Background(), form, false, f.md)
}

// A terminal jwks_uri failure (empty set, 404) revokes the cached key at once.
func TestJWKSTerminalFailureRevokesKeys(t *testing.T) {
	for _, mode := range []int32{jwksEmpty, jwks404} {
		f := newJWKSFixture(t)
		c, err := f.try()
		if err != nil || !c.Authenticated || c.ClientID != f.md.ClientID {
			t.Fatalf("first: %+v %v", c, err)
		}
		f.mode.Store(mode)
		f.clk.add(301 * time.Second) // past the cache TTL (min_cache_ttl)
		if _, err := f.try(); reason(err) != string(cimd.ReasonClientAssertionInvalid) {
			t.Fatalf("mode %d: %v; want client_assertion_invalid", mode, err)
		}
		// Still refused (no stale keys come back) until the set is served again.
		f.clk.add(5 * time.Second)
		if _, err := f.try(); reason(err) != string(cimd.ReasonClientAssertionInvalid) {
			t.Fatalf("mode %d, later: %v", mode, err)
		}
		f.mode.Store(jwksServe)
		f.clk.add(31 * time.Second) // past the refetch interval
		if _, err := f.try(); err != nil {
			t.Fatalf("mode %d, restored: %v", mode, err)
		}
	}
}

// A transient failure keeps the old keys, but at most max_cache_ttl after the
// last successful fetch.
func TestJWKSTransientFailureBounded(t *testing.T) {
	f := newJWKSFixture(t)
	if _, err := f.try(); err != nil {
		t.Fatal(err)
	}
	f.mode.Store(jwks503)
	f.clk.add(time.Hour)
	if _, err := f.try(); err != nil {
		t.Fatalf("within max_cache_ttl: %v", err)
	}
	f.clk.add(24 * time.Hour)
	_, err := f.try()
	if reason(err) != string(cimd.ReasonKeysUnavailable) {
		t.Fatalf("after max_cache_ttl: %v; want keys_unavailable", err)
	}
}

// An unknown kid refetches at most once per refetch interval.
func TestJWKSRefetchRateLimited(t *testing.T) {
	f := newJWKSFixture(t)
	if _, err := f.try(); err != nil {
		t.Fatal(err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.key = other // same kid, wrong key: signature fails, no refetch
	for range 3 {
		if _, err := f.try(); reason(err) != string(cimd.ReasonClientAssertionInvalid) {
			t.Fatal(err)
		}
	}
	if h := f.hits.Load(); h != 1 {
		t.Fatalf("%d fetches; want 1", h)
	}
}

// Compressed responses are never requested or decoded: the cap counts
// network bytes, so an endless stream of empty gzip members stops at the cap.
func TestFetchNoCompression(t *testing.T) {
	var ae atomic.Value
	var member bytes.Buffer
	zw := gzip.NewWriter(&member)
	_ = zw.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ae.Store(r.Header.Get("Accept-Encoding"))
		w.Header().Set("Content-Encoding", "gzip")
		chunk := bytes.Repeat(member.Bytes(), 1000)
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	c := cimd.NewSafeHTTPClient(cimd.FetchOptions{AllowLoopback: true, MaxBytes: 5120, Timeout: 5 * time.Second})
	start := time.Now()
	_, err := get(c, srv.URL+"/x")
	if !errors.Is(err, cimd.ErrTooLarge) || cimd.IsTransient(err) {
		t.Fatalf("%v; want terminal ErrTooLarge", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %s", d)
	}
	if got := ae.Load(); got != "identity" {
		t.Fatalf("Accept-Encoding %q; want identity", got)
	}
}

func TestFetchTLSFailureIsTerminal(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	c := cimd.NewSafeHTTPClient(cimd.FetchOptions{AllowLoopback: true, Timeout: time.Second})
	_, err := get(c, srv.URL+"/x")
	if err == nil || cimd.IsTransient(err) {
		t.Fatalf("%v; want a terminal TLS error", err)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestIsTransientClassification(t *testing.T) {
	cases := map[string]struct {
		err  error
		want bool
	}{
		"unknown":       {errors.New("something odd"), false},
		"refused":       {&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, true},
		"reset":         {&url.Error{Op: "Get", Err: &net.OpError{Op: "read", Err: syscall.ECONNRESET}}, true},
		"unreachable":   {&net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}, false},
		"dns temporary": {&net.DNSError{Err: "server misbehaving", IsTemporary: true}, true},
		"dns timeout":   {&net.DNSError{Err: "timeout", IsTimeout: true}, true},
		"nxdomain":      {&net.DNSError{Err: "no such host", IsNotFound: true}, false},
		"timeout":       {&url.Error{Op: "Get", Err: timeoutErr{}}, true},
		"deadline":      {context.DeadlineExceeded, true},
		"canceled":      {context.Canceled, false},
		"503":           {&cimd.StatusError{StatusCode: 503}, true},
		"404":           {&cimd.StatusError{StatusCode: 404}, false},
		"too large":     {cimd.ErrTooLarge, false},
		"eof":           {io.ErrUnexpectedEOF, false},
	}
	for name, c := range cases {
		if got := cimd.IsTransient(c.err); got != c.want {
			t.Errorf("%s: %v; want %v", name, got, c.want)
		}
	}
}

// Failures are rate-limited from when the failed fetch completed.
func TestResolverFailureIntervalFromCompletion(t *testing.T) {
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	var hits atomic.Int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		hits.Add(1)
		clk.add(8 * time.Second) // a slow failure
		return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	})
	s := cimd.DefaultSettings("https://as.example.com")
	r, err := cimd.NewResolver(&s, cimd.ResolverOptions{Now: clk.now, HTTPClient: &http.Client{Transport: rt}})
	if err != nil {
		t.Fatal(err)
	}
	id := "https://client.example/app"
	if _, err := r.Resolve(context.Background(), id); reason(err) != string(cimd.ReasonClientMetadataUnavailable) {
		t.Fatal(err)
	}
	clk.add(5 * time.Second) // 13 s after the start, 5 s after the failure
	if _, err := r.Resolve(context.Background(), id); reason(err) != string(cimd.ReasonClientMetadataUnavailable) || hits.Load() != 1 {
		t.Fatalf("%v, %d fetches; want the recorded failure", err, hits.Load())
	}
}

// A panic while fetching is recorded as a terminal failure (rate-limited),
// not a crash or a stuck flight.
func TestResolverPanicRecorded(t *testing.T) {
	var hits atomic.Int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) { hits.Add(1); panic("boom") })
	s := cimd.DefaultSettings("https://as.example.com")
	r, err := cimd.NewResolver(&s, cimd.ResolverOptions{HTTPClient: &http.Client{Transport: rt}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := r.Resolve(context.Background(), "https://client.example/app"); reason(err) != string(cimd.ReasonClientMetadataInvalid) {
			t.Fatal(err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("%d fetches; want 1", hits.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSettingsLimits(t *testing.T) {
	for _, raw := range []string{
		`{"issuer":"https://as.example.com","max_document_bytes":1048577}`,
		`{"issuer":"https://as.example.com","max_document_bytes":9223372036854775807}`,
		`{"issuer":"https://as.example.com","max_jwks_bytes":0}`,
		`{"issuer":"https://as.example.com","max_entries":0}`,
	} {
		_, err := cimd.ParseSettings([]byte(raw))
		var ce *config.Error
		if !errors.As(err, &ce) || ce.Code != "verifier_invalid" {
			t.Errorf("%s: %v; want verifier_invalid", raw, err)
		}
	}
	s, err := cimd.ParseSettings([]byte(`{"issuer":"https://as.example.com","max_entries":5,"max_jwks_bytes":1024}`))
	if err != nil || s.MaxEntries != 5 || s.MaxJWKSBytes != 1024 {
		t.Fatalf("%+v %v", s, err)
	}
	// MaxBytes+1 never overflows in the fetcher.
	_ = cimd.NewSafeHTTPClient(cimd.FetchOptions{MaxBytes: 1<<63 - 1})
}

func TestCacheTTLHostileValues(t *testing.T) {
	s := cimd.DefaultSettings("https://as.example.com")
	for _, v := range []string{`max-age="`, `max-age=`, `max-age="""`, `max-age=99999999999999999999999`, string(bytes.Repeat([]byte(`max-age="`), 10000))} {
		h := http.Header{"Cache-Control": {v}}
		if got := cimd.CacheTTL(h, &s); got < s.MinCacheTTL || got > s.MaxCacheTTL {
			t.Errorf("%.40q: %s", v, got)
		}
	}
}

func TestAuthenticateNoneIsNotAuthenticated(t *testing.T) {
	s := cimd.DefaultSettings("https://as.example.com")
	a, err := cimd.NewAuthenticator(&s, replay.NewMemory(0), cimd.AuthOptions{})
	if err != nil {
		t.Fatal(err)
	}
	md := &cimd.Metadata{ClientID: "https://client.example/app", AuthMethod: cimd.AuthNone}
	c, err := a.Authenticate(context.Background(), url.Values{}, false, md)
	if err != nil || c.Authenticated || c.ClientID != md.ClientID {
		t.Fatalf("%+v %v", c, err)
	}
	_ = wag.AsError
}
