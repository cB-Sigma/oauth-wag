// Regression tests from the third security review of go/cimd (key-set limits
// with case-variant members; revocation after a brief terminal failure).

package cimd_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/oauth-wag/go/cimd"
	"github.com/cB-Sigma/oauth-wag/go/wag"
)

type memReplay struct {
	mu sync.Mutex
	m  map[string]bool
}

func (r *memReplay) Claim(_ context.Context, k string, _ time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m[k] {
		return false, nil
	}
	r.m[k] = true
	return true, nil
}

type r3Clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *r3Clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *r3Clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

const cid = "https://client.example/app"

func r3Sign(t *testing.T, k *ecdsa.PrivateKey, kid string, now time.Time, jti string) string {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: k, KeyID: kid}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"iss": cid, "sub": cid, "aud": "https://as.example.com",
		"exp": now.Unix() + 60, "iat": now.Unix(), "jti": jti})
	o, _ := s.Sign(b)
	c, _ := o.CompactSerialize()
	return c
}

func r3PubJWK(k *ecdsa.PrivateKey, kid string) json.RawMessage {
	b, _ := json.Marshal(jose.JSONWebKey{Key: &k.PublicKey, KeyID: kid, Algorithm: "ES256", Use: "sig"})
	return b
}

func r3Reason(err error) string {
	if err == nil {
		return "<ok>"
	}
	return string(wag.AsError(err).Reason)
}

// A key set with 17 keys / a duplicate kid is accepted when a sibling member
// "KEYS" (case variant) is present: parseClientJWKS decodes into a struct
// (case-insensitive, last wins), keys.ParseJWKS reads the exact "keys" member.
func r3SetWithDecoy(k *ecdsa.PrivateKey, n int, dupKid bool) []byte {
	var parts []string
	for i := 0; i < n-1; i++ {
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		kid := fmt.Sprintf("x%d", i)
		if dupKid {
			kid = "k1"
		}
		parts = append(parts, string(r3PubJWK(other, kid)))
	}
	parts = append(parts, string(r3PubJWK(k, "k1")))
	return []byte(`{"keys":[` + strings.Join(parts, ",") + `],"KEYS":[]}`)
}

func TestKeySetLimitBypassInline(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s := cimd.DefaultSettings("https://as.example.com")
	s.MaxDocumentBytes = 1 << 20
	for _, c := range []struct {
		name string
		n    int
		dup  bool
	}{{"17 keys", 17, false}, {"duplicate kid", 3, true}} {
		set := r3SetWithDecoy(k, c.n, c.dup)
		doc := fmt.Sprintf(`{"client_id":%q,"token_endpoint_auth_method":"private_key_jwt","jwks":%s,"redirect_uris":["https://client.example/cb"],"grant_types":["authorization_code"],"response_types":["code"]}`, cid, set)
		md, err := cimd.ValidateDocument(cid, []byte(doc), &s)
		if err != nil {
			t.Fatalf("%s: doc: %v", c.name, err)
		}
		a, _ := cimd.NewAuthenticator(&s, &memReplay{m: map[string]bool{}}, cimd.AuthOptions{})
		f := url.Values{"client_assertion_type": {cimd.ClientAssertionType}, "client_assertion": {r3Sign(t, k, "k1", time.Now(), "j")}}
		cl, err := a.Authenticate(context.Background(), f, false, md)
		// control: without the decoy member
		md2 := *md
		md2.JWKS = []byte(strings.Replace(string(md.JWKS), `,"KEYS":[]`, "", 1))
		f2 := url.Values{"client_assertion_type": {cimd.ClientAssertionType}, "client_assertion": {r3Sign(t, k, "k1", time.Now(), "j2")}}
		_, err2 := a.Authenticate(context.Background(), f2, false, &md2)
		t.Logf("%s inline: with KEYS decoy -> %s %+v; without -> %s", c.name, r3Reason(err), cl, r3Reason(err2))
	}
}

func TestKeySetLimitBypassURI(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	set := r3SetWithDecoy(k, 3, true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(set) }))
	defer srv.Close()
	s := cimd.DefaultSettings("https://as.example.com")
	s.AllowLoopback = true
	a, _ := cimd.NewAuthenticator(&s, &memReplay{m: map[string]bool{}}, cimd.AuthOptions{})
	md := &cimd.Metadata{ClientID: cid, AuthMethod: cimd.AuthPrivateKeyJWT, JWKSURI: srv.URL + "/jwks"}
	f := url.Values{"client_assertion_type": {cimd.ClientAssertionType}, "client_assertion": {r3Sign(t, k, "k1", time.Now(), "j")}}
	cl, err := a.Authenticate(context.Background(), f, false, md)
	t.Logf("jwks_uri duplicate kid + KEYS decoy -> %s %+v (expected client_assertion_invalid)", r3Reason(err), cl)
}

// After one terminal failure triggered by an unknown kid, the revocation
// lasts until the old freshUntil (Cache-Control), not the refetch interval.
func TestRevocationStickyUntilFreshUntil(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := json.Marshal(map[string]any{"keys": []json.RawMessage{r3PubJWK(k, "k1")}})
	var mode atomic.Int32
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if mode.Load() == 1 {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Cache-Control", "max-age=86400")
		w.Write(pub)
	}))
	defer srv.Close()
	s := cimd.DefaultSettings("https://as.example.com")
	s.AllowLoopback = true
	clk := &r3Clock{t: time.Unix(1_800_000_000, 0)}
	a, _ := cimd.NewAuthenticator(&s, &memReplay{m: map[string]bool{}}, cimd.AuthOptions{Now: clk.now})
	md := &cimd.Metadata{ClientID: cid, AuthMethod: cimd.AuthPrivateKeyJWT, JWKSURI: srv.URL + "/jwks"}
	try := func(kid, jti string) error {
		f := url.Values{"client_assertion_type": {cimd.ClientAssertionType}, "client_assertion": {r3Sign(t, k, kid, clk.now(), jti)}}
		_, err := a.Authenticate(context.Background(), f, false, md)
		return err
	}
	t.Logf("first: %s; settings max_cache_ttl=%s", r3Reason(try("k1", "a")), s.MaxCacheTTL)
	clk.add(time.Minute)
	mode.Store(1) // momentary 404
	t.Logf("unknown kid during 404: %s", r3Reason(try("zz", "b")))
	mode.Store(0) // fixed
	for _, d := range []time.Duration{time.Minute, 10 * time.Minute, time.Hour} {
		clk.add(d)
		t.Logf("+%s known kid k1: %s (hits=%d)", d, r3Reason(try("k1", fmt.Sprint("c", d))), hits.Load())
	}
}
