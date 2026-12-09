package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func jwks(t *testing.T, kids ...string) []byte {
	t.Helper()
	set := jose.JSONWebKeySet{}
	for _, kid := range kids {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: k.Public(), KeyID: kid, Algorithm: "ES256", Use: "sig"})
	}
	b, _ := json.Marshal(set)
	return b
}

func TestParseJWKS(t *testing.T) {
	ks, err := ParseJWKS(jwks(t, "a", "b"))
	if err != nil || len(ks) != 2 {
		t.Fatalf("%v %d", err, len(ks))
	}
	// A published private key is used for its public part only.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: priv, KeyID: "p"}}})
	if ks, err := ParseJWKS(b); err != nil || len(ks) != 1 || !ks[0].IsPublic() {
		t.Fatalf("private key: %v %d", err, len(ks))
	}
	// Member names are exact: KEYS, KTY are not keys, kty.
	if _, err := ParseJWKS([]byte(strings.ReplaceAll(string(jwks(t, "a")), `"keys"`, `"KEYS"`))); err == nil {
		t.Fatal("KEYS accepted")
	}
	if _, err := ParseJWKS([]byte(strings.ReplaceAll(string(jwks(t, "a")), `"kty"`, `"KTY"`))); err == nil {
		t.Fatal("KTY accepted")
	}
	mixed := `{"keys":[{"kty":"oct","k":"c2VjcmV0"},{"kty":"weird"}]}`
	if _, err := ParseJWKS([]byte(mixed)); err == nil {
		t.Fatal("set without usable keys accepted")
	}
	if _, err := ParseJWKS([]byte(`nope`)); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestRemoteOptions(t *testing.T) {
	bad := []RemoteOptions{
		{},
		{JWKSURI: "https://a/jwks", Discovery: true, Issuer: "https://a"},
		{JWKSURI: "http://a/jwks"},
		{Discovery: true, Issuer: "http://a"},
		{JWKSURI: "https://user@a/jwks"},
	}
	for i, o := range bad {
		if _, err := NewRemote(o); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if _, err := NewRemote(RemoteOptions{JWKSURI: "http://localhost/jwks", AllowHTTP: true}); err != nil {
		t.Fatal(err)
	} // AllowLoopbackHTTP (ID-JAG allow_loopback): exactly the loopback hosts.
	for _, u := range []string{"http://localhost/jwks", "http://127.0.0.1:8443/jwks", "http://[::1]:8443/jwks", "http://[::1]"} {
		if _, err := NewRemote(RemoteOptions{JWKSURI: u, AllowLoopbackHTTP: true}); err != nil {
			t.Errorf("%s: %v", u, err)
		}
		if _, err := NewRemote(RemoteOptions{Discovery: true, Issuer: u, AllowLoopbackHTTP: true}); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"http://idp.example.com/jwks", "http://127.0.0.1.nip.io/jwks", "http://10.0.0.1/jwks", "http://localhost.example.com/jwks"} {
		if _, err := NewRemote(RemoteOptions{JWKSURI: u, AllowLoopbackHTTP: true}); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

func TestRemoteRefreshAndStale(t *testing.T) {
	var fail atomic.Bool
	var hits atomic.Int32
	body := jwks(t, "k1")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if fail.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	clock := time.Unix(1_800_000_000, 0)
	r, err := NewRemote(RemoteOptions{JWKSURI: srv.URL + "/jwks", HTTPClient: srv.Client(), Now: func() time.Time { return clock },
		RefreshInterval: time.Minute, MinRefetchInterval: 10 * time.Second, MaxStale: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if ks, err := r.Keys(ctx, "k1"); err != nil || len(ks) != 1 {
		t.Fatalf("%v", err)
	}
	// Cached: no new fetch.
	_, _ = r.Keys(ctx, "k1")
	if hits.Load() != 1 {
		t.Fatalf("hits %d", hits.Load())
	}
	// Refresh fails: stale keys still served until MaxStale.
	fail.Store(true)
	clock = clock.Add(2 * time.Minute)
	if _, err := r.Keys(ctx, "k1"); err != nil {
		t.Fatalf("stale keys should be served: %v", err)
	}
	clock = clock.Add(4 * time.Minute)
	if _, err := r.Keys(ctx, "k1"); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("expected stale error, got %v", err)
	}
	// Recovery.
	fail.Store(false)
	clock = clock.Add(time.Minute)
	if _, err := r.Keys(ctx, "k1"); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
}

func TestRemoteFirstFetchFailureIsRateLimited(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	clock := time.Unix(1_800_000_000, 0)
	r, _ := NewRemote(RemoteOptions{JWKSURI: srv.URL, HTTPClient: srv.Client(), Now: func() time.Time { return clock }})
	for i := 0; i < 5; i++ {
		if _, err := r.Keys(context.Background(), "x"); err == nil {
			t.Fatal("expected error")
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("hits %d", hits.Load())
	}
}

func TestRemoteLimitsAndRedirects(t *testing.T) {
	big := strings.Repeat(" ", maxDocumentBytes+10)
	mux := http.NewServeMux()
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(big)) })
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/jwks", http.StatusFound)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	client := srv.Client()
	client.CheckRedirect = newHTTPClient(false).CheckRedirect
	for _, p := range []string{"/big", "/redirect"} {
		r, _ := NewRemote(RemoteOptions{JWKSURI: srv.URL + p, HTTPClient: client})
		if _, err := r.Keys(context.Background(), ""); err == nil {
			t.Errorf("%s: accepted", p)
		}
	}
}

func TestMetadataURLs(t *testing.T) {
	got := metadataURLs("https://id.example.com/issuers/x")
	want := []string{
		"https://id.example.com/issuers/x/.well-known/openid-configuration",
		"https://id.example.com/.well-known/oauth-authorization-server/issuers/x",
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("%v", got)
	}
}

func TestDiscoveryFallbackAndBadJWKSURI(t *testing.T) {
	var srv *httptest.Server
	body := jwks(t, "k")
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server/iss":
			_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `/iss","jwks_uri":"` + srv.URL + `/jwks"}`))
		case "/jwks":
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	r, _ := NewRemote(RemoteOptions{Issuer: srv.URL + "/iss", Discovery: true, HTTPClient: srv.Client()})
	if _, err := r.Keys(context.Background(), "k"); err != nil {
		t.Fatalf("RFC 8414 fallback: %v", err)
	}

	srv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"https://` + r.Host + `","jwks_uri":"http://plain.example/jwks"}`))
	}))
	defer srv2.Close()
	r2, _ := NewRemote(RemoteOptions{Issuer: srv2.URL, Discovery: true, HTTPClient: srv2.Client()})
	if _, err := r2.Keys(context.Background(), ""); err == nil {
		t.Fatal("http jwks_uri accepted")
	}
}

func TestKeyOpsMustAllowVerify(t *testing.T) {
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(jwks(t, "a", "b"), &set); err != nil {
		t.Fatal(err)
	}
	good := set.Keys[1]
	for _, ops := range []any{"verify", "sign", []any{"sign", 1}, map[string]any{}, []any{}, []any{"sign"}, nil} {
		bad := map[string]any{}
		for k, v := range set.Keys[0] {
			bad[k] = v
		}
		bad["key_ops"] = ops
		b, _ := json.Marshal(map[string]any{"keys": []any{bad, good}})
		ks, err := ParseJWKS(b)
		if err != nil || len(ks) != 1 || ks[0].KeyID != "b" {
			t.Errorf("key_ops %v: got %d keys, %v", ops, len(ks), err)
		}
	}
	good["key_ops"] = []any{"verify"}
	b, _ := json.Marshal(map[string]any{"keys": []any{good}})
	if ks, err := ParseJWKS(b); err != nil || len(ks) != 1 {
		t.Errorf("key_ops [verify]: got %d keys, %v", len(ks), err)
	}
}
