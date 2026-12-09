package idjag_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/idjag"
	"github.com/cB-Sigma/oauth-wag/go/replay"
	"github.com/cB-Sigma/oauth-wag/go/wag"
	"github.com/cB-Sigma/oauth-wag/go/wag/keys"
)

const (
	as     = "https://as.example.com"
	idp    = "https://idp.example.com"
	client = "https://client.example.com/c.json"
	res    = "https://mcp.example.com/mcp"
)

type fixture struct {
	v     *idjag.Verifier
	key   jose.JSONWebKey
	store *replay.Memory
	mu    sync.Mutex
	clock time.Time
}

func (f *fixture) now() time.Time      { f.mu.Lock(); defer f.mu.Unlock(); return f.clock }
func (f *fixture) add(d time.Duration) { f.mu.Lock(); f.clock = f.clock.Add(d); f.mu.Unlock() }

func newFixture(t *testing.T, reg idjag.Registration) *fixture {
	t.Helper()
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{key: jose.JSONWebKey{Key: pk, KeyID: "k1", Algorithm: "ES256"}, clock: time.Unix(1_800_000_000, 0)}
	pub, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{f.key.Public()}})
	src, err := keys.NewStatic(pub)
	if err != nil {
		t.Fatal(err)
	}
	reg.Keys = src
	f.store = replay.NewMemory(0)
	f.store.SetClock(f.now)
	f.v, err = idjag.New(idjag.Options{Issuer: as, Resources: []string{res}, Replay: f.store,
		ClockSkew: 30 * time.Second, MaxLifetime: 300 * time.Second, Now: f.now}, []idjag.Registration{reg})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) sign(t *testing.T, opts ...idjag.SignOption) string {
	t.Helper()
	tok, err := idjag.Sign(f.key, idp, "user-1", as, client, append([]idjag.SignOption{idjag.WithNow(f.now())}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func ptr(s string) *string { return &s }

func TestCheckDoesNotConsume(t *testing.T) {
	f := newFixture(t, idjag.Registration{ID: "corp", Issuer: idp, Policy: &idjag.Policy{}})
	tok := f.sign(t, idjag.WithResource(res), idjag.WithScope("a b"), idjag.WithEmail("p@x.example"))
	ctx := context.Background()
	req := idjag.Request{ClientID: ptr(client)}
	r1, err := f.v.Check(ctx, tok, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Check(ctx, tok, req); err != nil {
		t.Fatalf("Check spent the jti: %v", err)
	}
	if r1.Scope != "a b" || r1.Resources[0] != res || r1.Email != "" || r1.User.Subject != "user-1" || r1.Registration != "corp" {
		t.Fatalf("%+v", r1)
	}
	if got, want := idjag.ReplayKey(r1), wag.ReplayKey(idp, "", "", r1.JTI); got != want {
		t.Fatalf("replay key %s; want %s", got, want)
	}
	if err := f.v.Consume(ctx, r1); err != nil {
		t.Fatal(err)
	}
	if err := f.v.Consume(ctx, r1); wag.AsError(err).Reason != wag.ReasonReplay {
		t.Fatalf("second consume: %v", err)
	}
	if _, err := f.v.Verify(ctx, tok, req); wag.AsError(err).Reason != wag.ReasonReplay {
		t.Fatalf("verify after consume: %v", err)
	}
}

func TestConsumeRechecksTime(t *testing.T) {
	f := newFixture(t, idjag.Registration{ID: "corp", Issuer: idp, Policy: &idjag.Policy{}})
	tok := f.sign(t, idjag.WithTTL(60*time.Second))
	r, err := f.v.Check(context.Background(), tok, idjag.Request{ClientID: ptr(client)})
	if err != nil {
		t.Fatal(err)
	}
	f.add(91 * time.Second) // exp + skew passed between Check and Consume
	if err := f.v.Consume(context.Background(), r); wag.AsError(err).Reason != wag.ReasonExpired {
		t.Fatalf("%v; want expired", err)
	}
}

func TestConsumeRechecksTimeWithoutReplay(t *testing.T) {
	f := newFixture(t, idjag.Registration{ID: "corp", Issuer: idp, Policy: &idjag.Policy{}})
	src, _ := keys.NewStatic(mustJWKS(t, f.key))
	v, err := idjag.New(idjag.Options{Issuer: as, Resources: []string{res}, DisableReplay: true,
		ClockSkew: 30 * time.Second, MaxLifetime: 300 * time.Second, Now: f.now},
		[]idjag.Registration{{ID: "corp", Issuer: idp, Keys: src, Policy: &idjag.Policy{}}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := v.Check(context.Background(), f.sign(t, idjag.WithTTL(60*time.Second)), idjag.Request{ClientID: ptr(client)})
	if err != nil {
		t.Fatal(err)
	}
	f.add(time.Hour)
	if err := v.Consume(context.Background(), r); wag.AsError(err).Reason != wag.ReasonExpired {
		t.Fatalf("%v; want expired even with single use disabled", err)
	}
}

func TestConsumeIgnoresChangesToResult(t *testing.T) {
	f := newFixture(t, idjag.Registration{ID: "corp", Issuer: idp, Policy: &idjag.Policy{}})
	r, err := f.v.Check(context.Background(), f.sign(t), idjag.Request{ClientID: ptr(client)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.v.Consume(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	r.User.Subject, r.JTI, r.ExpiresAt = "someone-else", "other-jti", r.ExpiresAt.Add(time.Hour)
	if err := f.v.Consume(context.Background(), r); wag.AsError(err).Reason != wag.ReasonReplay {
		t.Fatalf("%v; want replay: Consume must use the key fixed at Check", err)
	}
	if err := f.v.Consume(context.Background(), &idjag.Result{JTI: "x", ExpiresAt: f.now().Add(time.Minute)}); err == nil {
		t.Fatal("a Result not returned by Check was consumed")
	}
}

func mustJWKS(t *testing.T, k jose.JSONWebKey) []byte {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRequestChecksComeFirst(t *testing.T) {
	f := newFixture(t, idjag.Registration{ID: "corp", Issuer: idp, Policy: &idjag.Policy{}})
	_, err := f.v.Check(context.Background(), "not a jwt", idjag.Request{})
	we := wag.AsError(err)
	if we.Reason != idjag.ReasonClientAuthRequired || we.Code != wag.CodeInvalidClient || we.Actor != wag.ActorClient {
		t.Fatalf("%+v", we)
	}
	if !strings.Contains(we.ErrorDescription(), "client") {
		t.Fatalf("description %q", we.ErrorDescription())
	}
}

func TestTrustedEmailAndTenant(t *testing.T) {
	f := newFixture(t, idjag.Registration{ID: "corp", Issuer: idp, MultiTenant: true, Tenant: "t1", TrustEmail: true,
		Policy: &idjag.Policy{Claims: map[string][]string{"email": {"p@x.example"}}}})
	tok := f.sign(t, idjag.WithTenant("t1"), idjag.WithEmail("p@x.example"), idjag.WithClaims(map[string]any{"email_verified": true}))
	r, err := f.v.Verify(context.Background(), tok, idjag.Request{ClientID: ptr(client)})
	if err != nil {
		t.Fatal(err)
	}
	if r.User.Tenant != "t1" || r.Email != "p@x.example" || !r.EmailVerified {
		t.Fatalf("%+v", r)
	}
	if got, want := idjag.ReplayKey(r), wag.ReplayKey(idp, "tenant", "t1", r.JTI); got != want {
		t.Fatalf("replay key %s; want %s", got, want)
	}
}

func TestPolicyOnUntrustedEmailRefused(t *testing.T) {
	f := newFixture(t, idjag.Registration{ID: "corp", Issuer: idp, Policy: &idjag.Policy{}})
	pub, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{f.key.Public()}})
	ks, _ := keys.NewStatic(pub)
	for _, claim := range []string{"email", "email_verified", "aud_sub"} {
		_, err := idjag.New(idjag.Options{Issuer: as, Resources: []string{res}, DisableReplay: true, MaxLifetime: time.Minute},
			[]idjag.Registration{{ID: "a", Issuer: idp, Keys: ks, Policy: &idjag.Policy{Claims: map[string][]string{claim: {"x"}}}}})
		if err == nil || !strings.Contains(err.Error(), "policy_invalid") {
			t.Fatalf("%s: %v; want policy_invalid", claim, err)
		}
	}
}

func TestLongScopeIsLinear(t *testing.T) {
	f := newFixture(t, idjag.Registration{ID: "corp", Issuer: idp, Policy: &idjag.Policy{}})
	tok := f.sign(t, idjag.WithScope("a"))
	var b strings.Builder
	for i := 0; b.Len() < 400_000; i++ {
		b.WriteString("s")
		b.WriteString(strings.Repeat("x", i%7))
		b.WriteString(" ")
		b.WriteString("t" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26)) + " ")
	}
	start := time.Now()
	_, err := f.v.Check(context.Background(), tok, idjag.Request{ClientID: ptr(client), Scope: ptr(b.String())})
	if wag.AsError(err).Reason != wag.ReasonScopeNotAllowed {
		t.Fatalf("%v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("a 400 KB scope took %s", d)
	}
}

func TestDispatchSigned(t *testing.T) {
	f := newFixture(t, idjag.Registration{ID: "corp", Issuer: idp, Policy: &idjag.Policy{}})
	if got := idjag.Dispatch(f.sign(t)); got != "idjag" {
		t.Fatal(got)
	}
	if got := idjag.Dispatch("x.y"); got != "none" {
		t.Fatal(got)
	}
}

func TestPolicyRound3Rules(t *testing.T) {
	pk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	src, _ := keys.NewStatic(mustJWKS(t, jose.JSONWebKey{Key: pk, KeyID: "k1", Algorithm: "ES256"}))
	cases := map[string]idjag.Registration{
		"email_verified trusted": {TrustEmail: true, Policy: &idjag.Policy{Claims: map[string][]string{"email_verified": {"true"}}}},
		"empty scopes":           {Policy: &idjag.Policy{Scopes: []string{}}},
		"empty claim list":       {Policy: &idjag.Policy{Claims: map[string][]string{"groups": {}}}},
		"nil claim list":         {Policy: &idjag.Policy{Claims: map[string][]string{"groups": nil}}},
	}
	for name, reg := range cases {
		reg.ID, reg.Issuer, reg.Keys = "corp", idp, src
		_, err := idjag.New(idjag.Options{Issuer: as, Resources: []string{res}, DisableReplay: true,
			ClockSkew: 30 * time.Second, MaxLifetime: 300 * time.Second}, []idjag.Registration{reg})
		var ce *config.Error
		if !errors.As(err, &ce) || ce.Code != "policy_invalid" {
			t.Errorf("%s: %v; want policy_invalid", name, err)
		}
	}
}

// publicHTTPDiscovery serves one discovery document naming a non-loopback
// http jwks_uri and records every URL requested.
type publicHTTPDiscovery struct {
	mu   sync.Mutex
	urls []string
}

func (p *publicHTTPDiscovery) RoundTrip(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	p.urls = append(p.urls, r.URL.String())
	p.mu.Unlock()
	body := `{"issuer":"` + idp + `","jwks_uri":"http://idp.example.com/jwks"}`
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

func TestAllowLoopbackStillRefusesNonLoopbackHTTP(t *testing.T) {
	verifier := json.RawMessage(`{"issuer":"` + as + `","resources":["` + res + `"],"allow_loopback":true}`)
	store := replay.NewMemory(0)
	// Config time: a non-loopback http issuer or jwks_uri stays refused.
	for reg, code := range map[string]string{
		`{"id":"corp","issuer":"http://idp.example.com","discovery":"oauth","policy":{}}`:           "issuer_invalid",
		`{"id":"corp","issuer":"` + idp + `","jwks_uri":"http://idp.example.com/jwks","policy":{}}`: "keys_missing",
		`{"id":"corp","issuer":"http://127.0.0.1.nip.io","discovery":"oauth","policy":{}}`:          "issuer_invalid",
	} {
		_, err := idjag.FromConfig(verifier, []json.RawMessage{json.RawMessage(reg)}, config.Options{Replay: store})
		var ce *config.Error
		if !errors.As(err, &ce) || ce.Code != code {
			t.Errorf("%s: got %v, want %s", reg, err, code)
		}
	}
	// Fetch time: discovery naming a non-loopback http jwks_uri is
	// keys_unavailable, and that URL is never requested.
	rt := &publicHTTPDiscovery{}
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	v, err := idjag.FromConfig(verifier,
		[]json.RawMessage{json.RawMessage(`{"id":"corp","issuer":"` + idp + `","discovery":"oauth","policy":{}}`)},
		config.Options{Replay: store, HTTPClient: &http.Client{Transport: rt}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := idjag.Sign(jose.JSONWebKey{Key: pk, KeyID: "k1", Algorithm: "ES256"}, idp, "user-1", as, client, idjag.WithNow(now))
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Check(context.Background(), tok, idjag.Request{ClientID: ptr(client)})
	if wag.AsError(err).Reason != wag.ReasonKeysUnavailable {
		t.Fatalf("got %v, want keys_unavailable", err)
	}
	want := []string{"https://idp.example.com/.well-known/oauth-authorization-server"}
	if strings.Join(rt.urls, " ") != strings.Join(want, " ") {
		t.Fatalf("requested %v, want %v", rt.urls, want)
	}
}
