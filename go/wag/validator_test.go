package wag_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/internal/mockissuer"
	"github.com/cB-Sigma/oauth-wag/go/replay"
	"github.com/cB-Sigma/oauth-wag/go/wag"
	"github.com/cB-Sigma/oauth-wag/go/wag/keys"
)

const (
	asIssuer = "https://as.example.com"
	tokenURL = "https://as.example.com/token"
	wipURL   = "https://wip.example.com/issuers/acme"
	agentSub = "wimse://wip.example.com/issuers/acme/agent/agent_1"
)

type fixture struct {
	t      *testing.T
	wip    *mockissuer.Issuer
	v      *wag.Validator
	replay *replay.Memory
	now    time.Time
}

func newIssuer(t *testing.T, url string) *mockissuer.Issuer {
	t.Helper()
	wip, err := mockissuer.New(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return wip
}

func staticKeys(t *testing.T, wip *mockissuer.Issuer) keys.Source {
	t.Helper()
	ks, err := keys.NewStatic(wip.JWKS())
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// newFixture builds a validator trusting one mock issuer with static keys.
// mutate may adjust the registration and options.
func newFixture(t *testing.T, mutate func(*wag.Registration, *wag.Options)) *fixture {
	t.Helper()
	f := &fixture{t: t, wip: newIssuer(t, wipURL), replay: replay.NewMemory(0), now: time.Unix(1_800_000_000, 0)}
	f.wip.Now = func() time.Time { return f.now }
	f.replay.SetClock(func() time.Time { return f.now })
	reg := wag.Registration{Name: "acme", Issuer: wipURL, Keys: staticKeys(t, f.wip)}
	opt := wag.Options{Audiences: []string{asIssuer}, Replay: f.replay, Now: func() time.Time { return f.now }}
	if mutate != nil {
		mutate(&reg, &opt)
	}
	v, err := wag.New([]wag.Registration{reg}, opt)
	if err != nil {
		t.Fatal(err)
	}
	f.v = v
	return f
}

func (f *fixture) mint(overrides map[string]any) string {
	f.t.Helper()
	tok, err := f.wip.Mint(agentSub, asIssuer, overrides)
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func (f *fixture) sign(header, overrides map[string]any) string {
	f.t.Helper()
	h := f.wip.Header()
	for k, v := range header {
		if v == nil {
			delete(h, k)
		} else {
			h[k] = v
		}
	}
	c := f.wip.Claims(agentSub, asIssuer)
	for k, v := range overrides {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	tok, err := f.wip.Sign(h, c)
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func wantReason(t *testing.T, err error, code string, reason wag.Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s/%s, got success", code, reason)
	}
	var we *wag.Error
	if !errors.As(err, &we) {
		t.Fatalf("error is not *wag.Error: %v", err)
	}
	if we.Code != code || we.Reason != reason {
		t.Fatalf("got %s/%s (%v), want %s/%s", we.Code, we.Reason, err, code, reason)
	}
	if we.ErrorDescription() == "" {
		t.Fatal("empty error description")
	}
}

func TestValidGrant(t *testing.T) {
	f := newFixture(t, nil)
	tok := f.mint(map[string]any{
		"tenant": "iss_acme", "workspace": "wrkspc_1", "agent_id": "agent_1",
		"platform": "managed_agents", "scope": "tickets:read tickets:read comments:write",
		"nickname": strings.Repeat("n", 100),
	})
	g, err := f.v.Validate(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if g.Registration != "acme" || g.Subject != agentSub || g.Audience != asIssuer {
		t.Fatalf("unexpected grant %+v", g)
	}
	if g.Agent != (wag.AgentKey{Issuer: wipURL, Subject: agentSub}) {
		t.Fatalf("agent key %+v", g.Agent)
	}
	if g.Workspace != "wrkspc_1" || g.AgentID != "agent_1" || g.Platform != "managed_agents" {
		t.Fatalf("optional claims %+v", g)
	}
	if !g.ScopePresent || strings.Join(g.Scope, " ") != "tickets:read comments:write" {
		t.Fatalf("scope %v", g.Scope)
	}
	if len([]rune(g.Nickname)) != 64 {
		t.Fatalf("nickname not truncated: %d", len(g.Nickname))
	}
	if g.Algorithm != "ES256" || g.KeyID == "" {
		t.Fatalf("alg/kid %s %s", g.Algorithm, g.KeyID)
	}
}

func TestAudienceForms(t *testing.T) {
	f := newFixture(t, func(_ *wag.Registration, o *wag.Options) { o.Audiences = append(o.Audiences, tokenURL) })
	for _, aud := range []any{asIssuer, []string{asIssuer}, tokenURL, []string{tokenURL}} {
		if _, err := f.v.Validate(context.Background(), f.mint(map[string]any{"aud": aud})); err != nil {
			t.Fatalf("aud %v: %v", aud, err)
		}
	}
	cases := []struct {
		aud    any
		reason wag.Reason
	}{
		{[]string{asIssuer, "https://other.example"}, wag.ReasonAudMismatch},
		{[]string{asIssuer, asIssuer}, wag.ReasonAudMismatch},
		{"", wag.ReasonAudMismatch},
		{[]string{}, wag.ReasonClaimInvalid},
		{"https://other.example", wag.ReasonAudMismatch},
		{asIssuer + "/", wag.ReasonAudMismatch},
		{42, wag.ReasonClaimInvalid},
		{nil, wag.ReasonClaimMissing},
	}
	for _, c := range cases {
		_, err := f.v.Validate(context.Background(), f.mint(map[string]any{"aud": c.aud}))
		wantReason(t, err, wag.CodeInvalidGrant, c.reason)
	}
}

func TestTyp(t *testing.T) {
	f := newFixture(t, nil)
	for _, typ := range []string{"oauth-wag+jwt", "OAuth-WAG+JWT", "application/oauth-wag+jwt"} {
		if _, err := f.v.Validate(context.Background(), f.sign(map[string]any{"typ": typ}, nil)); err != nil {
			t.Fatalf("typ %q: %v", typ, err)
		}
	}
	for _, typ := range []any{nil, "JWT", "at+jwt", "oauth-id-jag+jwt", 7} {
		_, err := f.v.Validate(context.Background(), f.sign(map[string]any{"typ": typ}, nil))
		wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonTypInvalid)
	}
}

func TestAlgorithms(t *testing.T) {
	f := newFixture(t, nil)
	for _, alg := range []string{"none", "HS256"} {
		_, err := f.v.Validate(context.Background(), f.sign(map[string]any{"alg": alg}, nil))
		wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonAlgNotAllowed)
	}

	// Registration allows only EdDSA; an ES256 grant is refused even though
	// the key exists.
	f2 := newFixture(t, func(r *wag.Registration, _ *wag.Options) { r.Algorithms = []string{"EdDSA"} })
	_, err := f2.v.Validate(context.Background(), f2.mint(nil))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonAlgNotAllowed)

	// EdDSA works when allowed and the key is published.
	f3 := newFixture(t, nil)
	if _, err := f3.wip.AddKey("EdDSA"); err != nil {
		t.Fatal(err)
	}
	v, err := wag.New([]wag.Registration{{Name: "acme", Issuer: wipURL, Keys: staticKeys(t, f3.wip), Algorithms: []string{"EdDSA", "ES256"}}},
		wag.Options{Audiences: []string{asIssuer}, DisableReplay: true, Now: func() time.Time { return f3.now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate(context.Background(), f3.mint(nil)); err != nil {
		t.Fatalf("EdDSA: %v", err)
	}

	// Header alg ES256 but kid names the EdDSA key: key does not fit.
	edKid := f3.wip.ActiveKID()
	_, err = v.Validate(context.Background(), signWithKeyButKid(t, f3, "mock-es256-1", edKid))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonKeyNotFound)

	for _, bad := range [][]string{{"none"}, {"HS256"}, {"RS1"}} {
		_, err := wag.New([]wag.Registration{{Name: "x", Issuer: wipURL, Keys: staticKeys(t, f.wip), Algorithms: bad}}, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true})
		if err == nil {
			t.Fatalf("algorithm %v accepted at config time", bad)
		}
	}
}

func TestIssuerAndTenantMatching(t *testing.T) {
	f := newFixture(t, nil)
	other := newIssuer(t, "https://evil.example.com")
	tok, err := other.Mint(agentSub, asIssuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.v.Validate(context.Background(), tok)
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonIssuerUnknown)

	// Same signing key, issuer differing only by trailing slash or case.
	for _, iss := range []string{wipURL + "/", strings.ToUpper(wipURL)} {
		_, err := f.v.Validate(context.Background(), f.mint(map[string]any{"iss": iss}))
		wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonIssuerUnknown)
	}

	// Shared issuer with tenant pins.
	shared := newIssuer(t, "https://identity.example.com/agents")
	ks := staticKeys(t, shared)
	now := time.Now()
	v, err := wag.New([]wag.Registration{
		{Name: "a", Issuer: shared.IssuerURL(), Keys: ks, Tenant: &wag.TenantPin{Claim: "tenant", Value: "org_a"}},
		{Name: "b", Issuer: shared.IssuerURL(), Keys: ks, Tenant: &wag.TenantPin{Claim: "tenant", Value: "org_b"}},
	}, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	shared.Now = func() time.Time { return now }
	tok, _ = shared.Mint("agent/1", asIssuer, map[string]any{"tenant": "org_b"})
	g, err := v.Validate(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if g.Registration != "b" || g.Agent.Tenant != "org_b" {
		t.Fatalf("matched %s %+v", g.Registration, g.Agent)
	}
	for _, tenant := range []any{"org_c", nil, 1, "ORG_B"} {
		tok, _ := shared.Mint("agent/1", asIssuer, map[string]any{"tenant": tenant})
		_, err := v.Validate(context.Background(), tok)
		wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonTenantUnknown)
	}
}

func TestRegistrationRules(t *testing.T) {
	wip := newIssuer(t, wipURL)
	ks := staticKeys(t, wip)
	aud := wag.Options{Audiences: []string{asIssuer}, DisableReplay: true}
	bad := map[string][]wag.Registration{
		"http issuer":       {{Name: "a", Issuer: "http://wip.example.com", Keys: ks}},
		"query issuer":      {{Name: "a", Issuer: wipURL + "?x=1", Keys: ks}},
		"fragment issuer":   {{Name: "a", Issuer: wipURL + "#f", Keys: ks}},
		"no keys":           {{Name: "a", Issuer: wipURL}},
		"duplicate name":    {{Name: "a", Issuer: wipURL, Keys: ks}, {Name: "a", Issuer: "https://b.example", Keys: ks}},
		"shared no pin":     {{Name: "a", Issuer: wipURL, Keys: ks}, {Name: "b", Issuer: wipURL, Keys: ks, Tenant: &wag.TenantPin{Claim: "tenant", Value: "x"}}},
		"shared diff claim": {{Name: "a", Issuer: wipURL, Keys: ks, Tenant: &wag.TenantPin{Claim: "tenant", Value: "x"}}, {Name: "b", Issuer: wipURL, Keys: ks, Tenant: &wag.TenantPin{Claim: "org", Value: "y"}}},
		"shared same value": {{Name: "a", Issuer: wipURL, Keys: ks, Tenant: &wag.TenantPin{Claim: "tenant", Value: "x"}}, {Name: "b", Issuer: wipURL, Keys: ks, Tenant: &wag.TenantPin{Claim: "tenant", Value: "x"}}},
		"reserved claim":    {{Name: "a", Issuer: wipURL, Keys: ks, Tenant: &wag.TenantPin{Claim: "sub", Value: "x"}}},
		"tag without pin":   {{Name: "a", Issuer: wipURL, Keys: ks, Profile: wag.ProfileClaudeTag}},
		"bad profile":       {{Name: "a", Issuer: wipURL, Keys: ks, Profile: "other"}},
		"lifetime too long": {{Name: "a", Issuer: wipURL, Keys: ks, MaxAssertionLifetime: 2 * time.Hour}},
	}
	for name, regs := range bad {
		if _, err := wag.New(regs, aud); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := wag.New(nil, wag.Options{}); err == nil {
		t.Error("no audience accepted")
	}
	if _, err := wag.New(nil, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true, ClockSkew: 2 * time.Minute}); err == nil {
		t.Error("skew above 60s accepted")
	}
}

func TestTimeChecks(t *testing.T) {
	f := newFixture(t, nil)
	now := f.now.Unix()
	cases := []struct {
		name   string
		claims map[string]any
		reason wag.Reason
	}{
		{"expired", map[string]any{"iat": now - 200, "exp": now - 60}, wag.ReasonExpired},
		{"exp == now-skew", map[string]any{"iat": now - 100, "exp": now - 30}, wag.ReasonExpired},
		{"nbf future", map[string]any{"nbf": now + 60}, wag.ReasonNotYetValid},
		{"iat future", map[string]any{"iat": now + 60, "exp": now + 90}, wag.ReasonNotYetValid},
		{"lifetime", map[string]any{"iat": now, "exp": now + 301}, wag.ReasonLifetimeExceeded},
		{"exp before iat", map[string]any{"iat": now, "exp": now - 1}, wag.ReasonClaimInvalid},
		{"exp equals iat", map[string]any{"iat": now + 5, "exp": now + 5}, wag.ReasonClaimInvalid},
		{"exp missing", map[string]any{"exp": nil}, wag.ReasonClaimMissing},
		{"iat missing", map[string]any{"iat": nil}, wag.ReasonClaimMissing},
		{"exp string", map[string]any{"exp": "1800000045"}, wag.ReasonClaimInvalid},
		{"exp negative", map[string]any{"exp": -1}, wag.ReasonClaimInvalid},
		{"nbf string", map[string]any{"nbf": "x"}, wag.ReasonClaimInvalid},
	}
	for _, c := range cases {
		_, err := f.v.Validate(context.Background(), f.mint(c.claims))
		if err == nil {
			t.Fatalf("%s: accepted", c.name)
		}
		var we *wag.Error
		errors.As(err, &we)
		if we.Reason != c.reason {
			t.Errorf("%s: reason %s, want %s (%v)", c.name, we.Reason, c.reason, err)
		}
	}
	// Within skew: expired 29s ago is still accepted with the default 30s skew.
	if _, err := f.v.Validate(context.Background(), f.mint(map[string]any{"iat": now - 100, "exp": now - 29})); err != nil {
		t.Fatalf("within skew: %v", err)
	}
	// No nbf is fine.
	if _, err := f.v.Validate(context.Background(), f.mint(map[string]any{"nbf": nil})); err != nil {
		t.Fatalf("no nbf: %v", err)
	}
}

func TestRequiredClaims(t *testing.T) {
	f := newFixture(t, nil)
	cases := []struct {
		claims map[string]any
		reason wag.Reason
	}{
		{map[string]any{"sub": nil}, wag.ReasonClaimMissing},
		{map[string]any{"sub": ""}, wag.ReasonClaimInvalid},
		{map[string]any{"sub": 5}, wag.ReasonClaimInvalid},
		{map[string]any{"sub": strings.Repeat("s", 2000)}, wag.ReasonClaimInvalid},
		{map[string]any{"jti": nil}, wag.ReasonClaimMissing},
		{map[string]any{"jti": ""}, wag.ReasonClaimInvalid},
		{map[string]any{"jti": strings.Repeat("j", 300)}, wag.ReasonClaimInvalid},
		{map[string]any{"cnf": map[string]any{"jkt": "x"}}, wag.ReasonCnfUnsupported},
		{map[string]any{"scope": 3}, wag.ReasonClaimInvalid},
	}
	for _, c := range cases {
		_, err := f.v.Validate(context.Background(), f.mint(c.claims))
		wantReason(t, err, wag.CodeInvalidGrant, c.reason)
	}
	// A JSON null for nbf (a known optional claim) is refused.
	tok := nullClaim(t, f, "nbf")
	_, err := f.v.Validate(context.Background(), tok)
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonClaimInvalid)
}

func nullClaim(t *testing.T, f *fixture, name string) string {
	t.Helper()
	c := f.wip.Claims(agentSub, asIssuer)
	c[name] = "__NULL__"
	payload := []byte(strings.Replace(mustJSON(t, c), `"__NULL__"`, "null", 1))
	h := f.wip.Header()
	tok, err := f.wip.SignRaw(h, []byte(mustJSON(t, h)), payload)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestMalformed(t *testing.T) {
	f := newFixture(t, nil)
	h := f.wip.Header()
	hj := []byte(mustJSON(t, h))
	dup := []byte(`{"iss":"` + wipURL + `","iss":"https://evil.example","sub":"s","aud":"` + asIssuer + `","iat":1800000000,"exp":1800000030,"jti":"x"}`)
	dupTok, _ := f.wip.SignRaw(h, hj, dup)
	trailing, _ := f.wip.SignRaw(h, hj, []byte(`{"iss":"`+wipURL+`"} {}`))
	arr, _ := f.wip.SignRaw(h, hj, []byte(`[1]`))
	for name, tok := range map[string]string{
		"empty":       "",
		"two parts":   "a.b",
		"jwe":         "a.b.c.d.e",
		"bad base64":  "!!.b.c",
		"dup claims":  dupTok,
		"trailing":    trailing,
		"array":       arr,
		"huge":        strings.Repeat("a", wag.MaxAssertionBytes) + ".b.c",
		"no alg":      "eyJ0eXAiOiJvYXV0aC13YWcrand0In0.e30.",
		"no iss":      f.mint(map[string]any{"iss": nil}),
		"bad payload": strings.Join([]string{strings.Split(f.mint(nil), ".")[0], "!!!", "sig"}, "."),
	} {
		_, err := f.v.Validate(context.Background(), tok)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		var we *wag.Error
		if !errors.As(err, &we) || we.Code != wag.CodeInvalidGrant {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := f.v.Validate(context.Background(), f.sign(map[string]any{"crit": []string{"exp"}}, nil))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonCritUnsupported)
}

func TestSignature(t *testing.T) {
	f := newFixture(t, nil)
	tok := f.mint(nil)
	parts := strings.Split(tok, ".")
	// Tamper with the payload: same header and signature, different sub.
	other := f.mint(map[string]any{"sub": "agent/other"})
	tampered := parts[0] + "." + strings.Split(other, ".")[1] + "." + parts[2]
	_, err := f.v.Validate(context.Background(), tampered)
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonSignatureInvalid)

	// Signed by a key the issuer never published.
	kid, err := f.wip.AddUnlistedKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.v.Validate(context.Background(), f.sign(map[string]any{"kid": kid}, nil))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonKeyNotFound)

	// Unpublished key reusing the published kid: signature fails.
	_, err = f.v.Validate(context.Background(), signWithKeyButKid(t, f, kid, f.wip.ActiveKID()))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonSignatureInvalid)

	// Without kid: accepted when exactly one key fits.
	if _, err := f.v.Validate(context.Background(), f.sign(map[string]any{"kid": nil}, nil)); err != nil {
		t.Fatalf("no kid, one key: %v", err)
	}
	// Keys in the header are ignored: a jwk header pointing at an attacker
	// key does not help.
	_, err = f.v.Validate(context.Background(), f.sign(map[string]any{"kid": kid, "jku": "https://evil.example/jwks"}, nil))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonMalformed)
}

// signWithKeyButKid signs with the key named signKid but labels the header
// with headerKid.
func signWithKeyButKid(t *testing.T, f *fixture, signKid, headerKid string) string {
	t.Helper()
	h := map[string]any{"alg": "ES256", "kid": signKid}
	tok, err := f.wip.SignRaw(h, []byte(mustJSON(t, map[string]any{"typ": "oauth-wag+jwt", "alg": "ES256", "kid": headerKid})), []byte(mustJSON(t, f.wip.Claims(agentSub, asIssuer))))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestReplay(t *testing.T) {
	f := newFixture(t, nil)
	tok := f.mint(nil)
	if _, err := f.v.Validate(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	_, err := f.v.Validate(context.Background(), tok)
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonReplay)

	// Same jti, freshly signed, is still a replay.
	_, err = f.v.Validate(context.Background(), f.mint(map[string]any{"jti": mustClaim(t, tok, "jti")}))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonReplay)

	// Concurrent presentations: exactly one wins.
	tok = f.mint(nil)
	var ok int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.v.Validate(context.Background(), tok); err == nil {
				atomic.AddInt32(&ok, 1)
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d concurrent successes", ok)
	}

	// Cache failure fails closed.
	f2 := newFixture(t, func(_ *wag.Registration, o *wag.Options) { o.Replay = failingCache{} })
	_, err = f2.v.Validate(context.Background(), f2.mint(nil))
	wantReason(t, err, wag.CodeTemporarilyUnavailable, wag.ReasonReplayUnavailable)
}

type failingCache struct{}

func (failingCache) Claim(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("down")
}

func TestAudTenant(t *testing.T) {
	f := newFixture(t, nil)
	_, err := f.v.Validate(context.Background(), f.mint(map[string]any{"aud_tenant": "acme-prod"}))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonAudTenantInvalid)

	f2 := newFixture(t, func(r *wag.Registration, _ *wag.Options) { r.AudTenants = []string{"acme-prod", "acme-sandbox"} })
	g, err := f2.v.Validate(context.Background(), f2.mint(map[string]any{"aud_tenant": "acme-sandbox"}))
	if err != nil || g.AudTenant != "acme-sandbox" {
		t.Fatalf("%v %+v", err, g)
	}
	for _, v := range []any{nil, "other", ""} {
		_, err := f2.v.Validate(context.Background(), f2.mint(map[string]any{"aud_tenant": v}))
		wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonAudTenantInvalid)
	}
}

func TestClaudeTagProfile(t *testing.T) {
	tag := newIssuer(t, "https://identity.example.com/agents")
	now := time.Unix(1_800_000_000, 0)
	tag.Now = func() time.Time { return now }
	v, err := wag.New([]wag.Registration{{
		Name: "tag", Issuer: tag.IssuerURL(), Keys: staticKeys(t, tag), Profile: wag.ProfileClaudeTag,
		Tenant: &wag.TenantPin{Claim: "tenant", Value: "org_1"},
	}}, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"tenant": "org_1", "exp": now.Add(10 * time.Minute).Unix()}
	for _, typ := range []any{nil, "JWT", "oauth-wag+jwt"} {
		h := tag.Header()
		if typ == nil {
			delete(h, "typ")
		} else {
			h["typ"] = typ
		}
		c := tag.Claims("wimse://identity.example.com/org/org_1/agent/a1", asIssuer)
		for k, v := range claims {
			c[k] = v
		}
		tok, _ := tag.Sign(h, c)
		if _, err := v.Validate(context.Background(), tok); err != nil {
			t.Fatalf("typ %v: %v", typ, err)
		}
	}
	h := tag.Header()
	h["typ"] = "at+jwt"
	c := tag.Claims("x", asIssuer)
	c["tenant"] = "org_1"
	tok, _ := tag.Sign(h, c)
	_, err = v.Validate(context.Background(), tok)
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonTypInvalid)

	// The default profile refuses a 10-minute assertion.
	f := newFixture(t, nil)
	_, err = f.v.Validate(context.Background(), f.mint(map[string]any{"exp": f.now.Add(10 * time.Minute).Unix()}))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonLifetimeExceeded)
}

// TestRemoteKeyRotation runs the issuer behind a TLS server and checks
// discovery, refetch on an unknown kid, and the refetch rate limit.
func TestRemoteKeyRotation(t *testing.T) {
	var wip *mockissuer.Issuer
	var fetches int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/jwks.json") {
			atomic.AddInt32(&fetches, 1)
		}
		wip.Handler().ServeHTTP(w, r)
	}))
	defer srv.Close()
	wip = newIssuer(t, srv.URL+"/issuers/acme")
	clock := time.Now()
	now := func() time.Time { return clock }
	wip.Now = now

	src, err := keys.NewRemote(keys.RemoteOptions{Issuer: wip.IssuerURL(), Discovery: true, HTTPClient: srv.Client(), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	v, err := wag.New([]wag.Registration{{Name: "acme", Issuer: wip.IssuerURL(), Keys: src}},
		wag.Options{Audiences: []string{asIssuer}, DisableReplay: true, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	mint := func() string {
		tok, err := wip.Mint("agent/1", asIssuer, nil)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	if _, err := v.Validate(context.Background(), mint()); err != nil {
		t.Fatal(err)
	}

	// Rotate: new kid is unknown to the cache; the validator refetches
	// once the rate limit allows.
	if _, err := wip.Rotate(true); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(keys.DefaultMinRefetchInterval)
	if _, err := v.Validate(context.Background(), mint()); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	before := atomic.LoadInt32(&fetches)

	// A flood of unknown kids within the rate limit causes no fetches.
	unlisted, _ := wip.AddUnlistedKey("ES256")
	for i := 0; i < 20; i++ {
		h := wip.Header()
		h["kid"] = unlisted
		tok, _ := wip.Sign(h, wip.Claims("agent/1", asIssuer))
		_, err := v.Validate(context.Background(), tok)
		wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonKeyNotFound)
	}
	if got := atomic.LoadInt32(&fetches); got != before {
		t.Fatalf("unknown kid flood caused %d fetches", got-before)
	}
}

func TestDiscoveryIssuerMismatch(t *testing.T) {
	wip := newIssuer(t, "https://placeholder.example")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "openid-configuration") {
			_, _ = w.Write([]byte(`{"issuer":"https://attacker.example","jwks_uri":"https://attacker.example/jwks"}`))
			return
		}
		_, _ = w.Write(wip.JWKS())
	}))
	defer srv.Close()
	src, err := keys.NewRemote(keys.RemoteOptions{Issuer: srv.URL + "/iss", Discovery: true, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Keys(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "names issuer") {
		t.Fatalf("expected issuer mismatch, got %v", err)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustClaim(t *testing.T, tok, name string) string {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	s, _ := m[name].(string)
	return s
}

func TestCheckDoesNotConsume(t *testing.T) {
	f := newFixture(t, nil)
	tok := f.mint(nil)
	g, err := f.v.Check(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Check(context.Background(), tok); err != nil {
		t.Fatalf("second Check: %v", err)
	}
	if err := f.v.Consume(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	wantReason(t, f.v.Consume(context.Background(), g), wag.CodeInvalidGrant, wag.ReasonReplay)
}

// TestCheckOrder pins a few orderings of the shared contract.
func TestCheckOrder(t *testing.T) {
	f := newFixture(t, nil)
	// typ before alg.
	// typ JWT passes step 2 (decided after the issuer match), so alg none
	// fails first at step 3.
	_, err := f.v.Validate(context.Background(), f.sign(map[string]any{"typ": "JWT", "alg": "none"}, nil))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonAlgNotAllowed)
	_, err = f.v.Validate(context.Background(), f.sign(map[string]any{"typ": "at+jwt", "alg": "none"}, nil))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonTypInvalid)
	// alg before crit.
	_, err = f.v.Validate(context.Background(), f.sign(map[string]any{"alg": "HS256", "crit": []string{"x"}}, nil))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonAlgNotAllowed)
	// unknown issuer before signature.
	_, err = f.v.Validate(context.Background(), f.sign(nil, map[string]any{"iss": "https://other.example"}))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonIssuerUnknown)
	// cnf before aud mismatch, aud before expiry.
	_, err = f.v.Validate(context.Background(), f.mint(map[string]any{"cnf": map[string]any{}, "aud": "https://x.example"}))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonCnfUnsupported)
	_, err = f.v.Validate(context.Background(), f.mint(map[string]any{"aud": "https://x.example", "exp": f.now.Unix() - 100, "iat": f.now.Unix() - 120}))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonAudMismatch)
}

// Regression tests for review findings.

func TestReplayRequired(t *testing.T) {
	wip := newIssuer(t, wipURL)
	_, err := wag.New([]wag.Registration{{Name: "a", Issuer: wipURL, Keys: staticKeys(t, wip)}}, wag.Options{Audiences: []string{asIssuer}})
	if err == nil {
		t.Fatal("validator without replay cache accepted")
	}
}

func TestClaudeTagTenantMustBeTenantClaimAndBindSubject(t *testing.T) {
	tag := newIssuer(t, "https://identity.example.com/agents")
	ks := staticKeys(t, tag)
	for _, claim := range []string{"platform", "agent_id", "slack_workspace_id"} {
		_, err := wag.New([]wag.Registration{{Name: "t", Issuer: tag.IssuerURL(), Keys: ks, Profile: wag.ProfileClaudeTag,
			Tenant: &wag.TenantPin{Claim: claim, Value: "x"}}}, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true})
		if err == nil {
			t.Fatalf("claude-tag pin on %q accepted", claim)
		}
	}
	now := time.Unix(1_800_000_000, 0)
	tag.Now = func() time.Time { return now }
	v, err := wag.New([]wag.Registration{{Name: "t", Issuer: tag.IssuerURL(), Keys: ks, Profile: wag.ProfileClaudeTag,
		Tenant: &wag.TenantPin{Claim: "tenant", Value: "org_1"}}}, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// tenant says org_1 but sub belongs to org_2.
	tok, _ := tag.Mint("wimse://identity.example.com/org/org_2/agent/a", asIssuer, map[string]any{"tenant": "org_1"})
	_, err = v.Validate(context.Background(), tok)
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonAgentNotAllowed)
	tok, _ = tag.Mint("wimse://identity.example.com/org/org_1/agent/a", asIssuer, map[string]any{"tenant": "org_1"})
	if _, err := v.Validate(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
}

func TestHeaderHardening(t *testing.T) {
	f := newFixture(t, nil)
	for _, p := range []string{"jku", "jwk", "x5u", "x5c", "b64"} {
		_, err := f.v.Validate(context.Background(), f.sign(map[string]any{p: "x"}, nil))
		wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonMalformed)
	}
	// Non-ASCII typ that lowercases to ASCII.
	_, err := f.v.Validate(context.Background(), f.sign(map[string]any{"typ": "applİcation/oauth-wag+jwt"}, nil))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonTypInvalid)
	// Line breaks inside a segment.
	tok := f.mint(nil)
	_, err = f.v.Validate(context.Background(), tok[:10]+"\n"+tok[10:])
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonMalformed)
	// Trailing garbage after the claims object.
	h := f.wip.Header()
	c := mustJSON(t, f.wip.Claims(agentSub, asIssuer))
	for _, tail := range []string{"}", "]", " x"} {
		tok, _ := f.wip.SignRaw(h, []byte(mustJSON(t, h)), []byte(c+tail))
		_, err := f.v.Validate(context.Background(), tok)
		wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonMalformed)
	}
	// Non-string nickname.
	_, err = f.v.Validate(context.Background(), f.mint(map[string]any{"nickname": 5}))
	wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonClaimInvalid)
}

func TestErrorDescriptionsAreSafe(t *testing.T) {
	f := newFixture(t, nil)
	hj := mustJSON(t, map[string]any{"typ": "oauth-wag+jwt", "alg": "ES256\"\\ é" + strings.Repeat("x", 1000)})
	tok, _ := f.wip.SignRaw(map[string]any{"alg": "none"}, []byte(hj), []byte(mustJSON(t, f.wip.Claims(agentSub, asIssuer))))
	_, err := f.v.Validate(context.Background(), tok)
	var we *wag.Error
	if !errors.As(err, &we) {
		t.Fatal(err)
	}
	for _, r := range we.ErrorDescription() {
		if r == '"' || r == '\\' || r < 0x20 || r > 0x7e {
			t.Fatalf("description has character %q: %s", r, we.ErrorDescription())
		}
	}
	if len(we.ErrorDescription()) > 200 {
		t.Fatal("description echoes input")
	}
}

func TestRegistrationsAreCopies(t *testing.T) {
	f := newFixture(t, func(r *wag.Registration, _ *wag.Options) { r.AudTenants = []string{"a"} })
	r, _ := f.v.Registration("acme")
	r.AudTenants[0] = "changed"
	r2, _ := f.v.Registration("acme")
	if r2.AudTenants[0] != "a" {
		t.Fatal("registration aliasing")
	}
}

func TestKeySourceIssuerMustMatch(t *testing.T) {
	src, err := keys.NewRemote(keys.RemoteOptions{Issuer: "https://other.example", Discovery: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = wag.New([]wag.Registration{{Name: "a", Issuer: wipURL, Keys: src}}, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true})
	if err == nil {
		t.Fatal("mismatched key source accepted")
	}
}

func TestReplayKeyUnambiguous(t *testing.T) {
	a := wag.ReplayKey("i", "t", "a", "b\x00J")
	b := wag.ReplayKey("i", "t", "a\x00b", "J")
	if a == b {
		t.Fatal("collision")
	}
}

func TestSecondReviewFixes(t *testing.T) {
	// Typed nil key source.
	var rem *keys.Remote
	if _, err := wag.New([]wag.Registration{{Name: "a", Issuer: wipURL, Keys: rem}}, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true}); err == nil {
		t.Fatal("typed nil key source accepted")
	}
	// Consume after expiry reports expired.
	f := newFixture(t, nil)
	g, err := f.v.Check(context.Background(), f.mint(nil))
	if err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Hour)
	wantReason(t, f.v.Consume(context.Background(), g), wag.CodeInvalidGrant, wag.ReasonExpired)
	if f.v.Consume(context.Background(), nil) == nil {
		t.Fatal("nil grant consumed")
	}
	// http issuers only with the explicit dev switch.
	wip := newIssuer(t, "http://localhost:9999/iss")
	reg := []wag.Registration{{Name: "a", Issuer: wip.IssuerURL(), Keys: staticKeys(t, wip)}}
	if _, err := wag.New(reg, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true}); err == nil {
		t.Fatal("http issuer accepted without switch")
	}
	if _, err := wag.New(reg, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true, InsecureAllowHTTPIssuers: true}); err != nil {
		t.Fatal(err)
	}
}

func TestClaudeTagSubjectShape(t *testing.T) {
	tag := newIssuer(t, "https://identity.example.com/agents")
	now := time.Unix(1_800_000_000, 0)
	tag.Now = func() time.Time { return now }
	v, err := wag.New([]wag.Registration{{Name: "t", Issuer: tag.IssuerURL(), Keys: staticKeys(t, tag), Profile: wag.ProfileClaudeTag,
		Tenant: &wag.TenantPin{Claim: "tenant", Value: "org_1"}}}, wag.Options{Audiences: []string{asIssuer}, DisableReplay: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{
		"wimse://identity.example.com/org/org_1/agent/",
		"wimse://identity.example.com/org/org_1/agent/../../org_2/agent/a",
		"wimse://identity.example.com/org/org_1/agent/a/b",
	} {
		tok, _ := tag.Mint(sub, asIssuer, map[string]any{"tenant": "org_1"})
		_, err := v.Validate(context.Background(), tok)
		wantReason(t, err, wag.CodeInvalidGrant, wag.ReasonAgentNotAllowed)
	}
}
