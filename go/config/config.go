// Package config builds a wag.Validator from the JSON configuration shape used by
// the oauth-wag test vectors and the other oauth-wag libraries, with configuration
// errors reported in the order of docs/design.md section 3.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/wag"
	"github.com/cB-Sigma/oauth-wag/go/wag/keys"
)

const (
	// ClaudeTagIssuer is the shared issuer of the Claude Tag compatibility profile.
	ClaudeTagIssuer = "https://identity.anthropic.com/agents"
	// ClaudeTagJWKS is its JWK Set.
	ClaudeTagJWKS = "https://identity.anthropic.com/agents/jwks.json"
)

// Error is a configuration error with a contract code, e.g. "policy_issuer_only".
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

func cerr(code, format string, a ...any) error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// Options are the parts of a verifier that are not configuration data.
type Options struct {
	// HTTPClient fetches keys (default: https only, no redirects, 5 s timeout).
	HTTPClient *http.Client
	// Replay is the single-use jti store. Required.
	Replay wag.ReplayCache
	// Now overrides the clock.
	Now func() time.Time
}

// decode parses one JSON object, refusing duplicate member names at any depth
// and trailing data.
func decode(raw json.RawMessage) (map[string]any, error) {
	if err := noDuplicates(raw); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not an object")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the JSON object")
	}
	return m, nil
}

// noDuplicates walks the token stream and fails on a repeated member name.
func noDuplicates(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				name, _ := k.(string)
				if seen[name] {
					return fmt.Errorf("duplicate member %q", name)
				}
				seen[name] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		case json.Delim('['):
			for d.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	return walk()
}

// integer accepts JSON integers and integral numbers such as 30.0.
func integer(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	if i, err := n.Int64(); err == nil {
		return i, true
	}
	f, err := n.Float64()
	if err != nil || f != math.Trunc(f) || math.Abs(f) >= 9e15 {
		return 0, false
	}
	return int64(f), true
}

func strList(v any) ([]string, bool) {
	a, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(a))
	for _, x := range a {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// secs converts whole seconds to a Duration, saturating instead of overflowing.
func secs(n int64) time.Duration {
	if n > int64(math.MaxInt64/time.Second) {
		return math.MaxInt64
	}
	return time.Duration(n) * time.Second
}

// New builds a Validator from a verifier object and registration objects.
func New(verifier json.RawMessage, registrations []json.RawMessage, opt Options) (*wag.Validator, error) {
	v, err := decode(verifier)
	if err != nil {
		return nil, cerr("verifier_invalid", "verifier is not a JSON object")
	}
	known := map[string]bool{"issuer": true, "token_endpoint": true, "clock_skew": true, "max_lifetime": true,
		"require_resource": true, "key_cache_ttl": true, "key_refetch_interval": true}
	for k, x := range v {
		if !known[k] {
			return nil, cerr("verifier_invalid", "unknown verifier field %s", k)
		}
		if x == nil && k != "token_endpoint" {
			return nil, cerr("verifier_invalid", "%s must not be null", k)
		}
	}
	issuer, _ := v["issuer"].(string)
	if err := wag.CheckURL(issuer, true, false); err != nil {
		return nil, cerr("issuer_invalid", "issuer: %v", err)
	}
	auds := []string{issuer}
	if te, ok := v["token_endpoint"]; ok && te != nil {
		s, ok := te.(string)
		if !ok || wag.CheckURL(s, true, false) != nil {
			return nil, cerr("issuer_invalid", "token_endpoint is not a valid URL")
		}
		auds = append(auds, s)
	}
	num := func(k string, def int64) (int64, error) {
		x, ok := v[k]
		if !ok {
			return def, nil
		}
		n, ok := integer(x)
		if !ok {
			return 0, cerr("verifier_invalid", "%s must be an integer", k)
		}
		return n, nil
	}
	skew, err := num("clock_skew", 30)
	if err != nil {
		return nil, err
	}
	maxLife, err := num("max_lifetime", 300)
	if err != nil {
		return nil, err
	}
	cacheTTL, err := num("key_cache_ttl", 300)
	if err != nil {
		return nil, err
	}
	refetch, err := num("key_refetch_interval", 30)
	if err != nil {
		return nil, err
	}
	reqRes := false
	if x, ok := v["require_resource"]; ok {
		b, ok := x.(bool)
		if !ok {
			return nil, cerr("verifier_invalid", "require_resource must be a boolean")
		}
		reqRes = b
	}
	if skew < 0 || skew > 60 || maxLife < 1 || cacheTTL < 1 || refetch < 1 {
		return nil, cerr("verifier_invalid", "clock_skew 0-60, max_lifetime, key_cache_ttl and key_refetch_interval >= 1")
	}
	if opt.Replay == nil {
		return nil, cerr("verifier_invalid", "a replay store is required")
	}
	client := opt.HTTPClient
	if client == nil {
		client = keys.DefaultHTTPClient()
	}

	var regs []wag.Registration
	for _, raw := range registrations {
		r, err := registration(raw, maxLife, cacheTTL, refetch, client, opt.Now)
		if err != nil {
			return nil, err
		}
		regs = append(regs, *r)
	}
	wopt := wag.Options{Audiences: auds, ClockSkew: secs(skew), Replay: opt.Replay, Now: opt.Now, RequireResource: reqRes}
	if skew == 0 {
		wopt.ClockSkew = time.Nanosecond // 0 means "default" in wag.Options
	}
	val, err := wag.New(regs, wopt)
	if err != nil {
		var amb *wag.AmbiguityError
		if errors.As(err, &amb) {
			return nil, cerr("issuer_ambiguous", "%v", err)
		}
		return nil, cerr("policy_invalid", "%v", err)
	}
	return val, nil
}

func registration(raw json.RawMessage, maxLife, cacheTTL, refetch int64, client *http.Client, now func() time.Time) (*wag.Registration, error) {
	o, err := decode(raw)
	if err != nil {
		return nil, cerr("policy_invalid", "registration must be an object")
	}
	known := map[string]bool{"id": true, "issuer": true, "policy": true, "jwks": true, "jwks_uri": true,
		"discovery": true, "tenant": true, "aud_tenants": true, "algorithms": true, "max_lifetime": true, "profile": true}
	for k, x := range o {
		if !known[k] {
			return nil, cerr("policy_invalid", "unknown registration field %s", k)
		}
		if x == nil && k != "policy" {
			return nil, cerr("policy_invalid", "registration field %s must not be null", k)
		}
	}
	id, _ := o["id"].(string)
	if id == "" {
		return nil, cerr("policy_invalid", "registration id must be a non-empty string")
	}
	reg := &wag.Registration{Name: id}
	var tenant *wag.TenantPin
	if t, ok := o["tenant"]; ok {
		tm, ok := t.(map[string]any)
		if !ok {
			return nil, cerr("policy_invalid", "registration %s: tenant must be an object", id)
		}
		c, _ := tm["claim"].(string)
		val, _ := tm["value"].(string)
		tenant = &wag.TenantPin{Claim: c, Value: val}
	}
	_, hasJWKS := o["jwks"]
	_, hasURI := o["jwks_uri"]
	_, hasDisc := o["discovery"]
	nsrc := 0
	for _, b := range []bool{hasJWKS, hasURI, hasDisc} {
		if b {
			nsrc++
		}
	}
	algs := []string{"ES256"}
	algsOK := true
	if a, ok := o["algorithms"]; ok {
		algs, algsOK = strList(a)
	}
	_, hasMaxLife := o["max_lifetime"]

	// Profile (tenant_required, then conflicting fields).
	switch o["profile"] {
	case nil:
		reg.Issuer, _ = o["issuer"].(string)
	case "claude_tag":
		if tenant == nil || tenant.Value == "" {
			return nil, cerr("tenant_required", "registration %s: the Claude Tag profile needs the org", id)
		}
		iss, issGiven := o["issuer"]
		if (issGiven && iss != ClaudeTagIssuer) || nsrc != 0 || hasMaxLife || tenant.Claim != "tenant" ||
			!algsOK || len(algs) != 1 || algs[0] != "ES256" {
			return nil, cerr("policy_invalid", "registration %s: the Claude Tag profile sets the issuer, keys, algorithms, lifetime and tenant claim itself", id)
		}
		reg.Profile = wag.ProfileClaudeTag
		reg.Issuer = ClaudeTagIssuer
		o["jwks_uri"], hasURI, nsrc = ClaudeTagJWKS, true, 1
		maxLife, hasMaxLife = 600, false
	default:
		return nil, cerr("policy_invalid", "registration %s: unknown profile", id)
	}
	// issuer_invalid
	if err := wag.ValidateIssuerIdentifier(reg.Issuer); err != nil {
		return nil, cerr("issuer_invalid", "registration %s: %v", id, err)
	}
	// keys_missing
	if nsrc != 1 {
		return nil, cerr("keys_missing", "registration %s: set exactly one of jwks, jwks_uri, discovery", id)
	}
	switch {
	case hasJWKS:
		b, _ := json.Marshal(o["jwks"])
		src, err := keys.NewStatic(b)
		if err != nil || src.Len() == 0 {
			return nil, cerr("keys_missing", "registration %s: the JWK Set has no usable key", id)
		}
		reg.Keys = src
	default:
		ro := keys.RemoteOptions{Issuer: reg.Issuer, HTTPClient: client, Now: now,
			RefreshInterval: secs(cacheTTL), MinRefetchInterval: secs(refetch)}
		if hasURI {
			u, _ := o["jwks_uri"].(string)
			if wag.CheckURL(u, false, true) != nil {
				return nil, cerr("keys_missing", "registration %s: jwks_uri is not an https URL", id)
			}
			ro.JWKSURI = u
		} else {
			kind, _ := o["discovery"].(string)
			if kind != "openid" && kind != "oauth" {
				return nil, cerr("keys_missing", "registration %s: discovery must be openid or oauth", id)
			}
			ro.Discovery, ro.DiscoveryKind = true, kind
		}
		src, err := keys.NewRemote(ro)
		if err != nil {
			return nil, cerr("keys_missing", "registration %s: %v", id, err)
		}
		reg.Keys = src
	}
	// alg_forbidden
	if !algsOK || len(algs) == 0 {
		return nil, cerr("alg_forbidden", "registration %s: algorithms must be a non-empty list", id)
	}
	for _, a := range algs {
		if !wag.SupportedAlgorithm(a) {
			return nil, cerr("alg_forbidden", "registration %s: algorithm %q is not allowed", id, a)
		}
	}
	reg.Algorithms = algs
	// policy_missing
	pv, ok := o["policy"]
	if !ok || pv == nil {
		return nil, cerr("policy_missing", "registration %s: a policy is required", id)
	}
	// policy_invalid
	if tenant != nil && (tenant.Claim == "" || tenant.Value == "") {
		return nil, cerr("policy_invalid", "registration %s: a tenant pin needs a claim and a non-empty value", id)
	}
	reg.Tenant = tenant
	if a, ok := o["aud_tenants"]; ok {
		l, ok := strList(a)
		if !ok || len(l) == 0 {
			return nil, cerr("policy_invalid", "registration %s: aud_tenants must be a non-empty list of strings", id)
		}
		reg.AudTenants = l
	}
	if hasMaxLife {
		n, ok := integer(o["max_lifetime"])
		if !ok || n <= 0 {
			return nil, cerr("policy_invalid", "registration %s: max_lifetime must be a positive integer", id)
		}
		maxLife = n
	}
	reg.MaxAssertionLifetime = secs(maxLife)
	p, err := policy(pv, id)
	if err != nil {
		return nil, err
	}
	reg.Policy = p
	// policy_issuer_only and the remaining policy rules
	if err := wag.CheckPolicy(reg); err != nil {
		if errors.Is(err, wag.ErrPolicyIssuerOnly) {
			return nil, cerr("policy_issuer_only", "registration %s: %v", id, err)
		}
		return nil, cerr("policy_invalid", "registration %s: %v", id, err)
	}
	return reg, nil
}

func policy(v any, id string) (*wag.Policy, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, cerr("policy_invalid", "registration %s: policy must be an object", id)
	}
	p := &wag.Policy{}
	for k, x := range m {
		if x == nil {
			return nil, cerr("policy_invalid", "registration %s: policy %s must not be null", id, k)
		}
		bad := func(what string) error {
			return cerr("policy_invalid", "registration %s: policy %s must be %s", id, k, what)
		}
		switch k {
		case "subjects", "scopes", "resources":
			l, ok := strList(x)
			if !ok {
				return nil, bad("a list of strings")
			}
			switch k {
			case "subjects":
				p.Subjects = l
			case "scopes":
				p.Scopes = l
			default:
				p.Resources = l
			}
		case "subject_prefix", "default_scope":
			s, ok := x.(string)
			if !ok {
				return nil, bad("a string")
			}
			if k == "subject_prefix" {
				p.SubjectPrefix = s
			} else {
				p.DefaultScope = s
			}
		case "claims":
			cm, ok := x.(map[string]any)
			if !ok {
				return nil, bad("an object")
			}
			p.Claims = map[string][]string{}
			for name, vals := range cm {
				l, ok := strList(vals)
				if !ok {
					return nil, bad("a map of string lists")
				}
				p.Claims[name] = l
			}
		default:
			return nil, cerr("policy_invalid", "registration %s: unknown policy field %s", id, k)
		}
	}
	return p, nil
}
