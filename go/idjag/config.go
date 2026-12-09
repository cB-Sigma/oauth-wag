package idjag

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/internal/jsonconf"
	"github.com/cB-Sigma/oauth-wag/go/wag"
	"github.com/cB-Sigma/oauth-wag/go/wag/keys"
)

// FromConfig builds a Verifier from the JSON configuration shape of
// docs/design-idjag.md section 3 (the one spec/vectors/idjag.json uses):
//
//	{"issuer": "https://as.example.com", "resources": ["https://mcp.example.com/mcp"],
//	 "require_resource": false, "single_use": true, "clock_skew": 30, "max_lifetime": 300,
//	 "key_cache_ttl": 300, "key_refetch_interval": 30, "allow_loopback": false}
//
// and registration objects {"id", "issuer", "jwks" | "jwks_uri" | "discovery",
// "algorithms", "multi_tenant", "tenant", "aud_tenants", "max_lifetime",
// "trust_email", "trust_aud_sub", "policy"}. Parsing is strict (unknown or
// null members, duplicates and trailing data are refused). Errors are
// *config.Error with the contract's codes, in the contract's order.
// opt.Replay is required unless single_use is false; opt.HTTPClient fetches
// keys (default keys.DefaultHTTPClient). "allow_loopback" is development only:
// see Options.AllowLoopbackHTTP.
func FromConfig(verifier json.RawMessage, registrations []json.RawMessage, opt config.Options) (*Verifier, error) {
	v, err := jsonconf.Decode(verifier)
	if err != nil {
		return nil, cfgErr("verifier_invalid", "verifier is not a JSON object")
	}
	known := map[string]bool{"issuer": true, "resources": true, "require_resource": true, "single_use": true,
		"clock_skew": true, "max_lifetime": true, "key_cache_ttl": true, "key_refetch_interval": true,
		"allow_loopback": true}
	for _, k := range sortedKeys(v) {
		if !known[k] {
			return nil, cfgErr("verifier_invalid", "unknown verifier field %s", k)
		}
		if v[k] == nil {
			return nil, cfgErr("verifier_invalid", "%s must not be null", k)
		}
	}
	issuer, _ := v["issuer"].(string)
	if err := wag.CheckURL(issuer, true, false); err != nil {
		return nil, cfgErr("issuer_invalid", "issuer: %v", err)
	}
	resources, ok := jsonconf.StrList(v["resources"])
	if !ok || len(resources) == 0 {
		return nil, cfgErr("verifier_invalid", "resources must be a non-empty list of resource identifiers")
	}
	singleUse, err := boolField(v, "single_use", true, "verifier_invalid")
	if err != nil {
		return nil, err
	}
	loopback, err := boolField(v, "allow_loopback", false, "verifier_invalid")
	if err != nil {
		return nil, err
	}
	num := func(k string, def, min, max int64) (int64, error) {
		x, ok := v[k]
		if !ok {
			return def, nil
		}
		n, ok := jsonconf.Integer(x)
		if !ok || n < min || (max > 0 && n > max) {
			return 0, cfgErr("verifier_invalid", "%s must be an integer in range", k)
		}
		return n, nil
	}
	skew, err := num("clock_skew", 30, 0, 60)
	if err != nil {
		return nil, err
	}
	reqRes, err := boolField(v, "require_resource", false, "verifier_invalid")
	if err != nil {
		return nil, err
	}
	maxLife, err := num("max_lifetime", 300, 1, 0)
	if err != nil {
		return nil, err
	}
	cacheTTL, err := num("key_cache_ttl", 300, 1, 0)
	if err != nil {
		return nil, err
	}
	refetch, err := num("key_refetch_interval", 30, 1, 0)
	if err != nil {
		return nil, err
	}
	if singleUse && opt.Replay == nil {
		return nil, cfgErr("verifier_invalid", "a replay store is required")
	}
	client := opt.HTTPClient
	if client == nil {
		client = keys.DefaultHTTPClient()
	}
	var regs []Registration
	for _, raw := range registrations {
		r, err := registrationFromJSON(raw, keyOpts{client: client, ttl: cacheTTL, refetch: refetch, opt: opt, loopback: loopback})
		if err != nil {
			return nil, err
		}
		regs = append(regs, *r)
	}
	return New(Options{
		Issuer:            issuer,
		Resources:         resources,
		RequireResource:   reqRes,
		DisableReplay:     !singleUse,
		Replay:            opt.Replay,
		ClockSkew:         jsonconf.Secs(skew),
		MaxLifetime:       jsonconf.Secs(maxLife),
		Now:               opt.Now,
		AllowLoopbackHTTP: loopback,
	}, regs)
}

type keyOpts struct {
	client       *http.Client
	ttl, refetch int64
	opt          config.Options
	loopback     bool // allow_loopback (development only)
}

func boolField(m map[string]any, k string, def bool, code string) (bool, error) {
	x, ok := m[k]
	if !ok {
		return def, nil
	}
	b, ok := x.(bool)
	if !ok {
		return false, cfgErr(code, "%s must be a boolean", k)
	}
	return b, nil
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func registrationFromJSON(raw json.RawMessage, ko keyOpts) (*Registration, error) {
	o, err := jsonconf.Decode(raw)
	if err != nil {
		return nil, cfgErr("policy_invalid", "registration must be a JSON object")
	}
	known := map[string]bool{"id": true, "issuer": true, "policy": true, "jwks": true, "jwks_uri": true,
		"discovery": true, "algorithms": true, "tenant": true, "multi_tenant": true, "aud_tenants": true,
		"max_lifetime": true, "trust_email": true, "trust_aud_sub": true}
	for _, k := range sortedKeys(o) {
		if !known[k] {
			return nil, cfgErr("policy_invalid", "unknown registration field %s", k)
		}
		if o[k] == nil && k != "policy" {
			return nil, cfgErr("policy_invalid", "registration field %s must not be null", k)
		}
	}
	id, _ := o["id"].(string)
	if id == "" {
		return nil, cfgErr("policy_invalid", "registration id must be a non-empty string")
	}
	// The policy's structure is read with the registration's (as the other
	// languages do); its rules are checked in order below.
	var pol *Policy
	if pv, ok := o["policy"]; ok && pv != nil {
		if pol, err = policyFromJSON(pv, id); err != nil {
			return nil, err
		}
	}
	r := &Registration{ID: id, Policy: pol}
	mt := o["multi_tenant"]
	tenant, tenantIsStr := o["tenant"].(string)
	_, hasTenant := o["tenant"]
	// tenant_required
	if mt == true && (!tenantIsStr || tenant == "") {
		return nil, cfgErr("tenant_required", "registration %s: a multi_tenant registration needs a tenant", id)
	}
	// issuer_invalid
	r.Issuer, _ = o["issuer"].(string)
	if err := wag.CheckURL(r.Issuer, ko.loopback, false); err != nil {
		return nil, cfgErr("issuer_invalid", "registration %s: %v", id, err)
	}
	// keys_missing
	if r.Keys, err = keySource(o, r.Issuer, id, ko); err != nil {
		return nil, err
	}
	// alg_forbidden
	if a, ok := o["algorithms"]; ok {
		algs, ok := jsonconf.StrList(a)
		if !ok || len(algs) == 0 {
			return nil, cfgErr("alg_forbidden", "registration %s: algorithms must be a non-empty list", id)
		}
		r.Algorithms = algs
	}
	for _, a := range r.Algorithms {
		if !wag.SupportedAlgorithm(a) {
			return nil, cfgErr("alg_forbidden", "registration %s: algorithm %q is not allowed", id, a)
		}
	}
	// policy_missing
	if pol == nil {
		return nil, cfgErr("policy_missing", "registration %s: a policy is required (it may be empty)", id)
	}
	// policy_invalid
	for name, dst := range map[string]*bool{"multi_tenant": &r.MultiTenant, "trust_email": &r.TrustEmail, "trust_aud_sub": &r.TrustAudSub} {
		if x, ok := o[name]; ok {
			b, ok := x.(bool)
			if !ok {
				return nil, cfgErr("policy_invalid", "registration %s: %s must be a boolean", id, name)
			}
			*dst = b
		}
	}
	if hasTenant {
		if !r.MultiTenant {
			return nil, cfgErr("policy_invalid", "registration %s: tenant is only for multi_tenant registrations", id)
		}
		r.Tenant = tenant
	}
	if a, ok := o["aud_tenants"]; ok {
		l, ok := jsonconf.StrList(a)
		if !ok || len(l) == 0 {
			return nil, cfgErr("policy_invalid", "registration %s: aud_tenants must be a non-empty list of strings", id)
		}
		r.AudTenants = l
	}
	if x, ok := o["max_lifetime"]; ok {
		n, ok := jsonconf.Integer(x)
		if !ok || n <= 0 {
			return nil, cfgErr("policy_invalid", "registration %s: max_lifetime must be a positive integer", id)
		}
		r.MaxLifetime = jsonconf.Secs(n)
	}
	// The remaining rules (policy contents) run in New via validate.
	return r, nil
}

func keySource(o map[string]any, issuer, id string, ko keyOpts) (keys.Source, error) {
	jwks, hasJWKS := o["jwks"]
	uri, hasURI := o["jwks_uri"]
	disc, hasDisc := o["discovery"]
	n := 0
	for _, b := range []bool{hasJWKS, hasURI, hasDisc} {
		if b {
			n++
		}
	}
	if n != 1 {
		return nil, cfgErr("keys_missing", "registration %s: set exactly one of jwks, jwks_uri, discovery", id)
	}
	if hasJWKS {
		b, _ := json.Marshal(jwks)
		src, err := keys.NewStatic(b)
		if err != nil || src.Len() == 0 {
			return nil, cfgErr("keys_missing", "registration %s: the JWK Set has no usable key", id)
		}
		return src, nil
	}
	ro := keys.RemoteOptions{Issuer: issuer, HTTPClient: ko.client, Now: ko.opt.Now,
		RefreshInterval: jsonconf.Secs(ko.ttl), MinRefetchInterval: jsonconf.Secs(ko.refetch),
		AllowLoopbackHTTP: ko.loopback}
	if hasURI {
		u, _ := uri.(string)
		if wag.CheckURL(u, ko.loopback, true) != nil {
			return nil, cfgErr("keys_missing", "registration %s: jwks_uri is not an https URL", id)
		}
		ro.JWKSURI = u
	} else {
		kind, _ := disc.(string)
		if kind != "openid" && kind != "oauth" {
			return nil, cfgErr("keys_missing", "registration %s: discovery must be openid or oauth", id)
		}
		ro.Discovery, ro.DiscoveryKind = true, kind
	}
	src, err := keys.NewRemote(ro)
	if err != nil {
		return nil, cfgErr("keys_missing", "registration %s: %v", id, err)
	}
	return src, nil
}

func policyFromJSON(v any, id string) (*Policy, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, cfgErr("policy_invalid", "registration %s: policy must be an object", id)
	}
	p := &Policy{}
	for _, k := range sortedKeys(m) {
		x := m[k]
		bad := func(what string) error {
			return cfgErr("policy_invalid", "registration %s: policy %s must be %s", id, k, what)
		}
		if x == nil {
			return nil, bad("non-null")
		}
		switch k {
		case "clients", "subjects", "scopes":
			l, ok := jsonconf.StrList(x)
			if !ok {
				return nil, bad("a list of strings")
			}
			switch k {
			case "clients":
				p.Clients = l
			case "subjects":
				p.Subjects = l
			default:
				p.Scopes = l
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
				l, ok := jsonconf.StrList(vals)
				if !ok {
					return nil, bad("a map of string lists")
				}
				p.Claims[name] = l
			}
		default:
			return nil, cfgErr("policy_invalid", "registration %s: unknown policy field %s", id, k)
		}
	}
	return p, nil
}
