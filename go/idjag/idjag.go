// Package idjag verifies Identity Assertion JWT Authorization Grants (ID-JAG,
// draft-ietf-oauth-identity-assertion-authz-grant-06, as profiled by MCP
// Enterprise-Managed Authorization) at a resource authorization server, and
// signs them for tests and mock identity providers.
//
// An enterprise identity provider (IdP) issues an ID-JAG to a client after
// single sign-on: "this client may act for this person at that authorization
// server". The client presents it at the token endpoint with client
// authentication (grant_type jwt-bearer). The token endpoint authenticates the
// client itself (its own client store, or the cimd package) and passes the
// authenticated client_id in the Request; a public client (a CIMD "none"
// client, cimd.Client.Authenticated false) is not authenticated and gets nil:
//
//	v, err := idjag.FromConfig(verifierJSON, registrationsJSON, config.Options{Replay: store})
//	res, err := v.Verify(ctx, assertion, idjag.Request{ClientID: &clientID, Resource: resource, Scope: scope})
//	// res.User is the stable key for the person; restrict the access token to res.Resources.
//
// The parser, key sources, clock rules, replay key and error model are the
// WAG core's (package wag); every failure is a *wag.Error. Check verifies
// without spending the jti, Consume spends it, Verify does both. The
// behavioural contract is docs/design-idjag.md; spec/vectors/idjag.json is its
// executable form.
//
// Development only: Options.AllowLoopbackHTTP (JSON "allow_loopback", off by
// default, D-I7) admits mock IdPs at http://localhost, http://127.0.0.1 or
// http://[::1] (issuer, jwks_uri and discovery); FromConfig then lets the key
// sources fetch those over http. Every other URL still needs https. Never
// enable it in production.
package idjag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/wag"
	"github.com/cB-Sigma/oauth-wag/go/wag/keys"
)

// Typ is the JOSE typ of an ID-JAG.
const Typ = "oauth-id-jag+jwt" //nolint:gosec // media type, not a credential

// GrantProfile is the authorization grant profile URN of ID-JAG (AS metadata).
const GrantProfile = "urn:ietf:params:oauth:grant-profile:id-jag"

// TenantClaim is the claim a multi-tenant registration pins.
const TenantClaim = "tenant"

// DefaultAlgorithms are allowed when a registration lists none (RS256 is
// mandatory to implement, ES256 recommended).
var DefaultAlgorithms = []string{"RS256", "ES256"}

// Reasons added by ID-JAG (docs/design-idjag.md section 5). The WAG reasons
// apply too, some with other OAuth errors (see the table in the contract).
const (
	ReasonActorTokenUnsupported wag.Reason = "actor_token_unsupported"
	ReasonDPoPUnsupported       wag.Reason = "dpop_unsupported"
	ReasonClientAuthRequired    wag.Reason = "client_auth_required"
	ReasonClientMismatch        wag.Reason = "client_mismatch"
	ReasonClientNotAllowed      wag.Reason = "client_not_allowed"
	ReasonResourceMismatch      wag.Reason = "resource_mismatch"
	// ReasonUserUnknown is for applications whose user resolution finds no
	// local account for Result.User; see UserUnknown.
	ReasonUserUnknown wag.Reason = "user_unknown"
)

type mapping struct {
	code  string
	actor wag.Actor
}

// reasons is the ID-JAG reason table for the refusals this package raises
// itself; refusals from the shared parser and key selection keep WAG's.
var reasons = map[wag.Reason]mapping{
	wag.ReasonTypInvalid:         {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonAlgNotAllowed:      {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonCritUnsupported:    {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonClaimMissing:       {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonClaimInvalid:       {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonIssuerUnknown:      {wag.CodeInvalidGrant, wag.ActorAdministrator},
	wag.ReasonTenantUnknown:      {wag.CodeInvalidGrant, wag.ActorAdministrator},
	wag.ReasonIssuerAmbiguous:    {wag.CodeInvalidGrant, wag.ActorAdministrator},
	wag.ReasonKeyNotFound:        {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonCnfUnsupported:     {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonAudMismatch:        {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonExpired:            {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonNotYetValid:        {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonLifetimeExceeded:   {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonAudTenantInvalid:   {wag.CodeInvalidGrant, wag.ActorAdministrator},
	wag.ReasonReplay:             {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonReplayUnavailable:  {wag.CodeTemporarilyUnavailable, wag.ActorNone},
	wag.ReasonAgentNotAllowed:    {wag.CodeAccessDenied, wag.ActorAdministrator},
	wag.ReasonResourceMissing:    {wag.CodeInvalidGrant, wag.ActorPlatform},
	wag.ReasonResourceNotAllowed: {wag.CodeInvalidGrant, wag.ActorAdministrator},
	wag.ReasonScopeNotAllowed:    {wag.CodeInvalidScope, wag.ActorAdministrator},
	ReasonActorTokenUnsupported:  {wag.CodeInvalidRequest, wag.ActorClient},
	ReasonDPoPUnsupported:        {wag.CodeInvalidRequest, wag.ActorClient},
	ReasonClientAuthRequired:     {wag.CodeInvalidClient, wag.ActorClient},
	ReasonClientMismatch:         {wag.CodeInvalidGrant, wag.ActorClient},
	ReasonClientNotAllowed:       {wag.CodeAccessDenied, wag.ActorAdministrator},
	ReasonResourceMismatch:       {wag.CodeInvalidGrant, wag.ActorClient},
	ReasonUserUnknown:            {wag.CodeAccessDenied, wag.ActorAdministrator},
}

func refuse(r wag.Reason, desc string) *wag.Error {
	m := reasons[r]
	return &wag.Error{Code: m.code, Reason: r, Actor: m.actor, Description: desc}
}

// UserUnknown is the refusal for a valid grant whose person has no local
// account (access_denied, reason user_unknown). The description never says
// whether the user exists elsewhere.
func UserUnknown() *wag.Error {
	return refuse(ReasonUserUnknown, "this user is not allowed to use this authorization server")
}

// Policy decides which people and clients of a registration get which
// scopes. Unlike WAG, the zero Policy is valid: the IdP decided, the client is
// authenticated and the person is named (D-I4). All constraints that are set
// must hold.
type Policy struct {
	// Clients lists the allowed client_id values (exact). Nil: any
	// authenticated client.
	Clients []string
	// Subjects is an exact allow-list of sub values; nil: unset.
	Subjects []string
	// SubjectPrefix, if non-empty, must prefix sub.
	SubjectPrefix string
	// Claims maps a claim name to allowed strings; an array claim matches if
	// any element is allowed. Every list must be non-empty, and
	// email_verified can never be named (email needs TrustEmail, aud_sub
	// TrustAudSub).
	Claims map[string][]string
	// Scopes that may be granted; granted scopes are intersected with it.
	// Nil: no restriction (the grant's scopes as issued). Must not be empty.
	Scopes []string
	// DefaultScope is granted when the grant has no scope claim; it must be
	// within Scopes when Scopes is set.
	DefaultScope string
}

func (p *Policy) validate() error {
	if p.Clients != nil && len(p.Clients) == 0 {
		return errors.New("policy clients must not be empty (leave it nil instead)")
	}
	if p.Subjects != nil && len(p.Subjects) == 0 {
		return errors.New("policy subjects must not be empty (leave it nil instead)")
	}
	if p.Scopes != nil && len(p.Scopes) == 0 {
		return errors.New("policy scopes must not be empty (leave it nil instead)")
	}
	for _, name := range slices.Sorted(maps.Keys(p.Claims)) {
		if name == "email_verified" {
			return errors.New("policy claims cannot name email_verified (a boolean; claim values match strings only)")
		}
		if len(p.Claims[name]) == 0 {
			return fmt.Errorf("policy claim %s must list at least one value", name)
		}
	}
	if p.Scopes != nil {
		for _, s := range wag.SplitScope(p.DefaultScope) {
			if !contains(p.Scopes, s) {
				return errors.New("policy default_scope must be within scopes")
			}
		}
	}
	return nil
}

func (p *Policy) clone() *Policy {
	if p == nil {
		return nil
	}
	c := *p
	c.Clients = cloneStrings(p.Clients)
	c.Subjects = cloneStrings(p.Subjects)
	c.Scopes = cloneStrings(p.Scopes)
	if p.Claims != nil {
		c.Claims = make(map[string][]string, len(p.Claims))
		for k, v := range p.Claims {
			c.Claims[k] = cloneStrings(v)
		}
	}
	return &c
}

// Registration is an administrator's record of one trusted IdP, or of one
// tenant of a multi-tenant IdP.
type Registration struct {
	// ID is a unique local name.
	ID string
	// Issuer is the IdP's issuer identifier (https URL grammar of the WAG
	// contract), compared to iss by simple string comparison.
	Issuer string
	// Keys supplies verification keys for this registration only.
	Keys keys.Source
	// Algorithms allowed for this IdP; nil means DefaultAlgorithms.
	Algorithms []string
	// MultiTenant marks an issuer that serves many tenants; Tenant then names
	// the one trusted here and the grant's "tenant" claim must equal it.
	MultiTenant bool
	Tenant      string
	// AudTenants: if set, aud_tenant must be one of them; if nil, a grant
	// carrying aud_tenant is refused.
	AudTenants []string
	// MaxLifetime overrides the verifier's maximum exp - iat when non-zero.
	MaxLifetime time.Duration
	// TrustEmail and TrustAudSub return email/email_verified and aud_sub in
	// the Result; otherwise they are withheld.
	TrustEmail  bool
	TrustAudSub bool
	// Policy is required (it may be empty).
	Policy *Policy
}

func (r *Registration) clone() Registration {
	c := *r
	c.Algorithms = cloneStrings(r.Algorithms)
	c.AudTenants = cloneStrings(r.AudTenants)
	c.Policy = r.Policy.clone()
	return c
}

// validate checks a registration in the contract's order and fills defaults.
func (r *Registration) validate(allowLoopback bool) error {
	id := r.ID
	if id == "" {
		return cfgErr("policy_invalid", "registration id must be a non-empty string")
	}
	if r.MultiTenant && r.Tenant == "" {
		return cfgErr("tenant_required", "registration %s: a multi_tenant registration needs a tenant", id)
	}
	if err := wag.CheckURL(r.Issuer, allowLoopback, false); err != nil {
		return cfgErr("issuer_invalid", "registration %s: %v", id, err)
	}
	if r.Keys == nil {
		return cfgErr("keys_missing", "registration %s: no key source", id)
	}
	if r.Algorithms == nil {
		r.Algorithms = cloneStrings(DefaultAlgorithms)
	}
	if len(r.Algorithms) == 0 {
		return cfgErr("alg_forbidden", "registration %s: algorithms must be a non-empty list", id)
	}
	for _, a := range r.Algorithms {
		if !wag.SupportedAlgorithm(a) {
			return cfgErr("alg_forbidden", "registration %s: algorithm %q is not allowed", id, a)
		}
	}
	if r.Policy == nil {
		return cfgErr("policy_missing", "registration %s: a policy is required (it may be empty)", id)
	}
	if r.Tenant != "" && !r.MultiTenant {
		return cfgErr("policy_invalid", "registration %s: tenant is only for multi_tenant registrations", id)
	}
	if r.AudTenants != nil && len(r.AudTenants) == 0 {
		return cfgErr("policy_invalid", "registration %s: aud_tenants must not be empty (leave it nil)", id)
	}
	if r.MaxLifetime < 0 {
		return cfgErr("policy_invalid", "registration %s: max_lifetime must be positive", id)
	}
	if err := r.Policy.validate(); err != nil {
		return cfgErr("policy_invalid", "registration %s: %v", id, err)
	}
	for name := range r.Policy.Claims {
		if (name == "email" && !r.TrustEmail) || (name == "aud_sub" && !r.TrustAudSub) {
			return cfgErr("policy_invalid", "registration %s: policy claims may use %s only when the registration trusts it", id, name)
		}
	}
	return nil
}

// Options configures a Verifier. Durations are used as given (no defaults are
// filled in); FromConfig applies the contract's defaults.
type Options struct {
	// Issuer is this authorization server's issuer identifier: the only
	// accepted aud (http://localhost and loopback addresses allowed for
	// development).
	Issuer string
	// Resources are the resource identifiers this server governs (exact,
	// non-empty). Every resource in a grant must be one of them.
	Resources []string
	// RequireResource refuses grants without a resource claim.
	RequireResource bool
	// DisableReplay accepts a jti more than once (single_use: false). By
	// default each jti is accepted once and Replay is required.
	DisableReplay bool
	// Replay is the single-use jti store (one store can serve WAG and ID-JAG).
	Replay wag.ReplayCache
	// ClockSkew tolerated on exp, iat and nbf (0 to 60 s; contract default 30 s).
	ClockSkew time.Duration
	// MaxLifetime bounds exp - iat (at least 1 s; contract default 300 s).
	MaxLifetime time.Duration
	// AllowLoopbackHTTP is a development-only option (D-I7, JSON
	// "allow_loopback", default false): registration issuers may then also be
	// http://localhost, http://127.0.0.1 or http://[::1] (local test IdPs).
	// FromConfig also admits such jwks_uri and discovered key URLs, and sets
	// keys.RemoteOptions.AllowLoopbackHTTP (never AllowHTTP), so any other
	// http URL is still refused. With New, give such registrations Keys built
	// the same way. Never enable it in production.
	AllowLoopbackHTTP bool
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Verifier verifies ID-JAGs against a fixed set of registrations. It is safe
// for concurrent use.
type Verifier struct {
	issuer    string
	resources []string
	reqRes    bool
	singleUse bool
	replay    wag.ReplayCache
	skew      time.Duration
	maxLife   time.Duration
	now       func() time.Time
	regs      []*Registration
}

func cfgErr(code, format string, a ...any) error {
	return &config.Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// New builds a Verifier. Registrations are copied and checked; errors are
// *config.Error with the contract's codes, in the contract's order.
func New(opt Options, registrations []Registration) (*Verifier, error) {
	if err := wag.CheckURL(opt.Issuer, true, false); err != nil {
		return nil, cfgErr("issuer_invalid", "issuer: %v", err)
	}
	if len(opt.Resources) == 0 {
		return nil, cfgErr("verifier_invalid", "resources must be a non-empty list of resource identifiers")
	}
	for _, r := range opt.Resources {
		if r == "" {
			return nil, cfgErr("verifier_invalid", "resources must not contain an empty string")
		}
	}
	if opt.ClockSkew < 0 || opt.ClockSkew > wag.MaxClockSkew {
		return nil, cfgErr("verifier_invalid", "clock_skew must be between 0 and %s", wag.MaxClockSkew)
	}
	if opt.MaxLifetime < time.Second {
		return nil, cfgErr("verifier_invalid", "max_lifetime must be at least 1 s")
	}
	if !opt.DisableReplay && opt.Replay == nil {
		return nil, cfgErr("verifier_invalid", "a replay store is required unless single use is disabled")
	}
	v := &Verifier{
		issuer:    opt.Issuer,
		resources: cloneStrings(opt.Resources),
		reqRes:    opt.RequireResource,
		singleUse: !opt.DisableReplay,
		replay:    opt.Replay,
		skew:      opt.ClockSkew,
		maxLife:   opt.MaxLifetime,
		now:       opt.Now,
	}
	if v.now == nil {
		v.now = time.Now
	}
	for i := range registrations {
		r := registrations[i].clone()
		if err := r.validate(opt.AllowLoopbackHTTP); err != nil {
			return nil, err
		}
		v.regs = append(v.regs, &r)
	}
	if err := checkUnambiguous(v.regs); err != nil {
		return nil, err
	}
	return v, nil
}

// checkUnambiguous: unique ids, and one grant can match at most one
// registration (same issuer: every registration pinned, distinct tenants).
func checkUnambiguous(regs []*Registration) error {
	ids := map[string]bool{}
	for i, a := range regs {
		if ids[a.ID] {
			return cfgErr("issuer_ambiguous", "duplicate registration id %q", a.ID)
		}
		ids[a.ID] = true
		for _, b := range regs[:i] {
			if a.Issuer != b.Issuer {
				continue
			}
			if !a.MultiTenant || !b.MultiTenant || a.Tenant == b.Tenant {
				return cfgErr("issuer_ambiguous", "registrations %q and %q for %s could match the same grant; pin each to a distinct tenant", b.ID, a.ID, a.Issuer)
			}
		}
	}
	return nil
}

// Request is what the token endpoint saw besides the assertion.
type Request struct {
	// ClientID is the authenticated client, or nil when the request carried
	// no client authentication (refused: client_auth_required). This package
	// never authenticates clients; the token endpoint (or package cimd) does.
	// A CIMD client with method "none" is not authenticated: pass nil
	// (cimd.Client.Authenticated is false).
	ClientID *string
	// Resource is the RFC 8707 resource parameter ("" if absent).
	Resource string
	// Scope is the scope parameter, nil if absent.
	Scope *string
	// ActorToken: an actor_token parameter was sent (not supported).
	ActorToken bool
	// DPoP: a DPoP header was sent (not supported yet).
	DPoP bool
}

// User is the stable key for the person: issuer, tenant (empty unless the
// registration is multi-tenant) and subject. Never key people on Subject alone.
type User struct {
	Issuer  string `json:"iss"`
	Tenant  string `json:"tenant,omitempty"`
	Subject string `json:"sub"`
}

// String returns an unambiguous text form, for logs and cache keys.
func (u User) String() string {
	b, _ := json.Marshal(u)
	return string(b)
}

// Result is an ID-JAG that passed every check.
type Result struct {
	// User identifies the person.
	User User
	// ClientID is the authenticated client (equal to the grant's client_id).
	ClientID string
	// Scope is the granted scope, space-separated; Scopes the same as a list.
	Scope  string
	Scopes []string
	// Resources is the granted audience: restrict the access token to it,
	// or pick a default when it is empty.
	Resources []string
	// Registration is the matched registration's ID.
	Registration string
	// Email, EmailVerified and AudSub are set only when the registration
	// trusts them. EmailVerified is false when the claim is absent: map people
	// by email only when it is true.
	Email         string
	EmailVerified bool
	AudSub        string
	// JTI, IssuedAt and ExpiresAt of the grant.
	JTI       string
	IssuedAt  time.Time
	ExpiresAt time.Time
	// Claims holds every verified claim as raw JSON (act,
	// authorization_details, sub_id, amr ... are passed through, not
	// interpreted). Use Email and AudSub, which are gated on trust, rather
	// than the raw claims.
	Claims map[string]json.RawMessage

	// Fixed at Check time so that changing the exported fields cannot change
	// what Consume spends or checks.
	owner     *Verifier
	replayKey string
	until     time.Time
}

// ReplayKey is the replay-store key of an ID-JAG: the WAG key over (iss,
// "tenant" or absent, tenant, jti), so one store can serve both grant types.
func ReplayKey(r *Result) string {
	claim := ""
	if r.User.Tenant != "" {
		claim = TenantClaim
	}
	return wag.ReplayKey(r.User.Issuer, claim, r.User.Tenant, r.JTI)
}

// Verify runs Check and then Consume.
func (v *Verifier) Verify(ctx context.Context, assertion string, req Request) (*Result, error) {
	res, err := v.Check(ctx, assertion, req)
	if err != nil {
		return nil, err
	}
	if err := v.Consume(ctx, res); err != nil {
		return nil, err
	}
	return res, nil
}

// Consume spends the grant's jti (step 19). It returns a replay refusal if it
// was already spent and fails closed (replay_unavailable) if the store errors.
// The time is re-checked first (expired), also when single use is disabled.
func (v *Verifier) Consume(ctx context.Context, r *Result) error {
	if r == nil {
		return errors.New("idjag: Consume called with a nil result")
	}
	if r.owner != v {
		return errors.New("idjag: Consume called with a Result that this Verifier's Check did not return")
	}
	until := r.until
	if !v.now().Before(until) {
		return refuse(wag.ReasonExpired, "the grant has expired")
	}
	if !v.singleUse {
		return nil
	}
	fresh, err := v.replay.Claim(ctx, r.replayKey, until)
	if err != nil {
		e := refuse(wag.ReasonReplayUnavailable, "replay protection is unavailable; retry later")
		e.Err = err
		return e
	}
	if !fresh {
		return refuse(wag.ReasonReplay, "the grant has already been used (jti replay)")
	}
	return nil
}

// Check runs steps 0-18 of docs/design-idjag.md section 5 without writing to
// the replay store; the first failure wins. Call Consume once the request is
// otherwise accepted, so a refused request never spends the jti.
func (v *Verifier) Check(ctx context.Context, assertion string, req Request) (*Result, error) {
	// 0. request checks, before the assertion is read (D-I1).
	switch {
	case req.ActorToken:
		return nil, refuse(ReasonActorTokenUnsupported, "the actor_token parameter is not supported")
	case req.DPoP:
		return nil, refuse(ReasonDPoPUnsupported, "DPoP is not supported for this grant yet")
	case req.ClientID == nil || *req.ClientID == "":
		return nil, refuse(ReasonClientAuthRequired, "client authentication is required for this grant")
	}
	clientID := *req.ClientID

	j, err := wag.ParseJWS(assertion) // 1
	if err != nil {
		return nil, err
	}
	if typ, present := j.Typ(); !present || typ != Typ { // 2
		return nil, refuse(wag.ReasonTypInvalid, "the grant's typ must be "+Typ)
	}
	alg, ok := j.Alg() // 3
	if !ok || !wag.SupportedAlgorithm(alg) {
		return nil, refuse(wag.ReasonAlgNotAllowed, "the signature algorithm is missing or not allowed")
	}
	if j.HasCrit() { // 4
		return nil, refuse(wag.ReasonCritUnsupported, "crit header parameters are not supported")
	}
	c := j.Claims
	rawIss, present := c["iss"] // 5
	if !present {
		return nil, refuse(wag.ReasonClaimMissing, "iss is required")
	}
	iss, ok := wag.JSONString(rawIss)
	if !ok || iss == "" {
		return nil, refuse(wag.ReasonClaimInvalid, "iss must be a non-empty string")
	}
	reg, err := v.match(iss, c) // 6
	if err != nil {
		return nil, err
	}
	if !contains(reg.Algorithms, alg) { // 7
		return nil, refuse(wag.ReasonAlgNotAllowed, "the signature algorithm is not allowed for this issuer")
	}
	if _, ok := j.KeyID(); !ok { // 8
		return nil, refuse(wag.ReasonKeyNotFound, "kid must be a non-empty string")
	}
	if err := j.VerifySignature(ctx, reg.Keys, alg); err != nil { // 8-9
		return nil, err
	}
	return v.checkClaims(reg, c, clientID, req)
}

func (v *Verifier) match(iss string, c map[string]json.RawMessage) (*Registration, error) {
	var same, hits []*Registration
	for _, r := range v.regs {
		if r.Issuer == iss {
			same = append(same, r)
		}
	}
	if len(same) == 0 {
		return nil, refuse(wag.ReasonIssuerUnknown, "the issuer is not a trusted identity provider")
	}
	rawTenant, hasTenant := c[TenantClaim]
	for _, r := range same {
		if !r.MultiTenant {
			// A tenant claim means a multi-tenant issuer: a single-tenant
			// registration would merge users of different tenants.
			if !hasTenant {
				hits = append(hits, r)
			}
			continue
		}
		if t, ok := wag.JSONString(rawTenant); ok && t == r.Tenant {
			hits = append(hits, r)
		}
	}
	switch len(hits) {
	case 0:
		return nil, refuse(wag.ReasonTenantUnknown, "the issuer is registered, but not for this tenant")
	case 1:
		return hits[0], nil
	}
	return nil, refuse(wag.ReasonIssuerAmbiguous, "the grant matches more than one registration")
}

// kind returns the JSON type of a raw value: '"', '{', '[', 'b' (boolean),
// 'n' (null) or '0' (number).
func kind(raw json.RawMessage) byte {
	t := strings.TrimLeft(string(raw), " \t\r\n")
	if t == "" {
		return 0
	}
	switch t[0] {
	case '"', '{', '[':
		return t[0]
	case 't', 'f':
		return 'b'
	case 'n':
		return 'n'
	}
	return '0'
}

func (v *Verifier) checkClaims(reg *Registration, c map[string]json.RawMessage, clientID string, req Request) (*Result, error) {
	inv := func(desc string) (*Result, error) { return nil, refuse(wag.ReasonClaimInvalid, desc) }
	miss := func(name string) (*Result, error) {
		return nil, refuse(wag.ReasonClaimMissing, name+" is required")
	}
	reqStr := func(name string) (string, *Result, error) {
		raw, present := c[name]
		if !present {
			r, err := miss(name)
			return "", r, err
		}
		s, ok := wag.JSONString(raw)
		if !ok || s == "" {
			r, err := inv(name + " must be a non-empty string")
			return "", r, err
		}
		return s, nil, nil
	}
	reqNum := func(name string) (float64, *Result, error) {
		raw, present := c[name]
		if !present {
			r, err := miss(name)
			return 0, r, err
		}
		f, ok := wag.JSONNumber(raw)
		if !ok {
			r, err := inv(name + " must be a NumericDate")
			return 0, r, err
		}
		return f, nil, nil
	}

	// 10. claim types.
	sub, r, err := reqStr("sub")
	if err != nil {
		return r, err
	}
	rawAud, present := c["aud"]
	if !present {
		return miss("aud")
	}
	auds, ok := stringOrList(rawAud)
	if !ok || len(auds) == 0 {
		return inv("aud must be a string or a non-empty array of strings")
	}
	grantClient, r, err := reqStr("client_id")
	if err != nil {
		return r, err
	}
	exp, r, err := reqNum("exp")
	if err != nil {
		return r, err
	}
	iat, r, err := reqNum("iat")
	if err != nil {
		return r, err
	}
	jti, r, err := reqStr("jti")
	if err != nil {
		return r, err
	}
	if exp <= iat {
		return inv("exp must be later than iat")
	}
	nbf, nbfPresent := 0.0, false
	if raw, present := c["nbf"]; present {
		if nbf, ok = wag.JSONNumber(raw); !ok {
			return inv("nbf must be a NumericDate")
		}
		nbfPresent = true
	}
	grantScope := ""
	if raw, present := c["scope"]; present {
		if grantScope, ok = wag.JSONString(raw); !ok {
			return inv("scope must be a string")
		}
	}
	grantResources, ok := resourcesClaim(c)
	if !ok {
		return inv("resource must be a non-empty string or an array of unique non-empty strings")
	}
	for _, name := range []string{"tenant", "aud_tenant", "aud_sub", "email"} {
		if raw, present := c[name]; present && kind(raw) != '"' {
			return inv(name + " must be a string")
		}
	}
	if raw, present := c["email_verified"]; present && kind(raw) != 'b' {
		return inv("email_verified must be a boolean")
	}
	for _, t := range []struct {
		name string
		k    byte
		what string
	}{{"act", '{', "an object"}, {"authorization_details", '[', "an array"}, {"sub_id", '{', "an object"}} {
		if raw, present := c[t.name]; present && kind(raw) != t.k {
			return inv(t.name + " must be " + t.what)
		}
	}

	// 11. cnf
	if _, present := c["cnf"]; present {
		return nil, refuse(wag.ReasonCnfUnsupported, "cnf (sender-constrained grants) is not supported")
	}
	// 12. aud: exactly this server's issuer.
	if len(auds) != 1 || auds[0] != v.issuer {
		return nil, refuse(wag.ReasonAudMismatch, "aud must be exactly this authorization server's issuer")
	}
	// 13. time, compared as doubles.
	now := float64(v.now().UnixNano()) / 1e9
	skew := v.skew.Seconds()
	maxLife := v.maxLife
	if reg.MaxLifetime > 0 {
		maxLife = reg.MaxLifetime
	}
	switch {
	case now >= exp+skew:
		return nil, refuse(wag.ReasonExpired, "the grant has expired")
	case (nbfPresent && nbf > now+skew) || iat > now+skew:
		return nil, refuse(wag.ReasonNotYetValid, "the grant is not valid yet (nbf/iat in the future)")
	case exp-iat > maxLife.Seconds():
		return nil, refuse(wag.ReasonLifetimeExceeded, fmt.Sprintf("the grant's lifetime exp-iat exceeds %s", maxLife))
	}
	// 14. aud_tenant
	rawAT, atPresent := c["aud_tenant"]
	if reg.AudTenants != nil {
		at, ok := wag.JSONString(rawAT)
		if !ok || !contains(reg.AudTenants, at) {
			return nil, refuse(wag.ReasonAudTenantInvalid, "aud_tenant is missing or not configured for this registration")
		}
	} else if atPresent {
		return nil, refuse(wag.ReasonAudTenantInvalid, "aud_tenant is present but this registration configures none")
	}
	// 15. client binding.
	if grantClient != clientID {
		return nil, refuse(ReasonClientMismatch, "the grant was issued to another client")
	}
	// 16. policy.
	pol := reg.Policy
	if pol.Clients != nil && !contains(pol.Clients, clientID) {
		return nil, refuse(ReasonClientNotAllowed, "this client is not allowed for this identity provider")
	}
	if (pol.Subjects != nil && !contains(pol.Subjects, sub)) ||
		(pol.SubjectPrefix != "" && !strings.HasPrefix(sub, pol.SubjectPrefix)) {
		return nil, refuse(wag.ReasonAgentNotAllowed, "this user is not allowed")
	}
	for name, allowed := range pol.Claims {
		if !claimMatches(c[name], allowed) {
			return nil, refuse(wag.ReasonAgentNotAllowed, "this user is not allowed")
		}
	}
	// 17. resource.
	for _, res := range grantResources {
		if !contains(v.resources, res) {
			return nil, refuse(wag.ReasonResourceNotAllowed, "the grant names a resource this server does not govern")
		}
	}
	if len(grantResources) == 0 && v.reqRes {
		return nil, refuse(wag.ReasonResourceMissing, "the grant has no resource claim")
	}
	granted := grantResources
	if req.Resource != "" {
		within := grantResources
		if len(within) == 0 {
			within = v.resources
		}
		if !contains(within, req.Resource) {
			return nil, refuse(ReasonResourceMismatch, "the requested resource is not covered by the grant")
		}
		granted = []string{req.Resource}
	}
	// 18. scope.
	scopes, err := grantScope2(req.Scope, grantScope, pol)
	if err != nil {
		return nil, err
	}

	res := &Result{
		User:         User{Issuer: iss(c), Subject: sub},
		ClientID:     clientID,
		Scope:        strings.Join(scopes, " "),
		Scopes:       scopes,
		Resources:    append([]string{}, granted...),
		Registration: reg.ID,
		JTI:          jti,
		IssuedAt:     floatTime(iat),
		ExpiresAt:    floatTime(exp),
		Claims:       c,
	}
	if reg.MultiTenant {
		res.User.Tenant = reg.Tenant
	}
	res.owner, res.replayKey, res.until = v, ReplayKey(res), res.ExpiresAt.Add(v.skew)
	if reg.TrustEmail {
		res.Email, _ = wag.JSONString(c["email"])
		res.EmailVerified = string(c["email_verified"]) == "true"
	}
	if reg.TrustAudSub {
		res.AudSub, _ = wag.JSONString(c["aud_sub"])
	}
	return res, nil
}

func iss(c map[string]json.RawMessage) string {
	s, _ := wag.JSONString(c["iss"])
	return s
}

// grantScope2 is step 18: WAG's scope rule with policy Scopes optional, and
// a grant without scope authorizing nothing beyond DefaultScope.
func grantScope2(request *string, grant string, pol *Policy) ([]string, error) {
	var req []string
	if request != nil {
		req = wag.SplitScope(*request)
	}
	asserted := wag.SplitScope(grant)
	allowed := func(s string) bool { return pol.Scopes == nil || contains(pol.Scopes, s) }
	switch {
	case len(req) > 0:
		authorized := asserted
		if len(authorized) == 0 {
			authorized = wag.SplitScope(pol.DefaultScope)
		}
		for _, s := range req {
			if !contains(authorized, s) {
				return nil, refuse(wag.ReasonScopeNotAllowed, "requested scope exceeds the grant's scope")
			}
		}
		for _, s := range req {
			if !allowed(s) {
				return nil, refuse(wag.ReasonScopeNotAllowed, "a requested scope is not allowed here")
			}
		}
		return req, nil
	case len(asserted) > 0:
		granted := []string{}
		for _, s := range asserted {
			if allowed(s) {
				granted = append(granted, s)
			}
		}
		if len(granted) == 0 {
			e := refuse(wag.ReasonScopeNotAllowed, "none of the grant's scopes is allowed here")
			e.Code = wag.CodeAccessDenied
			return nil, e
		}
		return granted, nil
	}
	return wag.SplitScope(pol.DefaultScope), nil
}

// resourcesClaim reads resource: absent, a non-empty string, or a non-empty
// array of unique non-empty strings.
func resourcesClaim(c map[string]json.RawMessage) ([]string, bool) {
	raw, present := c["resource"]
	if !present {
		return nil, true
	}
	if s, ok := wag.JSONString(raw); ok {
		return []string{s}, s != ""
	}
	if kind(raw) != '[' {
		return nil, false
	}
	list, ok := stringOrList(raw)
	if !ok || len(list) == 0 {
		return nil, false
	}
	seen := map[string]bool{}
	for _, s := range list {
		if s == "" || seen[s] {
			return nil, false
		}
		seen[s] = true
	}
	return list, true
}

// stringOrList reads a string as a one-element list, or an array of strings.
func stringOrList(raw json.RawMessage) ([]string, bool) {
	if s, ok := wag.JSONString(raw); ok {
		return []string{s}, true
	}
	if kind(raw) != '[' {
		return nil, false
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, a := range arr {
		s, ok := wag.JSONString(a)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// claimMatches: a string claim equal to an allowed value, or an array
// containing one. Nothing else matches (absent included).
func claimMatches(raw json.RawMessage, allowed []string) bool {
	if raw == nil {
		return false
	}
	if s, ok := wag.JSONString(raw); ok {
		return contains(allowed, s)
	}
	if kind(raw) != '[' {
		return false
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) != nil {
		return false
	}
	for _, a := range arr {
		if s, ok := wag.JSONString(a); ok && contains(allowed, s) {
			return true
		}
	}
	return false
}

func floatTime(f float64) time.Time {
	f = math.Max(-1e15, math.Min(1e15, f))
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9))
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	return append([]string{}, s...)
}
