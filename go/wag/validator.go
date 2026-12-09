package wag

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
	"time"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/oauth-wag/go/wag/keys"
)

// Input bounds.
const (
	MaxAssertionBytes = 16 << 10
	maxScopeBytes     = 4096
	maxNicknameRunes  = 64
)

// Options configures a Validator.
type Options struct {
	// Audiences are the accepted aud values: this authorization server's
	// issuer identifier and, optionally, its token endpoint URL. Required.
	Audiences []string
	// ClockSkew tolerated on exp, iat and nbf. Default 30s, at most 60s.
	ClockSkew time.Duration
	// Replay makes each (issuer, tenant, jti) single-use until
	// exp + ClockSkew. Required unless DisableReplay is set; Anthropic
	// requires replay protection.
	Replay ReplayCache
	// DisableReplay explicitly runs without replay protection (e.g. a
	// decoder or a test harness). Never set it in an authorization server.
	DisableReplay bool
	// InsecureAllowHTTPIssuers accepts http:// issuer identifiers. For local
	// development and conformance runs only; the draft requires https.
	InsecureAllowHTTPIssuers bool
	// RequireResource makes Verify refuse requests without a resource
	// (invalid_target); MCP requires the resource parameter.
	RequireResource bool
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Validator validates Workload Authorization Grants against a fixed set of
// registrations. It is safe for concurrent use.
type Validator struct {
	regs     []*Registration
	byIssuer map[string][]*Registration
	algs     []jose.SignatureAlgorithm
	aud      map[string]bool
	skew     time.Duration
	replay   ReplayCache
	now      func() time.Time
	hasTag   bool
	reqRes   bool
}

// New builds a Validator. Registrations are copied and checked: names unique,
// issuers well-formed, algorithms allow-listed, and shared issuers pinned to
// distinct values of one tenant claim.
func New(regs []Registration, opt Options) (*Validator, error) {
	if len(opt.Audiences) == 0 {
		return nil, errors.New("wag: at least one audience (this server's issuer identifier) is required")
	}
	for _, a := range opt.Audiences {
		if a == "" || strings.TrimSpace(a) != a {
			return nil, fmt.Errorf("wag: invalid audience %q", a)
		}
	}
	if opt.ClockSkew == 0 {
		opt.ClockSkew = DefaultClockSkew
	}
	if opt.ClockSkew < 0 || opt.ClockSkew > MaxClockSkew {
		return nil, fmt.Errorf("wag: clock skew must be between 0 and %s", MaxClockSkew)
	}
	if opt.Replay == nil && !opt.DisableReplay {
		return nil, errors.New("wag: a replay cache is required (set Options.DisableReplay to run without one)")
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	v := &Validator{
		byIssuer: map[string][]*Registration{},
		aud:      map[string]bool{},
		skew:     opt.ClockSkew,
		replay:   opt.Replay,
		now:      opt.Now,
		reqRes:   opt.RequireResource,
	}
	for _, a := range opt.Audiences {
		v.aud[a] = true
	}
	algSet := map[jose.SignatureAlgorithm]bool{}
	for i := range regs {
		r := regs[i].clone()
		if err := r.normalize(opt.InsecureAllowHTTPIssuers); err != nil {
			return nil, fmt.Errorf("wag: %w", err)
		}
		for _, a := range r.Algorithms {
			algSet[supportedAlgorithms[a]] = true
		}
		if r.Profile == ProfileClaudeTag {
			v.hasTag = true
		}
		v.regs = append(v.regs, &r)
		v.byIssuer[r.Issuer] = append(v.byIssuer[r.Issuer], &r)
	}
	if err := checkRegistrations(v.regs); err != nil {
		return nil, fmt.Errorf("wag: %w", err)
	}
	for a := range algSet {
		v.algs = append(v.algs, a)
	}
	return v, nil
}

func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	return append([]string{}, s...)
}

// Verify runs the whole oauth-wag contract for one token request: Check (steps
// 1-14), the registration's Policy (steps 15-17) and Consume (step 18). scope is
// the request's scope parameter, nil if absent. It returns the grant and the
// granted scopes, or an *Error.
func (v *Validator) Verify(ctx context.Context, assertion, resource string, scope *string) (*Grant, []string, error) {
	g, err := v.Check(ctx, assertion)
	if err != nil {
		return nil, nil, err
	}
	reg := v.regByName(g.Registration)
	if reg == nil || reg.Policy == nil {
		return nil, nil, &Error{Code: CodeServerError, Reason: ReasonInternal, Actor: ActorAdministrator,
			Description: "registration has no policy"}
	}
	scopes, err := reg.Policy.Authorize(g, resource, v.reqRes, scope)
	if err != nil {
		return nil, nil, err
	}
	if err := v.Consume(ctx, g); err != nil {
		return nil, nil, err
	}
	return g, scopes, nil
}

// Registration returns the normalized registration with the given name.
func (v *Validator) Registration(name string) (Registration, bool) {
	for _, r := range v.regs {
		if r.Name == name {
			return r.clone(), true
		}
	}
	return Registration{}, false
}

// Registrations returns copies of all normalized registrations.
func (v *Validator) Registrations() []Registration {
	out := make([]Registration, 0, len(v.regs))
	for _, r := range v.regs {
		out = append(out, r.clone())
	}
	return out
}

// Validate checks an assertion and, if a replay cache is configured, consumes
// its jti. It is Check followed by Consume. Every failure is an *Error.
//
// An authorization server that applies policy after validation should call
// Check, then its policy, then Consume, so that a refused request does not
// burn the jti (the check order shared with cB-Sigma/oauth-wag).
func (v *Validator) Validate(ctx context.Context, assertion string) (*Grant, error) {
	g, err := v.Check(ctx, assertion)
	if err != nil {
		return nil, err
	}
	if err := v.Consume(ctx, g); err != nil {
		return nil, err
	}
	return g, nil
}

// Consume records the grant's jti as used. It returns a replay error if the
// jti was already recorded, and fails closed if the cache errors. It is a
// no-op without a replay cache.
func (v *Validator) Consume(ctx context.Context, g *Grant) error {
	if g == nil {
		return errors.New("wag: Consume called with a nil grant")
	}
	if !v.now().Before(g.ExpiresAt.Add(v.skew)) {
		return platformErr(ReasonExpired, "assertion has expired", nil)
	}
	if v.replay == nil {
		return nil
	}
	claim := ""
	if r := v.regByName(g.Registration); r != nil && r.Tenant != nil {
		claim = r.Tenant.Claim
	}
	fresh, err := v.replay.Claim(ctx, ReplayKey(g.Agent.Issuer, claim, g.Agent.Tenant, g.JTI), g.ExpiresAt.Add(v.skew))
	if err != nil {
		return unavailableErr(ReasonReplayUnavailable, "replay protection is unavailable; retry later", err)
	}
	if !fresh {
		return platformErr(ReasonReplay, "assertion has already been used (jti replay)", nil)
	}
	return nil
}

func (v *Validator) regByName(name string) *Registration {
	for _, r := range v.regs {
		if r.Name == name {
			return r
		}
	}
	return nil
}

// Check validates an assertion without consuming its jti.
//
// Checks run in the fixed order of the shared contract (cB-Sigma/oauth-wag
// docs/design.md section 4) and the first failure wins: malformed input,
// typ, algorithm, crit, iss, registration match, typ for the matched
// profile, per-issuer algorithm, key selection, signature, claim presence
// and types, cnf, aud, time, aud_tenant, the Claude Tag subject rule.
func (v *Validator) Check(ctx context.Context, assertion string) (*Grant, error) {
	hdr, claims, err := decode(assertion)
	if err != nil {
		return nil, err
	}

	// 2. typ: oauth-wag+jwt, or "jwt"/absent decided after the match (6b).
	if !hdr.typOK {
		return nil, platformErr(ReasonTypInvalid, "assertion typ must be "+TypWAG, nil)
	}
	// 3. alg: present, a string, a supported asymmetric algorithm.
	if _, ok := supportedAlgorithms[hdr.alg]; !ok || !hdr.algOK {
		return nil, platformErr(ReasonAlgNotAllowed, "the signature algorithm is missing or not allowed", nil)
	}
	// 4. crit
	if hdr.crit {
		return nil, platformErr(ReasonCritUnsupported, "assertion has a crit header, which is not supported", nil)
	}

	// 5. iss, from the unverified payload only to select a registration.
	iss, ok, err := claims.str("iss")
	if !ok {
		return nil, platformErr(ReasonClaimMissing, "assertion has no iss claim", nil)
	}
	if err != nil || iss == "" {
		return nil, platformErr(ReasonClaimInvalid, "iss must be a non-empty string", err)
	}
	// 6. registration match.
	reg, err := v.match(iss, claims)
	if err != nil {
		return nil, err
	}
	// 6b. typ "jwt" or absent only for the Claude Tag profile.
	if hdr.typLoose && reg.Profile != ProfileClaudeTag {
		return nil, platformErr(ReasonTypInvalid, "assertion typ must be "+TypWAG, nil)
	}
	// 7. per-registration algorithm.
	if !contains(reg.Algorithms, hdr.alg) {
		return nil, platformErr(ReasonAlgNotAllowed, "the signature algorithm is not allowed for this issuer", nil)
	}

	// 8 (first part): a kid that is present must be a non-empty string.
	if hdr.kidSet && !hdr.kidOK {
		return nil, platformErr(ReasonKeyNotFound, "assertion kid must be a non-empty string", nil)
	}
	// decode has already checked the three segments are strict base64url.
	dot := strings.LastIndexByte(assertion, '.')
	sig, _ := base64.RawURLEncoding.Strict().DecodeString(assertion[dot+1:])
	// 8-9. key selection and signature.
	if err := v.verify(ctx, reg, []byte(assertion[:dot]), sig, hdr); err != nil {
		return nil, err
	}
	// 10-15. claims.
	g, err := v.checkClaims(reg, claims)
	if err != nil {
		return nil, err
	}
	g.Algorithm = hdr.alg
	g.KeyID = hdr.kid
	return g, nil
}

type header struct {
	alg      string
	algOK    bool
	kid      string
	kidSet   bool // kid present
	kidOK    bool // kid present and a non-empty string
	typOK    bool // step 2 passes
	typLoose bool // typ is "jwt" or absent: decided at step 6b
	crit     bool
}

// decode splits a compact JWS and checks step 1 (malformed) of the contract:
// size, three strict base64url segments, I-JSON header and payload objects,
// and no header key material or b64.
func decode(compact string) (header, claimSet, error) {
	hs, claims, err := decodeParts(compact)
	if err != nil {
		return header{}, claimSet{}, err
	}
	return headerOf(hs), claims, nil
}

// decodeParts checks step 1 and returns the header and claims objects.
func decodeParts(compact string) (claimSet, claimSet, error) {
	mal := func(desc string, err error) (claimSet, claimSet, error) {
		return claimSet{}, claimSet{}, platformErr(ReasonMalformed, desc, err)
	}
	if len(compact) == 0 {
		return mal("assertion is empty", nil)
	}
	if len(compact) > MaxAssertionBytes {
		return mal("assertion is too large", nil)
	}
	for i := 0; i < len(compact); i++ {
		if !isB64URLOrDot(compact[i]) {
			return mal("assertion contains characters outside base64url", nil)
		}
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return mal("assertion is not a compact JWS (JWE and JSON serialization are not accepted)", nil)
	}
	enc := base64.RawURLEncoding.Strict()
	hb, err := enc.DecodeString(parts[0])
	if err != nil {
		return mal("assertion header is not strict base64url", err)
	}
	pb, err := enc.DecodeString(parts[1])
	if err != nil {
		return mal("assertion payload is not strict base64url", err)
	}
	if _, err := enc.DecodeString(parts[2]); err != nil {
		return mal("assertion signature is not strict base64url", err)
	}
	if err := checkIJSON(hb); err != nil {
		return mal("assertion header is not an I-JSON object", err)
	}
	if err := checkIJSON(pb); err != nil {
		return mal("assertion claims are not an I-JSON object", err)
	}
	hs, err := parseClaims(hb)
	if err != nil {
		return mal("assertion header is not a JSON object", err)
	}
	claims, err := parseClaims(pb)
	if err != nil {
		return mal("assertion claims are not a JSON object", err)
	}
	for _, p := range []string{"jku", "jwk", "x5u", "x5c", "b64"} {
		if _, ok := hs.raw[p]; ok {
			return mal("assertion header carries "+p+", which is not accepted", nil)
		}
	}
	return hs, claims, nil
}

// headerOf extracts the header parameters the checks use.
func headerOf(hs claimSet) header {
	var h header
	// typ (step 2): absent, or a string normalising to oauth-wag+jwt or jwt.
	if raw, present := hs.raw["typ"]; !present {
		h.typOK, h.typLoose = true, true
	} else if t, ok := rawString(raw); ok {
		switch normTyp(t) {
		case TypWAG:
			h.typOK = true
		case "jwt":
			h.typOK, h.typLoose = true, true
		}
	}
	if a, ok := rawString(hs.raw["alg"]); ok {
		h.alg, h.algOK = a, true
	}
	if raw, present := hs.raw["kid"]; present {
		h.kidSet = true
		if k, ok := rawString(raw); ok && k != "" {
			h.kid, h.kidOK = k, true
		}
	}
	_, h.crit = hs.raw["crit"]
	return h
}

// normTyp lower-cases ASCII letters and strips one "application/" prefix;
// any non-ASCII byte makes the value unusable.
func normTyp(t string) string {
	b := []byte(t)
	for i, c := range b {
		if c >= 0x80 {
			return ""
		}
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return strings.TrimPrefix(string(b), "application/")
}

func rawString(raw json.RawMessage) (string, bool) {
	if raw == nil || isNull(raw) {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func (v *Validator) match(iss string, c claimSet) (*Registration, error) {
	candidates := v.byIssuer[iss]
	if len(candidates) == 0 {
		return nil, adminErr(ReasonIssuerUnknown, "the assertion's issuer is not a trusted workload identity provider")
	}
	var matched []*Registration
	for _, r := range candidates {
		if r.Tenant == nil {
			matched = append(matched, r)
			continue
		}
		val, ok := rawString(c.raw[r.Tenant.Claim])
		if ok && val == r.Tenant.Value {
			matched = append(matched, r)
		}
	}
	switch len(matched) {
	case 0:
		return nil, adminErr(ReasonTenantUnknown, "the assertion's tenant is not registered for this issuer")
	case 1:
		return matched[0], nil
	default:
		return nil, adminErr(ReasonIssuerAmbiguous, "the assertion matches more than one issuer registration")
	}
}

func (v *Validator) verify(ctx context.Context, reg *Registration, input, sig []byte, h header) error {
	return selectAndVerify(ctx, reg.Keys, input, sig, h)
}

// selectAndVerify runs steps 8-9: key selection among src's keys, then the signature.
func selectAndVerify(ctx context.Context, src keys.Source, input, sig []byte, h header) error {
	if h.kidSet && !h.kidOK {
		return platformErr(ReasonKeyNotFound, "assertion kid must be a non-empty string", nil)
	}
	ks, err := src.Keys(ctx, h.kid)
	if err != nil {
		return unavailableErr(ReasonKeysUnavailable, "the issuer's keys could not be obtained; retry later", err)
	}
	var candidates []jose.JSONWebKey
	for _, k := range ks {
		if h.kidSet && k.KeyID != h.kid {
			continue
		}
		if k.Algorithm != "" && k.Algorithm != h.alg {
			continue
		}
		if !keyFitsAlg(k.Key, h.alg) {
			continue
		}
		candidates = append(candidates, k)
	}
	if len(candidates) == 0 {
		if !h.kidSet {
			return platformErr(ReasonKeyNotFound, "assertion has no kid and no key of the issuer fits its algorithm", nil)
		}
		return platformErr(ReasonKeyNotFound, "assertion kid is not a current signing key of the issuer", nil)
	}
	if !h.kidSet && len(candidates) > 1 {
		return platformErr(ReasonKeyNotFound, "assertion has no kid and several keys of the issuer fit its algorithm", nil)
	}
	for _, k := range candidates {
		if verifySignature(k.Key, h.alg, input, sig) {
			return nil
		}
	}
	return platformErr(ReasonSignatureInvalid, "assertion signature is invalid", nil)
}

// verifySignature checks a JWS signature with the standard library: ECDSA
// signatures are the fixed-size r||s, RSA signatures are exactly the modulus
// length, and PS256 uses SHA-256, MGF1-SHA-256 and a 32-byte salt.
func verifySignature(key any, alg string, input, sig []byte) bool {
	if !keyFitsAlg(key, alg) {
		return false
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return false
		}
		var digest []byte
		switch alg {
		case "ES256":
			d := sha256.Sum256(input)
			digest = d[:]
		case "ES384":
			d := sha512.Sum384(input)
			digest = d[:]
		default:
			return false
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		return ecdsa.Verify(k, digest, r, s)
	case ed25519.PublicKey:
		return alg == "EdDSA" && len(k) == ed25519.PublicKeySize && ed25519.Verify(k, input, sig)
	case *rsa.PublicKey:
		if len(sig) != k.Size() {
			return false
		}
		d := sha256.Sum256(input)
		switch alg {
		case "RS256":
			return rsa.VerifyPKCS1v15(k, crypto.SHA256, d[:], sig) == nil
		case "PS256":
			return rsa.VerifyPSS(k, crypto.SHA256, d[:], sig, &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}) == nil
		}
	}
	return false
}

func keyFitsAlg(key any, alg string) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		switch alg {
		case "ES256":
			return k.Curve == elliptic.P256()
		case "ES384":
			return k.Curve == elliptic.P384()
		case "ES512":
			return k.Curve == elliptic.P521()
		}
	case ed25519.PublicKey:
		return alg == "EdDSA"
	case *rsa.PublicKey:
		return (alg == "RS256" || alg == "PS256") && k.N.BitLen() >= 2048
	}
	return false
}

func (v *Validator) checkClaims(reg *Registration, c claimSet) (*Grant, error) {
	g := &Grant{Registration: reg.Name, Claims: c.raw}
	g.Issuer, _ = rawString(c.raw["iss"])
	inv := func(desc string) (*Grant, error) { return nil, platformErr(ReasonClaimInvalid, desc, nil) }
	miss := func(name string) (*Grant, error) {
		return nil, platformErr(ReasonClaimMissing, name+" is required", nil)
	}

	// 10. sub, aud, exp, iat, jti: presence, then type.
	raw, present := c.raw["sub"]
	if !present {
		return miss("sub")
	}
	sub, ok := rawString(raw)
	if !ok || sub == "" {
		return inv("sub must be a non-empty string")
	}
	g.Subject = sub

	raw, present = c.raw["aud"]
	if !present {
		return miss("aud")
	}
	auds, ok := audValues(raw)
	if !ok {
		return inv("aud must be a string or a non-empty array of strings")
	}

	raw, present = c.raw["exp"]
	if !present {
		return miss("exp")
	}
	exp, ok := jsonNumber(raw)
	if !ok {
		return inv("exp must be a NumericDate")
	}
	raw, present = c.raw["iat"]
	if !present {
		return miss("iat")
	}
	iat, ok := jsonNumber(raw)
	if !ok {
		return inv("iat must be a NumericDate")
	}
	raw, present = c.raw["jti"]
	if !present {
		return miss("jti")
	}
	jti, ok := rawString(raw)
	if !ok || jti == "" {
		return inv("jti must be a non-empty string")
	}
	g.JTI = jti

	if exp <= iat {
		return inv("exp must be after iat")
	}
	nbf, nbfPresent := 0.0, false
	if raw, present := c.raw["nbf"]; present {
		if nbf, ok = jsonNumber(raw); !ok {
			return inv("nbf must be a NumericDate")
		}
		nbfPresent = true
	}
	if raw, present := c.raw["scope"]; present {
		s, ok := rawString(raw)
		if !ok {
			return inv("scope must be a string")
		}
		// A scope claim without tokens counts as absent (contract step 17).
		g.Scope = SplitScope(s)
		g.ScopePresent = len(g.Scope) > 0
	}
	if raw, present := c.raw["nickname"]; present {
		s, ok := rawString(raw)
		if !ok {
			return inv("nickname must be a string")
		}
		g.Nickname = truncateRunes(s, maxNicknameRunes)
	}

	// 11. cnf
	if _, present := c.raw["cnf"]; present {
		return nil, platformErr(ReasonCnfUnsupported, "assertion has a cnf claim; proof of possession is not supported", nil)
	}
	// 12. aud: exactly one value, and it is ours.
	if len(auds) != 1 || !v.aud[auds[0]] {
		return nil, platformErr(ReasonAudMismatch, "aud does not identify this authorization server (exactly one audience)", nil)
	}
	g.Audience = auds[0]

	// 13. time, compared as doubles.
	now := float64(v.now().UnixNano()) / 1e9
	skew := v.skew.Seconds()
	switch {
	case now >= exp+skew:
		return nil, platformErr(ReasonExpired, "assertion has expired", nil)
	case nbfPresent && nbf > now+skew:
		return nil, platformErr(ReasonNotYetValid, "assertion is not yet valid (nbf)", nil)
	case iat > now+skew:
		return nil, platformErr(ReasonNotYetValid, "assertion iat is in the future", nil)
	case exp-iat > reg.MaxAssertionLifetime.Seconds():
		return nil, platformErr(ReasonLifetimeExceeded, fmt.Sprintf("assertion lifetime exp-iat exceeds %s", reg.MaxAssertionLifetime), nil)
	}
	g.ExpiresAt, g.IssuedAt = floatTime(exp), floatTime(iat)
	if nbfPresent {
		g.NotBefore = floatTime(nbf)
	}

	// 14. aud_tenant
	rawAT, atPresent := c.raw["aud_tenant"]
	at, atOK := rawString(rawAT)
	switch {
	case len(reg.AudTenants) == 0 && atPresent:
		return nil, adminErr(ReasonAudTenantInvalid, "assertion names an aud_tenant account but none is configured for this issuer")
	case len(reg.AudTenants) > 0 && (!atPresent || !atOK || !contains(reg.AudTenants, at)):
		return nil, adminErr(ReasonAudTenantInvalid, "aud_tenant must name an account of this issuer")
	}
	g.AudTenant = at

	// Platform claims: kept when they are strings, ignored otherwise.
	g.Tenant, _ = rawString(c.raw["tenant"])
	g.Workspace, _ = rawString(c.raw["workspace"])
	g.AgentID, _ = rawString(c.raw["agent_id"])
	g.Platform, _ = rawString(c.raw["platform"])

	// 15. Claude Tag subject rule.
	if reg.Profile == ProfileClaudeTag && !tagSubjectOK(g.Subject, reg.tagSubjectPrefix()) {
		return nil, adminErr(ReasonAgentNotAllowed, "sub does not belong to the pinned organization")
	}

	g.Agent = AgentKey{Issuer: reg.Issuer, Subject: g.Subject}
	if reg.Tenant != nil {
		g.Agent.Tenant = reg.Tenant.Value
	}
	return g, nil
}

// floatTime converts a NumericDate to time.Time, clamping values outside
// the representable range (they have already passed or failed the checks).
func floatTime(f float64) time.Time {
	switch {
	case f > 1e15:
		f = 1e15
	case f < -1e15:
		f = -1e15
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9))
}

// audValues parses aud: a string, or a non-empty array of strings.
func audValues(raw json.RawMessage) ([]string, bool) {
	if s, ok := rawString(raw); ok {
		return []string{s}, true
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil || len(arr) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, a := range arr {
		s, ok := rawString(a)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// SplitScope splits a scope string on U+0020 only, dropping empty tokens and
// later duplicates (the shared contract, section 4 step 17).
func SplitScope(s string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range strings.Split(s, " ") {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// ParseScope splits a space-separated scope string (RFC 6749 section 3.3)
// for configuration and request parameters: it rejects invalid characters
// and drops empty tokens and duplicates.
func ParseScope(s string) ([]string, error) {
	if len(s) > maxScopeBytes {
		return nil, errors.New("scope is too long")
	}
	out := SplitScope(s)
	for _, p := range out {
		for i := 0; i < len(p); i++ {
			ch := p[i]
			if ch < 0x21 || ch == 0x22 || ch == 0x5c || ch > 0x7e {
				return nil, errors.New("scope has invalid characters")
			}
		}
	}
	return out, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

// claimSet is the top-level JSON object of the claims.
type claimSet struct {
	raw map[string]json.RawMessage
}

func parseClaims(payload []byte) (claimSet, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	tok, err := dec.Token()
	if err != nil {
		return claimSet{}, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return claimSet{}, errors.New("claims are not a JSON object")
	}
	raw := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return claimSet{}, err
		}
		name, ok := tok.(string)
		if !ok {
			return claimSet{}, errors.New("invalid member name")
		}
		if _, dup := raw[name]; dup {
			return claimSet{}, fmt.Errorf("duplicate claim %q", name)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return claimSet{}, err
		}
		raw[name] = val
	}
	if _, err := dec.Token(); err != nil { // closing brace
		return claimSet{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return claimSet{}, errors.New("trailing data after claims")
	}
	return claimSet{raw: raw}, nil
}

// str returns a string claim. ok is false if absent; err if present but not
// a string (null included).
func (c claimSet) str(name string) (string, bool, error) {
	raw, present := c.raw[name]
	if !present {
		return "", false, nil
	}
	s, ok := rawString(raw)
	if !ok {
		return "", true, fmt.Errorf("%s is not a string", name)
	}
	return s, true, nil
}

func isNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

// tagSubjectOK requires sub to be the organization prefix followed by a
// non-empty agent id of [A-Za-z0-9_-].
func tagSubjectOK(sub, prefix string) bool {
	rest, ok := strings.CutPrefix(sub, prefix)
	if !ok || rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c == '.' || c == '/' || !isB64URLOrDot(c) {
			return false
		}
	}
	return true
}

func isB64URLOrDot(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
}
