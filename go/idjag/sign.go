package idjag

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/oauth-wag/go/wag"
)

// ErrInvalidArgument wraps every refusal of Sign (the vectors' invalid_argument).
var ErrInvalidArgument = errors.New("idjag: invalid argument")

// MaxSignTTL is the longest lifetime Sign issues.
const MaxSignTTL = time.Hour

// DefaultSignTTL is the lifetime Sign uses without WithTTL.
const DefaultSignTTL = 300 * time.Second

type signArgs struct {
	now                             time.Time
	ttl                             time.Duration
	jti                             *string
	scope, tenant, audTenant, email *string
	resource                        []string
	claims                          map[string]any
}

// SignOption sets an optional argument of Sign.
type SignOption func(*signArgs)

// WithNow sets iat (default: the current time), truncated to whole seconds.
func WithNow(t time.Time) SignOption { return func(a *signArgs) { a.now = t } }

// WithTTL sets exp - iat (default 300 s; at least 1 s, at most one hour).
func WithTTL(d time.Duration) SignOption { return func(a *signArgs) { a.ttl = d } }

// WithJTI sets jti (default: 128 random bits, base64url).
func WithJTI(jti string) SignOption { return func(a *signArgs) { a.jti = &jti } }

// WithScope sets the scope claim.
func WithScope(s string) SignOption { return func(a *signArgs) { a.scope = &s } }

// WithResource sets the resource claim: a string for one value, an array for several.
func WithResource(r ...string) SignOption {
	return func(a *signArgs) { a.resource = append([]string{}, r...) }
}

// WithTenant sets the tenant claim (multi-tenant IdPs).
func WithTenant(t string) SignOption { return func(a *signArgs) { a.tenant = &t } }

// WithAudTenant sets the aud_tenant claim.
func WithAudTenant(t string) SignOption { return func(a *signArgs) { a.audTenant = &t } }

// WithEmail sets the email claim.
func WithEmail(e string) SignOption { return func(a *signArgs) { a.email = &e } }

// WithClaims adds further claims (after the named ones, in name order). They
// may not set a named claim or cnf.
func WithClaims(c map[string]any) SignOption { return func(a *signArgs) { a.claims = c } }

var namedClaims = map[string]bool{"iss": true, "sub": true, "aud": true, "client_id": true, "iat": true,
	"exp": true, "nbf": true, "jti": true, "cnf": true, "scope": true, "resource": true, "tenant": true,
	"aud_tenant": true, "email": true}

// Sign issues an ID-JAG (typ oauth-id-jag+jwt) for tests and mock identity
// providers (docs/design-idjag.md section 7). key is a private JWK (EC P-256
// or P-384, RSA, or Ed25519); its alg (inferred from the key type when
// empty: ES256, ES384, RS256, EdDSA) and kid go in the header. The payload is
// iss, sub, aud, client_id, jti, iat, exp, then scope, resource, tenant,
// aud_tenant, email and the extra claims. ECDSA signatures are deterministic
// (RFC 6979).
//
// It refuses (ErrInvalidArgument) a ttl outside 1 s..1 h, a non-https issuer,
// an empty subject, audience, client_id or jti, an empty or duplicated
// resource, and extra claims that override a named claim or add cnf.
func Sign(key jose.JSONWebKey, issuer, subject, audience, clientID string, opts ...SignOption) (string, error) {
	a := signArgs{ttl: DefaultSignTTL}
	for _, o := range opts {
		o(&a)
	}
	bad := func(format string, v ...any) (string, error) {
		return "", fmt.Errorf("%w: %s", ErrInvalidArgument, fmt.Sprintf(format, v...))
	}
	if err := wag.CheckURL(issuer, false, false); err != nil {
		return bad("issuer: %v", err)
	}
	switch {
	case subject == "":
		return bad("subject must be non-empty")
	case clientID == "":
		return bad("client_id must be non-empty")
	case audience == "":
		return bad("audience must be non-empty")
	case a.ttl < time.Second || a.ttl > MaxSignTTL:
		return bad("ttl must be between 1 s and %s", MaxSignTTL)
	case a.jti != nil && *a.jti == "":
		return bad("jti must be non-empty")
	}
	if a.resource != nil {
		seen := map[string]bool{}
		for _, r := range a.resource {
			if r == "" || seen[r] {
				return bad("resource values must be unique non-empty strings")
			}
			seen[r] = true
		}
		if len(a.resource) == 0 {
			return bad("resource must not be empty")
		}
	}
	for k := range a.claims {
		if namedClaims[k] {
			return bad("claims cannot set %s (pass named claims as arguments)", k)
		}
	}
	alg, err := signingAlg(key)
	if err != nil {
		return bad("%v", err)
	}
	now := a.now
	if now.IsZero() {
		now = time.Now()
	}
	iat := now.Unix()
	jti := ""
	if a.jti != nil {
		jti = *a.jti
	} else {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		jti = base64.RawURLEncoding.EncodeToString(b)
	}
	p := &ordered{}
	p.add("iss", issuer)
	p.add("sub", subject)
	p.add("aud", audience)
	p.add("client_id", clientID)
	p.add("jti", jti)
	p.add("iat", iat)
	p.add("exp", iat+int64(a.ttl/time.Second))
	if a.scope != nil {
		p.add("scope", *a.scope)
	}
	switch len(a.resource) {
	case 0:
	case 1:
		p.add("resource", a.resource[0])
	default:
		p.add("resource", a.resource)
	}
	for _, kv := range []struct {
		k string
		v *string
	}{{"tenant", a.tenant}, {"aud_tenant", a.audTenant}, {"email", a.email}} {
		if kv.v != nil {
			p.add(kv.k, *kv.v)
		}
	}
	names := make([]string, 0, len(a.claims))
	for k := range a.claims {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		p.add(k, a.claims[k])
	}
	h := &ordered{}
	h.add("typ", Typ)
	h.add("alg", alg)
	if key.KeyID != "" {
		h.add("kid", key.KeyID)
	}
	hb, err := h.json()
	if err != nil {
		return bad("header: %v", err)
	}
	pb, err := p.json()
	if err != nil {
		return bad("claims are not JSON: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sig, err := signBytes(key.Key, alg, []byte(input))
	if err != nil {
		return bad("%v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func signingAlg(key jose.JSONWebKey) (string, error) {
	alg := key.Algorithm
	if alg == "" {
		switch k := key.Key.(type) {
		case *ecdsa.PrivateKey:
			switch k.Curve {
			case elliptic.P256():
				alg = "ES256"
			case elliptic.P384():
				alg = "ES384"
			}
		case *rsa.PrivateKey:
			alg = "RS256"
		case ed25519.PrivateKey:
			alg = "EdDSA"
		}
	}
	if !wag.SupportedAlgorithm(alg) {
		return "", fmt.Errorf("key algorithm %q is not supported", alg)
	}
	return alg, nil
}

func signBytes(key any, alg string, input []byte) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		var digest []byte
		var size int
		var hash crypto.Hash
		switch {
		case alg == "ES256" && k.Curve == elliptic.P256():
			d := sha256.Sum256(input)
			digest, size, hash = d[:], 32, crypto.SHA256
		case alg == "ES384" && k.Curve == elliptic.P384():
			d := sha512.Sum384(input)
			digest, size, hash = d[:], 48, crypto.SHA384
		default:
			return nil, errors.New("EC key does not fit alg")
		}
		// A nil random source selects deterministic RFC 6979 signatures.
		der, err := k.Sign(nil, digest, hash)
		if err != nil {
			return nil, err
		}
		return derToRaw(der, size)
	case *rsa.PrivateKey:
		d := sha256.Sum256(input)
		switch alg {
		case "RS256":
			return rsa.SignPKCS1v15(nil, k, crypto.SHA256, d[:])
		case "PS256":
			return rsa.SignPSS(rand.Reader, k, crypto.SHA256, d[:], &rsa.PSSOptions{SaltLength: 32})
		}
	case ed25519.PrivateKey:
		if alg == "EdDSA" {
			return ed25519.Sign(k, input), nil
		}
	}
	return nil, errors.New("the key is not a private signing key for its alg")
}

// derToRaw converts an ASN.1 ECDSA signature to JOSE's fixed-size r||s.
func derToRaw(der []byte, size int) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, err
	}
	out := make([]byte, 2*size)
	sig.R.FillBytes(out[:size])
	sig.S.FillBytes(out[size:])
	return out, nil
}

// ordered is a JSON object that keeps member order.
type ordered struct {
	keys []string
	vals []any
}

func (o *ordered) add(k string, v any) { o.keys = append(o.keys, k); o.vals = append(o.vals, v) }

func (o *ordered) json() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := encode(&buf, k); err != nil {
			return nil, err
		}
		buf.WriteByte(':')
		if err := encode(&buf, o.vals[i]); err != nil {
			return nil, err
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func encode(buf *bytes.Buffer, v any) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	buf.Write(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
	return nil
}
