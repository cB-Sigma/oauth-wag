package cimd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/oauth-wag/go/wag"
	"github.com/cB-Sigma/oauth-wag/go/wag/keys"
)

// ClientAssertionType is the RFC 7523 client assertion type.
const ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// MaxJWKSKeys is the most keys a client key set (inline jwks or jwks_uri)
// may hold.
const MaxJWKSKeys = 16

// ClientAssertionReplayKey is the replay-store key of a client assertion,
// identical in every oauth-wag language:
//
//	"oauth-wag:client-assertion:" + hex(SHA-256(n(clientID) + n(jti)))
//
// where n(x) is the netstring "<byte length>:" + x + ",".
func ClientAssertionReplayKey(clientID, jti string) string {
	h := sha256.New()
	for _, s := range []string{clientID, jti} {
		h.Write([]byte(strconv.Itoa(len(s)) + ":" + s + ","))
	}
	return "oauth-wag:client-assertion:" + hex.EncodeToString(h.Sum(nil))
}

// AuthOptions configure an Authenticator.
type AuthOptions struct {
	// HTTPClient fetches jwks_uri documents. Default: NewSafeHTTPClient with
	// the settings' MaxJWKSBytes, FetchTimeout and AllowLoopback.
	HTTPClient *http.Client
	// Now overrides the clock (tests).
	Now func() time.Time
	// KeyRefetchInterval rate-limits jwks_uri fetches per key set, also
	// for an unknown kid (default 30 s). Fetched key sets are cached for
	// CacheTTL of the response (min_cache_ttl..max_cache_ttl).
	KeyRefetchInterval time.Duration
	// MaxClients bounds the number of cached jwks_uri key sets (default
	// the settings' MaxEntries); the oldest is evicted first.
	MaxClients int
}

// Authenticator authenticates CIMD clients at the token endpoint
// (docs/design-cimd.md section 8). It is safe for concurrent use.
type Authenticator struct {
	s      *Settings
	replay wag.ReplayCache
	opt    AuthOptions

	mu      sync.Mutex
	sources *boundedMap[[2]string, *remoteKeys]
}

// NewAuthenticator validates a copy of the settings. replay is the
// single-use store for assertion jti values (any wag.ReplayCache, e.g. the
// replay package's Memory or Redis) and is required.
func NewAuthenticator(s *Settings, replay wag.ReplayCache, opt AuthOptions) (*Authenticator, error) {
	vs, err := s.validated()
	if err != nil {
		return nil, err
	}
	if replay == nil {
		return nil, cfgErr("verifier_invalid", "a replay store is required")
	}
	if opt.HTTPClient == nil {
		opt.HTTPClient = NewSafeHTTPClient(FetchOptions{MaxBytes: vs.MaxJWKSBytes, Timeout: vs.FetchTimeout,
			AllowLoopback: vs.AllowLoopback})
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.KeyRefetchInterval <= 0 {
		opt.KeyRefetchInterval = 30 * time.Second
	}
	if opt.MaxClients <= 0 {
		opt.MaxClients = vs.MaxEntries
	}
	return &Authenticator{s: vs, replay: replay, opt: opt,
		sources: newBoundedMap[[2]string, *remoteKeys](opt.MaxClients)}, nil
}

// Client is the result of client authentication.
type Client struct {
	// ClientID is the document's client_id.
	ClientID string
	// Authenticated is true only when a credential was verified
	// (private_key_jwt); a "none" client is identified, not authenticated.
	// Pass ClientID to an ID-JAG verifier (idjag.Request.ClientID) only when
	// Authenticated is true; otherwise pass nil, so a public client
	// presenting an ID-JAG is refused with client_auth_required.
	Authenticated bool
}

// AuthenticateClient is a one-off Authenticator.Authenticate (jwks_uri keys
// are not cached across calls). Pass a shared replay store: assertions are
// single use only within one store.
func AuthenticateClient(ctx context.Context, form url.Values, authorization bool, md *Metadata, s *Settings,
	replay wag.ReplayCache, opt AuthOptions) (Client, error) {
	a, err := NewAuthenticator(s, replay, opt)
	if err != nil {
		return Client{}, err
	}
	return a.Authenticate(ctx, form, authorization, md)
}

// one returns a form parameter that may appear at most once.
func one(form url.Values, name string) (string, bool, error) {
	v, ok := form[name]
	if !ok {
		return "", false, nil
	}
	if len(v) != 1 {
		return "", true, refuse(ReasonClientAssertionInvalid, "parameter "+name+" must appear once")
	}
	return v[0], true, nil
}

// Authenticate authenticates a token request's client against its
// validated metadata and returns its client_id, with Authenticated true only
// for private_key_jwt. form holds the
// decoded form parameters (client_id, client_assertion_type,
// client_assertion, client_secret); authorization says whether an
// Authorization header was sent. Failures are *wag.Error: invalid_client
// (client_auth_unexpected, client_id_mismatch, client_assertion_invalid,
// client_assertion_replay), or temporarily_unavailable (keys_unavailable,
// replay_unavailable).
func (a *Authenticator) Authenticate(ctx context.Context, form url.Values, authorization bool, md *Metadata) (Client, error) {
	id, err := a.authenticate(ctx, form, authorization, md)
	if err != nil {
		return Client{}, err
	}
	return Client{ClientID: id, Authenticated: md.AuthMethod == AuthPrivateKeyJWT}, nil
}

func (a *Authenticator) authenticate(ctx context.Context, form url.Values, authorization bool, md *Metadata) (string, error) {
	if md == nil {
		return "", errors.New("cimd: Authenticate called without metadata")
	}
	paramClient, hasParamClient, err := one(form, "client_id")
	if err != nil {
		return "", err
	}
	assertionType, hasType, err := one(form, "client_assertion_type")
	if err != nil {
		return "", err
	}
	assertion, hasAssertion, err := one(form, "client_assertion")
	if err != nil {
		return "", err
	}
	_, hasSecret, err := one(form, "client_secret")
	if err != nil {
		return "", err
	}
	cid := md.ClientID
	invalid := func(desc string) (string, error) { return "", refuse(ReasonClientAssertionInvalid, desc) }

	switch md.AuthMethod {
	case AuthNone:
		if hasAssertion || hasType || hasSecret || authorization {
			return "", refuse(ReasonClientAuthUnexpected, "this public client must not send client authentication")
		}
		if hasParamClient && paramClient != cid {
			return "", refuse(ReasonClientIDMismatch, "client_id is not the document's")
		}
		return cid, nil
	case AuthPrivateKeyJWT:
	default:
		return "", refuse(ReasonClientAuthMethodUnsupported, "unsupported client authentication method")
	}

	// 1. assertion type and presence; one method only.
	if assertionType != ClientAssertionType || assertion == "" {
		return invalid("a jwt-bearer client_assertion is required")
	}
	if hasSecret || authorization {
		return invalid("use exactly one client authentication method")
	}
	// 2. malformed
	j, err := wag.ParseJWS(assertion)
	if err != nil {
		return invalid("the client assertion is malformed")
	}
	// 3. typ
	if typ, present := j.Typ(); present && typ != "client-authentication+jwt" && typ != "jwt" {
		return invalid("typ must be client-authentication+jwt or JWT")
	}
	// 4. alg, crit
	alg, ok := j.Alg()
	if !ok || !wag.SupportedAlgorithm(alg) || j.HasCrit() {
		return invalid("alg is not allowed, or crit is present")
	}
	if _, ok := j.KeyID(); !ok {
		return invalid("kid must be a non-empty string")
	}
	// 5. keys, signature
	src, err := a.source(md)
	if err != nil {
		return "", err
	}
	if err := j.VerifySignature(ctx, src, alg); err != nil {
		if we := wag.AsError(err); we.Reason == wag.ReasonKeysUnavailable {
			e := refuse(wag.ReasonKeysUnavailable, "the client's keys could not be obtained; retry later")
			e.Err = err
			return "", e
		}
		return invalid("the client assertion signature does not verify")
	}
	c := j.Claims
	// 6. iss, sub, client_id parameter
	iss, _ := wag.JSONString(c["iss"])
	sub, _ := wag.JSONString(c["sub"])
	if _, ok := c["iss"]; !ok || iss != cid {
		return invalid("iss and sub must both be the client_id")
	}
	if _, ok := c["sub"]; !ok || sub != cid {
		return invalid("iss and sub must both be the client_id")
	}
	if hasParamClient && paramClient != cid {
		return invalid("the client_id parameter does not match the assertion")
	}
	// 7. aud: the issuer as the sole value, a string or a one-element array
	// (draft-ietf-oauth-rfc7523bis section 4); never the token endpoint.
	aud, ok := wag.JSONString(c["aud"])
	if !ok {
		var one []json.RawMessage
		if json.Unmarshal(c["aud"], &one) == nil && len(one) == 1 {
			aud, ok = wag.JSONString(one[0])
		}
	}
	if !ok || aud != a.s.Issuer {
		return invalid("aud must be this authorization server's issuer as its sole value")
	}
	// 8. time
	exp, ok := wag.JSONNumber(c["exp"])
	if !ok {
		return invalid("exp is required and must be a number")
	}
	iat, iatOK := wag.JSONNumber(c["iat"])
	_, iatPresent := c["iat"]
	nbf, nbfOK := wag.JSONNumber(c["nbf"])
	_, nbfPresent := c["nbf"]
	if (iatPresent && !iatOK) || (nbfPresent && !nbfOK) {
		return invalid("iat and nbf must be numbers")
	}
	now := float64(a.opt.Now().UnixNano()) / 1e9
	skew, life := a.s.ClockSkew.Seconds(), a.s.MaxAssertionLifetime.Seconds()
	switch {
	case now >= exp+skew:
		return invalid("the client assertion has expired")
	case (nbfPresent && nbf > now+skew) || (iatPresent && iat > now+skew):
		return invalid("the client assertion is not valid yet")
	case iatPresent && (exp <= iat || exp-iat > life):
		return invalid("the client assertion lifetime is too long")
	case !iatPresent && exp-now > life+skew:
		return invalid("the client assertion's exp is too far in the future")
	}
	// 9. jti, single use.
	jti, ok := wag.JSONString(c["jti"])
	if !ok || jti == "" {
		return invalid("jti must be a non-empty string")
	}
	until := time.Unix(0, int64((exp+skew)*1e9))
	fresh, err := a.replay.Claim(ctx, ClientAssertionReplayKey(cid, jti), until)
	if err != nil {
		e := refuse(wag.ReasonReplayUnavailable, "replay protection is unavailable; retry later")
		e.Err = err
		return "", e
	}
	if !fresh {
		return "", refuse(ReasonClientAssertionReplay, "this client assertion was already used")
	}
	return cid, nil
}

// jwksHostOK applies the client_id host rules (IPv4 spelling, localhost
// and special-use literals, allowed_hosts) to a jwks_uri.
func jwksHostOK(raw string, s *Settings) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return numericHostOK(host) && !hostRefused(host, s.AllowLoopback) && hostAllowed(host, s.AllowedHosts)
}

// emptyKeys is a key source without keys (an inline JWK Set with no usable key).
type emptyKeys struct{}

func (emptyKeys) Keys(context.Context, string) ([]jose.JSONWebKey, error) { return nil, nil }

// staticKeys is a parsed inline JWK Set.
type staticKeys []jose.JSONWebKey

func (k staticKeys) Keys(context.Context, string) ([]jose.JSONWebKey, error) {
	return slices.Clone(k), nil
}

func (a *Authenticator) source(md *Metadata) (keys.Source, error) {
	if md.JWKSURI == "" {
		if len(md.JWKS) == 0 {
			return emptyKeys{}, nil
		}
		ks, err := parseClientJWKS(md.JWKS)
		if err != nil { // an invalid set: no key verifies
			return emptyKeys{}, nil
		}
		return staticKeys(ks), nil
	}
	if err := wag.CheckURL(md.JWKSURI, a.s.AllowLoopback, true); err != nil || !jwksHostOK(md.JWKSURI, a.s) {
		return nil, refuse(ReasonClientAssertionInvalid, "the client's jwks_uri cannot be used")
	}
	k := [2]string{md.ClientID, md.JWKSURI}
	a.mu.Lock()
	defer a.mu.Unlock()
	if src, ok := a.sources.get(k); ok {
		return src, nil
	}
	src := &remoteKeys{uri: md.JWKSURI, s: a.s, client: a.opt.HTTPClient, now: a.opt.Now,
		refetch: a.opt.KeyRefetchInterval}
	a.sources.put(k, src)
	return src, nil
}
