// Package cimd lets an authorization server accept OAuth clients whose
// client_id is the URL of a Client ID Metadata Document
// (draft-ietf-oauth-client-id-metadata-document-03): it checks client_id
// URLs, fetches documents with an SSRF-safe HTTP client, validates and caches
// them, and authenticates clients with "none" or private_key_jwt using the
// document's keys.
//
//	s, _ := cimd.ParseSettings(settingsJSON)        // or DefaultSettings + Validate
//	resolver, _ := cimd.NewResolver(s, cimd.ResolverOptions{})
//	auth, _ := cimd.NewAuthenticator(s, replayStore, cimd.AuthOptions{})
//	md, err := resolver.Resolve(ctx, form.Get("client_id"))
//	client, err := auth.Authenticate(ctx, form, r.Header.Get("Authorization") != "", md)
//	// For an ID-JAG: pass the client_id only when it was authenticated
//	// (private_key_jwt); a "none" client is not, and must be refused
//	// (client_auth_required).
//	req := idjag.Request{}
//	if client.Authenticated {
//		req.ClientID = &client.ClientID
//	}
//
// Failures are *wag.Error with Code invalid_client (client_metadata_unavailable
// has StatusCode 503 and is retryable), or temporarily_unavailable for
// keys_unavailable and replay_unavailable. The contract is
// docs/design-cimd.md; spec/vectors/cimd.json is its executable form.
package cimd

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/config"
	"github.com/cB-Sigma/oauth-wag/go/internal/jsonconf"
	"github.com/cB-Sigma/oauth-wag/go/wag"
)

// Client authentication methods a CIMD client may use (secret-based methods never).
const (
	AuthPrivateKeyJWT = "private_key_jwt"
	AuthNone          = "none"
)

// JWTBearer is the jwt-bearer grant type.
const JWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// Settings say how this authorization server accepts CIMD clients
// (docs/design-cimd.md section 2). Start from DefaultSettings and call
// Validate after changing fields; the constructors in this package validate
// a copy. Durations are used as given.
type Settings struct {
	// Issuer is this server's issuer identifier (client assertion aud).
	Issuer string
	// TokenEndpoint, if set, is also accepted as client assertion aud.
	TokenEndpoint string
	// TrustedIdentifiers are other AS/RS identifiers; a client_id equal to
	// one of them (or to Issuer or TokenEndpoint) is refused.
	TrustedIdentifiers []string
	// AllowedHosts, if non-nil, restricts client_id and jwks_uri hosts:
	// exact names, or "*.example.com" for any subdomain (not the apex).
	AllowedHosts []string
	// AllowQuery permits a query in client_id URLs.
	AllowQuery bool
	// AuthMethods are the supported methods in preference order
	// (private_key_jwt and/or none).
	AuthMethods []string
	// GrantTypes and ResponseTypes this server supports.
	GrantTypes    []string
	ResponseTypes []string
	// MaxDocumentBytes bounds a metadata document (1 to MaxDocumentBytesLimit).
	MaxDocumentBytes int64
	// FetchTimeout is a hard deadline for a whole fetch (0 < t <= 60 s).
	FetchTimeout time.Duration
	// MinCacheTTL and MaxCacheTTL bound how long a document is cached.
	MinCacheTTL, MaxCacheTTL time.Duration
	// MaxJWKSBytes bounds a fetched jwks_uri key set (1 to
	// MaxDocumentBytesLimit, default 16384).
	MaxJWKSBytes int64
	// MaxEntries bounds the resolver's state: at most this many cached
	// documents and at most this many remembered failures (oldest evicted
	// first), and as many cached jwks_uri key sets.
	MaxEntries int
	// MinFetchInterval: after a failed fetch, one client_id is not fetched
	// again for this long (requests in between get the same refusal).
	MinFetchInterval time.Duration
	// ClockSkew (0..60 s) and MaxAssertionLifetime apply to client assertions.
	ClockSkew            time.Duration
	MaxAssertionLifetime time.Duration
	// AllowLoopback permits localhost and loopback addresses, and http for
	// them. Development only.
	AllowLoopback bool
}

// DefaultSettings returns the contract's defaults for issuer.
func DefaultSettings(issuer string) Settings {
	return Settings{
		Issuer:               issuer,
		TrustedIdentifiers:   []string{},
		AuthMethods:          []string{AuthPrivateKeyJWT, AuthNone},
		GrantTypes:           []string{"authorization_code", "refresh_token", JWTBearer},
		ResponseTypes:        []string{"code"},
		MaxDocumentBytes:     5120,
		FetchTimeout:         5 * time.Second,
		MinCacheTTL:          300 * time.Second,
		MaxCacheTTL:          86400 * time.Second,
		MinFetchInterval:     10 * time.Second,
		MaxEntries:           10000,
		MaxJWKSBytes:         16384,
		ClockSkew:            30 * time.Second,
		MaxAssertionLifetime: 300 * time.Second,
	}
}

// MaxDocumentBytesLimit is the largest accepted MaxDocumentBytes and
// MaxJWKSBytes (1 MiB).
const MaxDocumentBytesLimit = 1 << 20

var (
	hostLabel   = `[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?`
	hostPattern = `(?:` + hostLabel + `(?:\.` + hostLabel + `)*|\[[0-9A-Fa-f:.]+\])`
	allowedHost = regexp.MustCompile(`^(?:\*\.)?` + hostPattern + `$`)
)

func cfgErr(code, format string, a ...any) error {
	return &config.Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// Validate checks the settings and lower-cases AllowedHosts. Errors are
// *config.Error: issuer_invalid for Issuer and TokenEndpoint,
// verifier_invalid otherwise.
func (s *Settings) Validate() error {
	if err := wag.CheckURL(s.Issuer, true, false); err != nil {
		return cfgErr("issuer_invalid", "issuer: %v", err)
	}
	if s.TokenEndpoint != "" {
		if err := wag.CheckURL(s.TokenEndpoint, true, false); err != nil {
			return cfgErr("issuer_invalid", "token_endpoint: %v", err)
		}
	}
	strs := func(name string, l []string, emptyOK bool) error {
		if !emptyOK && len(l) == 0 {
			return cfgErr("verifier_invalid", "%s must be a non-empty list of strings", name)
		}
		for _, x := range l {
			if x == "" {
				return cfgErr("verifier_invalid", "%s must not contain empty strings", name)
			}
		}
		return nil
	}
	if err := strs("trusted_identifiers", s.TrustedIdentifiers, true); err != nil {
		return err
	}
	if s.AllowedHosts != nil {
		if err := strs("allowed_hosts", s.AllowedHosts, false); err != nil {
			return err
		}
		hosts := make([]string, len(s.AllowedHosts))
		for i, h := range s.AllowedHosts {
			if !allowedHost.MatchString(h) {
				return cfgErr("verifier_invalid", "allowed_hosts entries must be host names or *.domain")
			}
			hosts[i] = strings.ToLower(h)
		}
		s.AllowedHosts = hosts
	}
	if err := strs("auth_methods", s.AuthMethods, false); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, m := range s.AuthMethods {
		if m != AuthPrivateKeyJWT && m != AuthNone {
			return cfgErr("verifier_invalid", "auth_methods may only list private_key_jwt and none, not %q", m)
		}
		if seen[m] {
			return cfgErr("verifier_invalid", "auth_methods has duplicates")
		}
		seen[m] = true
	}
	if err := strs("grant_types", s.GrantTypes, false); err != nil {
		return err
	}
	if err := strs("response_types", s.ResponseTypes, false); err != nil {
		return err
	}
	switch {
	case s.MaxDocumentBytes < 1 || s.MaxDocumentBytes > MaxDocumentBytesLimit:
		return cfgErr("verifier_invalid", "max_document_bytes must be between 1 and %d", MaxDocumentBytesLimit)
	case s.MaxJWKSBytes < 1 || s.MaxJWKSBytes > MaxDocumentBytesLimit:
		return cfgErr("verifier_invalid", "max_jwks_bytes must be between 1 and %d", MaxDocumentBytesLimit)
	case s.MaxEntries < 1:
		return cfgErr("verifier_invalid", "max_entries must be at least 1")
	case s.MinCacheTTL < time.Second || s.MaxCacheTTL < time.Second || s.MaxAssertionLifetime < time.Second:
		return cfgErr("verifier_invalid", "min_cache_ttl, max_cache_ttl and max_assertion_lifetime must be at least 1 s")
	case s.MinCacheTTL > s.MaxCacheTTL:
		return cfgErr("verifier_invalid", "min_cache_ttl must not exceed max_cache_ttl")
	case s.MinFetchInterval < 0:
		return cfgErr("verifier_invalid", "min_fetch_interval must not be negative")
	case s.ClockSkew < 0 || s.ClockSkew > wag.MaxClockSkew:
		return cfgErr("verifier_invalid", "clock_skew must be between 0 and 60 s")
	case s.FetchTimeout <= 0 || s.FetchTimeout > 60*time.Second:
		return cfgErr("verifier_invalid", "fetch_timeout must be in (0, 60] seconds")
	}
	return nil
}

// validated returns a validated copy.
func (s *Settings) validated() (*Settings, error) {
	if s == nil {
		return nil, cfgErr("verifier_invalid", "settings are required")
	}
	c := *s
	c.TrustedIdentifiers = append([]string{}, s.TrustedIdentifiers...)
	if s.AllowedHosts != nil {
		c.AllowedHosts = append([]string{}, s.AllowedHosts...)
	}
	c.AuthMethods = append([]string{}, s.AuthMethods...)
	c.GrantTypes = append([]string{}, s.GrantTypes...)
	c.ResponseTypes = append([]string{}, s.ResponseTypes...)
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// ParseSettings reads the JSON shape of "default_settings" in
// spec/vectors/cimd.json, strictly: unknown or null members (a null
// token_endpoint or allowed_hosts means unset), duplicates and trailing data
// are verifier_invalid; integer settings are whole seconds or bytes, and
// fetch_timeout is a number of seconds. Absent members take the defaults.
func ParseSettings(raw []byte) (*Settings, error) {
	m, err := jsonconf.Decode(raw)
	if err != nil {
		return nil, cfgErr("verifier_invalid", "settings are not a JSON object")
	}
	known := map[string]bool{"issuer": true, "token_endpoint": true, "trusted_identifiers": true,
		"allowed_hosts": true, "allow_query": true, "auth_methods": true, "grant_types": true,
		"response_types": true, "max_document_bytes": true, "fetch_timeout": true, "min_cache_ttl": true,
		"max_cache_ttl": true, "min_fetch_interval": true, "max_entries": true, "max_jwks_bytes": true, "clock_skew": true, "max_assertion_lifetime": true,
		"allow_loopback": true}
	for k, v := range m {
		if !known[k] {
			return nil, cfgErr("verifier_invalid", "unknown setting %s", k)
		}
		if v == nil && k != "token_endpoint" && k != "allowed_hosts" {
			return nil, cfgErr("verifier_invalid", "%s must not be null", k)
		}
	}
	issuer, ok := m["issuer"].(string)
	if !ok {
		return nil, cfgErr("issuer_invalid", "issuer is required")
	}
	s := DefaultSettings(issuer)
	if v, ok := m["token_endpoint"]; ok && v != nil {
		te, ok := v.(string)
		if !ok {
			return nil, cfgErr("issuer_invalid", "token_endpoint must be a string")
		}
		s.TokenEndpoint = te
	}
	lists := map[string]*[]string{"trusted_identifiers": &s.TrustedIdentifiers, "auth_methods": &s.AuthMethods,
		"grant_types": &s.GrantTypes, "response_types": &s.ResponseTypes, "allowed_hosts": &s.AllowedHosts}
	for k, dst := range lists {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		l, ok := jsonconf.StrList(v)
		if !ok {
			return nil, cfgErr("verifier_invalid", "%s must be a list of strings", k)
		}
		*dst = l
	}
	for k, dst := range map[string]*bool{"allow_query": &s.AllowQuery, "allow_loopback": &s.AllowLoopback} {
		if v, ok := m[k]; ok {
			b, ok := v.(bool)
			if !ok {
				return nil, cfgErr("verifier_invalid", "%s must be a boolean", k)
			}
			*dst = b
		}
	}
	durations := map[string]*time.Duration{"min_cache_ttl": &s.MinCacheTTL, "max_cache_ttl": &s.MaxCacheTTL,
		"min_fetch_interval": &s.MinFetchInterval, "clock_skew": &s.ClockSkew,
		"max_assertion_lifetime": &s.MaxAssertionLifetime}
	for k, dst := range durations {
		if v, ok := m[k]; ok {
			n, ok := jsonconf.Integer(v)
			if !ok {
				return nil, cfgErr("verifier_invalid", "%s must be an integer number of seconds", k)
			}
			*dst = jsonconf.Secs(n)
		}
	}
	for k, dst := range map[string]*int64{"max_document_bytes": &s.MaxDocumentBytes, "max_jwks_bytes": &s.MaxJWKSBytes} {
		if v, ok := m[k]; ok {
			n, ok := jsonconf.Integer(v)
			if !ok {
				return nil, cfgErr("verifier_invalid", "%s must be an integer", k)
			}
			*dst = n
		}
	}
	if v, ok := m["max_entries"]; ok {
		n, ok := jsonconf.Integer(v)
		if !ok || n < 1 || n > math.MaxInt32 {
			return nil, cfgErr("verifier_invalid", "max_entries must be a positive integer")
		}
		s.MaxEntries = int(n)
	}
	if v, ok := m["fetch_timeout"]; ok {
		f, ok := jsonconf.Number(v)
		if !ok || f <= 0 || f > 60 {
			return nil, cfgErr("verifier_invalid", "fetch_timeout must be a number of seconds in (0, 60]")
		}
		s.FetchTimeout = time.Duration(f * float64(time.Second))
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}
