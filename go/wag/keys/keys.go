// Package keys obtains the public keys of a Workload Identity Provider for a
// single issuer registration: from an inline JWK Set, from a JWK Set URL, or
// from the jwks_uri of the issuer's own RFC 8414 / OpenID Connect discovery
// document.
//
// Keys are only ever looked up for an issuer that an administrator registered.
// Nothing in an assertion (jku, jwk, x5u, x5c) is ever used to locate keys.
package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// ErrNoKeys is returned when a source has no usable verification key.
var ErrNoKeys = errors.New("keys: no usable verification keys")

// Source returns the verification keys of one issuer registration.
type Source interface {
	// Keys returns the current key set. When kid is non-empty and not present
	// in the cached set, a remote source may refetch (rate-limited) before
	// returning. Callers must still select by kid themselves.
	Keys(ctx context.Context, kid string) ([]jose.JSONWebKey, error)
}

// Static is a fixed, administrator-provided JWK Set.
type Static struct {
	keys []jose.JSONWebKey
}

// NewStatic parses a JWK Set document and keeps its public signature keys.
func NewStatic(jwksJSON []byte) (*Static, error) {
	ks, err := ParseJWKS(jwksJSON)
	if err != nil {
		return nil, err
	}
	return &Static{keys: ks}, nil
}

// Len is the number of usable keys.
func (s *Static) Len() int { return len(s.keys) }

// Keys implements Source.
func (s *Static) Keys(context.Context, string) ([]jose.JSONWebKey, error) {
	if len(s.keys) == 0 {
		return nil, ErrNoKeys
	}
	return slices.Clone(s.keys), nil
}

// ParseJWKS parses a JWK Set and returns only public keys usable for
// signature verification. Unusable entries are skipped: symmetric or private
// keys, use other than "sig", key_ops without "verify", unknown key types or
// curves, invalid points, and RSA keys under 2048 bits or with a weak
// exponent. It fails only if no usable key remains.
func ParseJWKS(b []byte) ([]jose.JSONWebKey, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("keys: parse JWK Set: %w", err)
	}
	var out []jose.JSONWebKey
	for i, r := range raw.Keys {
		if nullMember(r, "kid", "alg", "use", "key_ops") {
			continue // a member present as null makes the key unusable (contract)
		}
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(r); err != nil {
			// Skip keys we cannot parse (e.g. unknown kty) rather than
			// failing the whole set: issuers may publish key types we do not
			// support alongside ones we do.
			continue
		}
		_ = i
		if !k.IsPublic() || k.Key == nil {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if ops, ok := keyOps(r); ok && !slices.Contains(ops, "verify") {
			continue
		}
		switch k.Key.(type) {
		case *ecdsa.PublicKey, ed25519.PublicKey, *rsa.PublicKey:
		default:
			continue
		}
		if rk, ok := k.Key.(*rsa.PublicKey); ok && (rk.N.BitLen() < 2048 || rk.E < 3 || rk.E%2 == 0) {
			continue
		}
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil, ErrNoKeys
	}
	return out, nil
}

func nullMember(r json.RawMessage, names ...string) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(r, &m) != nil {
		return false
	}
	for _, n := range names {
		if v, ok := m[n]; ok && string(bytes.TrimSpace(v)) == "null" {
			return true
		}
	}
	return false
}

// cache holds a fetched key set with timing information. It is shared by the
// remote sources.
type cache struct {
	mu        sync.Mutex
	keys      []jose.JSONWebKey
	fetchedAt time.Time // last successful fetch
	triedAt   time.Time // last attempt, successful or not
}

func (c *cache) snapshot() ([]jose.JSONWebKey, time.Time, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keys, c.fetchedAt, c.triedAt
}

// keyOps returns the key_ops member if present. A key_ops that is not an
// array of strings is returned as present and empty, so the key is skipped.
func keyOps(raw json.RawMessage) ([]string, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, true
	}
	v, ok := m["key_ops"]
	if !ok {
		return nil, false
	}
	var ops []string
	if err := json.Unmarshal(v, &ops); err != nil || ops == nil {
		return nil, true
	}
	return ops, true
}

func hasKid(ks []jose.JSONWebKey, kid string) bool {
	for _, k := range ks {
		if k.KeyID == kid {
			return true
		}
	}
	return false
}
