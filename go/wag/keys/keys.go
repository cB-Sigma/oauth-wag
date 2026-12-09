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
	"strings"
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

// privateMembers are dropped before a JWK is parsed, so a published private
// key is used for its public part, as the other oauth-wag languages do.
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// jwkMembers are the member names go-jose reads; encoding/json matches them
// case-insensitively, so a key spelling one of them in another case is skipped.
var jwkMembers = []string{"kty", "crv", "x", "y", "n", "e", "kid", "alg", "use", "key_ops",
	"x5c", "x5u", "x5t", "x5t#s256", "d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// ParseJWKS parses a JWK Set and returns only public keys usable for
// signature verification. Unusable entries are skipped: symmetric keys, use
// other than "sig", key_ops that is not an array containing "verify", unknown
// key types or curves, invalid points, RSA moduli outside 2048-4096 bits and
// RSA exponents that are even, under 3 or at least 2^31. Private members are
// ignored. Member names are matched exactly. It fails only if no usable key
// remains.
func ParseJWKS(b []byte) ([]jose.JSONWebKey, error) {
	var set map[string]json.RawMessage
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, fmt.Errorf("keys: parse JWK Set: %w", err)
	}
	var keysRaw []json.RawMessage
	if v, ok := set["keys"]; !ok || json.Unmarshal(v, &keysRaw) != nil {
		return nil, errors.New("keys: JWK Set has no keys array")
	}
	var out []jose.JSONWebKey
	for i, r := range keysRaw {
		if nullMember(r, "kid", "alg", "use", "key_ops") {
			continue // a member present as null makes the key unusable (contract)
		}
		r, ok := exactPublicMembers(r)
		if !ok {
			continue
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
		if rk, ok := k.Key.(*rsa.PublicKey); ok && (rk.N.BitLen() < 2048 || rk.N.BitLen() > 4096 ||
			rk.E < 3 || rk.E%2 == 0 || int64(rk.E) >= 1<<31) {
			continue
		}
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil, ErrNoKeys
	}
	return out, nil
}

// exactPublicMembers drops private members and refuses a key whose member
// names differ only in case from ones go-jose reads.
func exactPublicMembers(r json.RawMessage) (json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(r, &m) != nil {
		return nil, false
	}
	for name := range m {
		for _, want := range jwkMembers {
			if name != want && strings.EqualFold(name, want) {
				return nil, false
			}
		}
	}
	for _, name := range privateMembers {
		delete(m, name)
	}
	out, err := json.Marshal(m)
	return out, err == nil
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
