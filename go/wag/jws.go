package wag

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/cB-Sigma/oauth-wag/go/wag/keys"
)

// JWS is a compact JWS that passed step 1 (malformed) of the shared contract
// (docs/design.md section 4): at most MaxAssertionBytes, three strict base64url
// segments, I-JSON header and claims objects, and no jku, jwk, x5u, x5c or b64
// header. It is the parser the Validator uses, exported for the sibling idjag
// and cimd packages and for token endpoints that dispatch on typ; most callers
// want a Validator instead. Nothing in it is verified until VerifySignature
// succeeds.
type JWS struct {
	// Header and Claims hold every member as raw JSON (do not modify).
	Header map[string]json.RawMessage
	Claims map[string]json.RawMessage

	h            header
	signingInput []byte
	signature    []byte
}

// ParseJWS runs step 1 of the contract. Failures are *Error with reason malformed.
func ParseJWS(compact string) (*JWS, error) {
	hs, claims, err := decodeParts(compact)
	if err != nil {
		return nil, err
	}
	dot := strings.LastIndexByte(compact, '.')
	sig, _ := base64.RawURLEncoding.Strict().DecodeString(compact[dot+1:])
	return &JWS{Header: hs.raw, Claims: claims.raw, h: headerOf(hs),
		signingInput: []byte(compact[:dot]), signature: sig}, nil
}

// Typ returns the header typ normalised as the contract compares it (ASCII
// lower case, one leading "application/" removed) and whether typ is present.
// A typ that is not an ASCII string normalises to "", which matches no type.
func (j *JWS) Typ() (typ string, present bool) {
	raw, present := j.Header["typ"]
	if !present {
		return "", false
	}
	t, ok := rawString(raw)
	if !ok {
		return "", true
	}
	return NormalizeTyp(t), true
}

// Alg returns the header alg if it is a string.
func (j *JWS) Alg() (string, bool) { return j.h.alg, j.h.algOK }

// HasCrit reports whether the header has a crit parameter (any value).
func (j *JWS) HasCrit() bool { return j.h.crit }

// KeyID returns the header kid; ok is false if kid is present but not a
// non-empty string (a key_not_found refusal).
func (j *JWS) KeyID() (kid string, ok bool) { return j.h.kid, !j.h.kidSet || j.h.kidOK }

// VerifySignature runs steps 8 and 9 of the contract for alg, which the
// caller has already allow-listed: key selection among src's keys by kid and
// algorithm (a refetch on an unknown kid is up to src), then the signature.
// Failures are *Error with reason key_not_found, keys_unavailable or
// signature_invalid.
func (j *JWS) VerifySignature(ctx context.Context, src keys.Source, alg string) error {
	h := j.h
	h.alg = alg
	return selectAndVerify(ctx, src, j.signingInput, j.signature, h)
}

// NormalizeTyp lower-cases ASCII letters and strips one "application/"
// prefix, as the contract compares typ values. Non-ASCII input yields "".
func NormalizeTyp(t string) string { return normTyp(t) }

// JSONNumber reads a raw JSON value as a finite number (NumericDate rules:
// booleans, strings and null are not numbers).
func JSONNumber(raw json.RawMessage) (float64, bool) { return jsonNumber(raw) }

// JSONString reads a raw JSON value as a string (null is not a string).
func JSONString(raw json.RawMessage) (string, bool) { return rawString(raw) }

// CheckIJSONObject reports whether b is I-JSON text (RFC 7493) for one JSON
// object: strict UTF-8 without a byte order mark, no duplicate member names,
// finite numbers, no noncharacters, nesting depth at most 32.
func CheckIJSONObject(b []byte) error { return checkIJSON(b) }
