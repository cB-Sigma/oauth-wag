package wag

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"
)

// ReplayCache makes assertion identifiers single-use. Claim must be atomic:
// two concurrent calls for the same key must not both return fresh=true.
// The Validator treats any error as a refusal (fail closed).
//
// The module's replay package provides in-memory and Redis implementations.
type ReplayCache interface {
	// Claim records key until the given time and reports whether it was
	// not already recorded.
	Claim(ctx context.Context, key string, until time.Time) (fresh bool, err error)
}

// ReplayKey is the replay-store key shared by every oauth-wag
// implementation, so stores can be shared across languages:
//
//	"oauth-wag:jti:" + hex(SHA-256(n(issuer) + n(tenantClaim) + n(tenantValue) + n(jti)))
//
// where n(x) is the netstring "<byte length>:" + x + "," and an absent tenant
// claim or value is "~".
func ReplayKey(issuer, tenantClaim, tenantValue, jti string) string {
	n := func(s string, absentOK bool) []byte {
		if absentOK && s == "" {
			return []byte("~")
		}
		return []byte(strconv.Itoa(len(s)) + ":" + s + ",")
	}
	h := sha256.New()
	h.Write(n(issuer, false))
	h.Write(n(tenantClaim, true))
	h.Write(n(tenantValue, true))
	h.Write(n(jti, false))
	return "oauth-wag:jti:" + hex.EncodeToString(h.Sum(nil))
}
