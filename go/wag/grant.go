package wag

import (
	"encoding/json"
	"time"
)

// AgentKey identifies an agent within this authorization server. It is the
// combination of the registration's issuer, the pinned tenant value (empty
// when the issuer is not shared) and sub. Never identify an agent by Subject
// alone.
type AgentKey struct {
	Issuer  string `json:"iss"`
	Tenant  string `json:"tenant,omitempty"`
	Subject string `json:"sub"`
}

// String returns an unambiguous text form, for logs and cache keys.
func (k AgentKey) String() string {
	b, _ := json.Marshal(k)
	return string(b)
}

// Grant is a validated Workload Authorization Grant.
type Grant struct {
	// Registration is the name of the matched issuer registration.
	Registration string
	// Agent identifies the agent.
	Agent AgentKey

	// Algorithm and KeyID are the verified header's alg and kid.
	Algorithm string
	KeyID     string

	// Issuer (iss), Subject (sub) and Audience (the single aud value).
	Issuer   string
	Subject  string
	Audience string
	// IssuedAt (iat), ExpiresAt (exp) and NotBefore (nbf; zero if absent).
	IssuedAt  time.Time
	ExpiresAt time.Time
	NotBefore time.Time
	// JTI is the assertion identifier, single-use per (issuer, tenant).
	JTI string

	// Scope is the scope claim split on spaces. ScopePresent distinguishes an
	// absent claim from an empty one.
	Scope        []string
	ScopePresent bool

	// Optional claims set by Anthropic and other platforms. Empty if absent.
	Tenant    string
	Workspace string
	AgentID   string
	Platform  string
	AudTenant string

	// Nickname is display-only. It must never be used for authorization or
	// passed to a party that might (draft section 10). Truncated to 64 runes.
	Nickname string

	// Claims holds every claim of the assertion as raw JSON, for policies
	// that consult platform-specific claims. It includes nickname, which
	// must never be used for authorization.
	Claims map[string]json.RawMessage
}

// StringClaim returns a claim's value if it is a JSON string.
func (g *Grant) StringClaim(name string) (string, bool) {
	raw, ok := g.Claims[name]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}
