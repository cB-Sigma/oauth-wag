package wag

import (
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/cB-Sigma/oauth-wag/go/wag/keys"
)

// Profile selects validation rules for a registration.
type Profile string

// Profiles.
const (
	// ProfileWAG follows draft-carleton-workload-authz-grant and the Claude
	// Managed Agents acceptor contract. Default.
	ProfileWAG Profile = "wag"
	// ProfileClaudeTag accepts Claude Tag identity tokens: shared issuer
	// (tenant pin mandatory), 10-minute lifetime, and typ "oauth-wag+jwt",
	// "JWT" or absent, because Claude Tag does not document typ.
	ProfileClaudeTag Profile = "claude-tag"
)

// Defaults.
const (
	DefaultMaxAssertionLifetime          = 300 * time.Second
	DefaultClaudeTagMaxAssertionLifetime = 10 * time.Minute // Tag tokens live exactly 600 s
	DefaultClockSkew                     = 30 * time.Second
	MaxClockSkew                         = 60 * time.Second
	maxAssertionLifetimeCap              = time.Hour
)

// TypWAG is the required JOSE typ of a Workload Authorization Grant.
const TypWAG = "oauth-wag+jwt" //nolint:gosec // media type, not a credential

// supportedAlgorithms are the asymmetric algorithms a registration may allow.
var supportedAlgorithms = map[string]jose.SignatureAlgorithm{
	"ES256": jose.ES256,
	"ES384": jose.ES384,
	"EdDSA": jose.EdDSA,
	"RS256": jose.RS256,
	"PS256": jose.PS256,
}

// TenantPin names the claim and value that tell Workload Identity Providers
// apart when they share an issuer identifier (draft section 6.3).
type TenantPin struct {
	Claim string
	Value string
}

// Registration is an administrator's record of one trusted Workload Identity
// Provider (draft section 6). It is never created from a request.
type Registration struct {
	// Name is a stable local identifier, unique among registrations.
	Name string
	// Issuer is the issuer identifier, compared to iss by simple string
	// comparison. https, no query or fragment.
	Issuer string
	// Keys supplies verification keys for this registration only.
	Keys keys.Source
	// Algorithms allowed for this issuer. Default ["ES256"]. Never "none" or
	// HMAC.
	Algorithms []string
	// MaxAssertionLifetime bounds exp - iat. Default 60s (10m for the
	// Claude Tag profile).
	MaxAssertionLifetime time.Duration
	// Tenant, when set, must be present in the assertion with this value.
	// Required when several registrations share Issuer, and for the Claude
	// Tag profile.
	Tenant *TenantPin
	// AudTenants lists accepted aud_tenant values. If empty, an assertion
	// that carries aud_tenant is refused; if non-empty, aud_tenant is
	// required and must be listed.
	AudTenants []string
	// Profile defaults to ProfileWAG.
	Profile Profile
	// Policy decides which agents get which scopes and resources (docs/design.md
	// section 3). Required by Validator.Verify; callers that run their own policy
	// between Check and Consume may leave it nil.
	Policy *Policy
}

// clone returns a deep copy.
func (r *Registration) clone() Registration {
	c := *r
	c.Algorithms = append([]string(nil), r.Algorithms...)
	c.AudTenants = append([]string(nil), r.AudTenants...)
	if r.Tenant != nil {
		t := *r.Tenant
		c.Tenant = &t
	}
	return c
}

// tagSubjectPrefix is the subject prefix Claude Tag uses for the pinned
// organization: wimse://<issuer host>/org/<tenant>/agent/.
func (r *Registration) tagSubjectPrefix() string {
	host := r.Issuer
	if u, err := url.Parse(r.Issuer); err == nil {
		host = u.Host
	}
	return "wimse://" + host + "/org/" + r.Tenant.Value + "/agent/"
}

// reservedClaims may not be used as a tenant pin claim.
var reservedClaims = map[string]bool{
	"iss": true, "sub": true, "aud": true, "exp": true, "iat": true, "nbf": true,
	"jti": true, "scope": true, "nickname": true, "cnf": true, "aud_tenant": true,
}

var (
	urlLabel   = `[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?`
	urlHost    = `(?:` + urlLabel + `(?:\.` + urlLabel + `)*|\[[0-9A-Fa-f:.]+\])`
	urlPort    = `(?::([0-9]{1,5}))?`
	urlPchar   = `(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})`
	urlPath    = `(?:/` + urlPchar + `*)*`
	urlQuery   = `(?:\?(?:` + urlPchar + `|[/?])*)?`
	httpsURL   = regexp.MustCompile(`^https://` + urlHost + urlPort + urlPath + `$`)
	httpsURLQ  = regexp.MustCompile(`^https://` + urlHost + urlPort + urlPath + urlQuery + `$`)
	loopbackRe = regexp.MustCompile(`^http://(?:localhost|127\.0\.0\.1|\[::1\])` + urlPort + urlPath + `$`)
)

// CheckURL checks a URL against the oauth-wag URL grammar (docs/design.md section 3),
// identical in every oauth-wag language: a literal lower-case https://, a DNS name or
// bracketed IPv6 host, an optional port up to 65535, an RFC 3986 path, no userinfo or
// fragment, and a query only if allowQuery. allowLoopbackHTTP also admits
// http://localhost, http://127.0.0.1 and http://[::1] (an authorization server in
// development; never a Workload Identity Provider).
func CheckURL(s string, allowLoopbackHTTP, allowQuery bool) error {
	re := httpsURL
	if allowQuery {
		re = httpsURLQ
	}
	m := re.FindStringSubmatch(s)
	if m == nil && allowLoopbackHTTP {
		m = loopbackRe.FindStringSubmatch(s)
	}
	if m == nil || (m[1] != "" && atoiOver(m[1], 65535)) {
		return fmt.Errorf("%q must be an https URL without userinfo, query or fragment", truncateRunes(s, 80))
	}
	return nil
}

func atoiOver(digits string, max int) bool {
	n := 0
	for _, c := range digits {
		n = n*10 + int(c-'0')
	}
	return n > max
}

// ValidateIssuerIdentifier checks an issuer identifier against the URL grammar.
func ValidateIssuerIdentifier(iss string) error {
	return CheckURL(iss, false, false)
}

func (r *Registration) normalize(allowHTTP bool) error {
	if r.Name == "" {
		return errors.New("registration name is required")
	}
	if err := ValidateIssuerIdentifier(r.Issuer); err != nil {
		devHTTP := allowHTTP && strings.HasPrefix(r.Issuer, "http://") &&
			ValidateIssuerIdentifier("https://"+strings.TrimPrefix(r.Issuer, "http://")) == nil
		if !devHTTP {
			return fmt.Errorf("registration %q: %w", r.Name, err)
		}
	}
	if r.Policy != nil {
		if err := r.Policy.validate(r); err != nil {
			return fmt.Errorf("registration %q: %w", r.Name, err)
		}
	}
	if r.Keys == nil || isNilPointer(r.Keys) {
		return fmt.Errorf("registration %q: no key source", r.Name)
	}
	if ki, ok := r.Keys.(interface{ Issuer() string }); ok && ki.Issuer() != "" && ki.Issuer() != r.Issuer {
		return fmt.Errorf("registration %q: key source discovers issuer %q, registration is %q", r.Name, ki.Issuer(), r.Issuer)
	}
	switch r.Profile {
	case "":
		r.Profile = ProfileWAG
	case ProfileWAG, ProfileClaudeTag:
	default:
		return fmt.Errorf("registration %q: unknown profile %q", r.Name, r.Profile)
	}
	if len(r.Algorithms) == 0 {
		r.Algorithms = []string{"ES256"}
	}
	for _, a := range r.Algorithms {
		if _, ok := supportedAlgorithms[a]; !ok {
			return fmt.Errorf("registration %q: algorithm %q is not allowed (use ES256, ES384, EdDSA, RS256 or PS256)", r.Name, a)
		}
	}
	if r.MaxAssertionLifetime == 0 {
		r.MaxAssertionLifetime = DefaultMaxAssertionLifetime
		if r.Profile == ProfileClaudeTag {
			r.MaxAssertionLifetime = DefaultClaudeTagMaxAssertionLifetime
		}
	}
	if r.MaxAssertionLifetime < 0 || r.MaxAssertionLifetime > maxAssertionLifetimeCap {
		return fmt.Errorf("registration %q: max assertion lifetime must be between 0 and %s", r.Name, maxAssertionLifetimeCap)
	}
	if r.Tenant != nil {
		if r.Tenant.Claim == "" || r.Tenant.Value == "" {
			return fmt.Errorf("registration %q: tenant pin needs both claim and value", r.Name)
		}
		if strings.ContainsFunc(r.Tenant.Value, unicode.IsControl) || strings.ContainsFunc(r.Tenant.Claim, unicode.IsControl) {
			return fmt.Errorf("registration %q: tenant claim and value must not contain control characters", r.Name)
		}
		if reservedClaims[r.Tenant.Claim] {
			return fmt.Errorf("registration %q: %q cannot be used as the tenant claim", r.Name, r.Tenant.Claim)
		}
	}
	if r.Profile == ProfileClaudeTag && (r.Tenant == nil || r.Tenant.Claim != "tenant") {
		return fmt.Errorf("registration %q: the claude-tag profile shares one issuer across organizations; pin claim \"tenant\" to your organization id", r.Name)
	}
	for _, t := range r.AudTenants {
		if t == "" {
			return fmt.Errorf("registration %q: empty aud_tenant value", r.Name)
		}
	}
	return nil
}

// checkRegistrations enforces that every assertion can match at most one
// registration (draft section 6.1).
func checkRegistrations(regs []*Registration) error {
	names := map[string]bool{}
	byIssuer := map[string][]*Registration{}
	for _, r := range regs {
		if names[r.Name] {
			return &AmbiguityError{msg: fmt.Sprintf("duplicate registration name %q", r.Name)}
		}
		names[r.Name] = true
		byIssuer[r.Issuer] = append(byIssuer[r.Issuer], r)
	}
	for iss, group := range byIssuer {
		if len(group) < 2 {
			continue
		}
		claim := ""
		values := map[string]bool{}
		for _, r := range group {
			if r.Tenant == nil {
				return &AmbiguityError{msg: fmt.Sprintf("issuer %q is registered %d times; every registration of a shared issuer must pin a tenant (registration %q does not)", iss, len(group), r.Name)}
			}
			if claim == "" {
				claim = r.Tenant.Claim
			} else if r.Tenant.Claim != claim {
				return &AmbiguityError{msg: fmt.Sprintf("issuer %q: registrations pin different tenant claims (%q, %q); use one claim so an assertion matches at most one registration", iss, claim, r.Tenant.Claim)}
			}
			if values[r.Tenant.Value] {
				return &AmbiguityError{msg: fmt.Sprintf("issuer %q: tenant %q is registered twice", iss, r.Tenant.Value)}
			}
			values[r.Tenant.Value] = true
		}
	}
	return nil
}

func isNilPointer(v any) bool {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Func, reflect.Chan, reflect.Slice, reflect.Interface:
		return rv.IsNil()
	}
	return false
}

// AmbiguityError reports registrations that an assertion could match more than once.
type AmbiguityError struct{ msg string }

func (e *AmbiguityError) Error() string { return e.msg }

// SupportedAlgorithm reports whether alg may appear in a registration's allow-list.
func SupportedAlgorithm(alg string) bool {
	_, ok := supportedAlgorithms[alg]
	return ok
}

// CheckPolicy validates a registration's policy (issuer-only policies, nickname,
// default scope) without building a Validator.
func CheckPolicy(r *Registration) error {
	if r.Policy == nil {
		return errors.New("registration has no policy")
	}
	return r.Policy.validate(r)
}
