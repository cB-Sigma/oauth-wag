package cimd

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cB-Sigma/oauth-wag/go/wag"
)

// Metadata is a validated Client ID Metadata Document (docs/design-cimd.md
// section 6). Treat it as read-only: a Resolver shares it between callers.
type Metadata struct {
	// ClientID is the URL the document was fetched from.
	ClientID string
	// AuthMethod is the method selected for this client: private_key_jwt or none.
	AuthMethod string
	// GrantTypes and ResponseTypes are the client's, intersected with this server's.
	GrantTypes    []string
	ResponseTypes []string
	// RedirectURIs as registered; match with MatchesRedirectURI.
	RedirectURIs []string
	// JWKS (raw JSON) or JWKSURI: the client's keys for private_key_jwt.
	JWKS    json.RawMessage
	JWKSURI string
	// Display metadata (empty when absent or not a string).
	ClientName, ClientURI, LogoURI string
	// Document holds every member of the document as raw JSON.
	Document map[string]json.RawMessage
}

// MatchesRedirectURI reports whether uri is one of the client's redirect URIs.
func (m *Metadata) MatchesRedirectURI(uri string) bool {
	return MatchesRedirectURI(m.RedirectURIs, uri)
}

var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

var schemeRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):`)

// ValidateDocument parses and validates a fetched document for clientID
// (docs/design-cimd.md section 6). Failures are *wag.Error with reason
// client_metadata_invalid, client_id_mismatch, client_auth_method_unsupported
// or client_grant_types_unsupported (invalid_client).
func ValidateDocument(clientID string, body []byte, s *Settings) (*Metadata, error) {
	invalid := func(desc string) (*Metadata, error) { return nil, refuse(ReasonClientMetadataInvalid, desc) }
	// 1. size, I-JSON object.
	if int64(len(body)) > s.MaxDocumentBytes {
		return invalid("the document is larger than max_document_bytes")
	}
	if err := wag.CheckIJSONObject(body); err != nil {
		return invalid("the document is not a UTF-8 I-JSON object")
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return invalid("the document is not a JSON object")
	}
	str := func(name string) (string, bool) { return wag.JSONString(doc[name]) }

	// 2. client_id
	if cid, ok := str("client_id"); !ok || cid != clientID {
		return nil, refuse(ReasonClientIDMismatch, "the document's client_id is not the URL it was fetched from")
	}
	// 3. no secrets
	for _, name := range []string{"client_secret", "client_secret_expires_at"} {
		if _, ok := doc[name]; ok {
			return invalid(name + " is not allowed in a client metadata document")
		}
	}
	// 4. keys
	rawJWKS, hasJWKS := doc["jwks"]
	rawURI, hasURI := doc["jwks_uri"]
	if hasJWKS && hasURI {
		return invalid("jwks and jwks_uri are mutually exclusive")
	}
	if hasJWKS {
		var set map[string]json.RawMessage
		var ks []json.RawMessage
		if json.Unmarshal(rawJWKS, &set) != nil || set == nil || json.Unmarshal(set["keys"], &ks) != nil || ks == nil {
			return invalid("jwks must be a JWK Set object")
		}
		for _, k := range ks {
			var km map[string]json.RawMessage
			if json.Unmarshal(k, &km) != nil || km == nil {
				return invalid("jwks keys must be objects")
			}
			for _, p := range privateMembers {
				if _, ok := km[p]; ok {
					return invalid("jwks contains private key material")
				}
			}
		}
	}
	jwksURI := ""
	if hasURI {
		u, ok := wag.JSONString(rawURI)
		if !ok || wag.CheckURL(u, s.AllowLoopback, true) != nil {
			return invalid("jwks_uri must be an https URL")
		}
		pu, err := url.Parse(u)
		if err != nil {
			return invalid("jwks_uri must be an https URL")
		}
		host := strings.ToLower(pu.Hostname())
		if !numericHostOK(host) {
			return invalid("jwks_uri host is a non-canonical IPv4 spelling")
		}
		if hostRefused(host, s.AllowLoopback) {
			return invalid("jwks_uri host is localhost or a special-use address")
		}
		if !hostAllowed(host, s.AllowedHosts) {
			return invalid("jwks_uri host is not allowed here")
		}
		jwksURI = u
	}
	// 5. auth methods
	methods, hasMethods, ok := strArray(doc, "token_endpoint_auth_methods_supported")
	if !ok {
		return invalid("token_endpoint_auth_methods_supported must be an array of strings")
	}
	rawSingle, hasSingle := doc["token_endpoint_auth_method"]
	single, ok := wag.JSONString(rawSingle)
	if hasSingle && !ok {
		return invalid("token_endpoint_auth_method must be a string")
	}
	all := append([]string{}, methods...)
	if hasSingle {
		all = append(all, single)
	}
	for _, m := range all {
		if strings.HasPrefix(m, "client_secret") {
			return invalid("shared-secret authentication methods are not allowed")
		}
	}
	if hasMethods && hasSingle && !contains(methods, single) {
		return invalid("token_endpoint_auth_method is not in token_endpoint_auth_methods_supported")
	}
	// 6. selected method
	declared := []string{AuthNone}
	switch {
	case hasMethods:
		declared = methods
	case hasSingle:
		declared = []string{single}
	}
	selected := ""
	for _, m := range s.AuthMethods {
		if contains(declared, m) {
			selected = m
			break
		}
	}
	if selected == "" {
		return nil, refuse(ReasonClientAuthMethodUnsupported, "no client authentication method in common")
	}
	// 7.
	if selected == AuthPrivateKeyJWT && !hasJWKS && !hasURI {
		return invalid("private_key_jwt needs jwks or jwks_uri")
	}
	// 8. redirect_uris, grant_types, response_types
	redirects, _, ok1 := strArray(doc, "redirect_uris")
	grants, hasGrants, ok2 := strArray(doc, "grant_types")
	responses, hasResponses, ok3 := strArray(doc, "response_types")
	if !ok1 || !ok2 || !ok3 {
		return invalid("redirect_uris, grant_types and response_types must be arrays of strings")
	}
	for _, u := range redirects {
		if !redirectURIAllowed(u) {
			return invalid("redirect_uris must be https, loopback http or private-use scheme URIs without fragments")
		}
	}
	// 9. intersections
	if !hasGrants {
		grants = []string{"authorization_code"}
	}
	if !hasResponses {
		responses = []string{"code"}
	}
	grantsOK := intersect(grants, s.GrantTypes)
	responsesOK := intersect(responses, s.ResponseTypes)
	if len(grantsOK) == 0 || len(responsesOK) == 0 {
		return nil, refuse(ReasonClientGrantTypesUnsupported, "no grant type or response type in common")
	}
	md := &Metadata{
		ClientID:      clientID,
		AuthMethod:    selected,
		GrantTypes:    grantsOK,
		ResponseTypes: responsesOK,
		RedirectURIs:  append([]string{}, redirects...),
		JWKSURI:       jwksURI,
		Document:      doc,
	}
	if hasJWKS {
		md.JWKS = append(json.RawMessage{}, rawJWKS...)
	}
	md.ClientName, _ = str("client_name")
	md.ClientURI, _ = str("client_uri")
	md.LogoURI, _ = str("logo_uri")
	return md, nil
}

// strArray reads an optional array of strings: values, present, well-typed.
func strArray(doc map[string]json.RawMessage, name string) ([]string, bool, bool) {
	raw, ok := doc[name]
	if !ok {
		return nil, false, true
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) != nil || arr == nil {
		return nil, true, false
	}
	out := make([]string, 0, len(arr))
	for _, a := range arr {
		s, ok := wag.JSONString(a)
		if !ok {
			return nil, true, false
		}
		out = append(out, s)
	}
	return out, true, true
}

// intersect keeps the values of a that are in b, in a's order, without duplicates.
func intersect(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		if contains(b, x) && !contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// redirectURIAllowed: an absolute URI without fragment that is https, http
// on localhost/127.0.0.1/[::1] (RFC 8252 section 7.3), or a private-use
// scheme containing "." (RFC 8252 section 7.1).
func redirectURIAllowed(uri string) bool {
	m := schemeRe.FindStringSubmatch(uri)
	if m == nil || strings.Contains(uri, "#") {
		return false
	}
	switch scheme := m[1]; {
	case scheme == "https", scheme == "http":
		u, err := url.Parse(uri)
		if err != nil || u.Host == "" || u.User != nil {
			return false
		}
		if scheme == "http" {
			switch u.Hostname() {
			case "localhost", "127.0.0.1", "::1":
			default:
				return false
			}
		}
		return true
	case strings.Contains(scheme, "."):
		return true
	}
	return false
}

var loopbackRedirect = regexp.MustCompile(`(?s)^http://(127\.0\.0\.1|\[::1\])(?::[0-9]+)?([/?].*)?$`)

func withoutLoopbackPort(uri string) (string, bool) {
	m := loopbackRedirect.FindStringSubmatch(uri)
	if m == nil {
		return "", false
	}
	return "http://" + m[1] + m[2], true
}

// MatchesRedirectURI compares uri with the registered redirect URIs by
// simple string comparison, except that for http loopback IP redirect URIs
// (127.0.0.1, [::1]) the port is ignored (RFC 8252 section 7.3, RFC 9700
// section 4.1.3). localhost is matched exactly.
func MatchesRedirectURI(registered []string, uri string) bool {
	if contains(registered, uri) {
		return true
	}
	loose, ok := withoutLoopbackPort(uri)
	if !ok {
		return false
	}
	for _, r := range registered {
		if l, ok := withoutLoopbackPort(r); ok && l == loose {
			return true
		}
	}
	return false
}

var directiveRe = regexp.MustCompile("^\\s*([A-Za-z0-9!#$%&'*+.^_`|~-]+)\\s*(?:=\\s*(\"[^\"]*\"|[^,\\s]*))?\\s*$")

// CacheTTL is how long a valid document may be cached (docs/design-cimd.md
// section 7): Cache-Control no-store, no-cache, private, max-age=0 or no
// Cache-Control give MinCacheTTL; max-age=N gives N clamped to
// [MinCacheTTL, MaxCacheTTL]. Expires and s-maxage are ignored.
func CacheTTL(h http.Header, s *Settings) time.Duration {
	lo, hi := s.MinCacheTTL, s.MaxCacheTTL
	var maxAge time.Duration
	seen := false
	for _, d := range strings.Split(strings.Join(h.Values("Cache-Control"), ","), ",") {
		m := directiveRe.FindStringSubmatch(d)
		if m == nil {
			continue
		}
		switch strings.ToLower(m[1]) {
		case "no-store", "no-cache", "private":
			return lo
		case "max-age":
			if seen {
				continue
			}
			v := strings.Trim(m[2], `"`)
			if v == "" || strings.Trim(v, "0123456789") != "" {
				continue
			}
			seen = true
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n > int64(hi/time.Second) {
				maxAge = hi
			} else {
				maxAge = time.Duration(n) * time.Second
			}
		}
	}
	if maxAge <= 0 {
		return lo
	}
	return max(lo, min(hi, maxAge))
}
