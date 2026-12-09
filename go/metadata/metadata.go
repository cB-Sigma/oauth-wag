// Package metadata builds RFC 8414 authorization server metadata advertising
// WAG and/or ID-JAG (and CIMD) support, and RFC 9728 protected resource
// metadata (docs/design.md section 6, docs/design-idjag.md section 8,
// docs/design-cimd.md section 9). Trusted issuers are never listed.
package metadata

import (
	"errors"
	"fmt"

	"github.com/cB-Sigma/oauth-wag/go/wag"
)

// URNs advertised by the helpers.
const (
	JWTBearer          = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	WAGGrantProfile    = "urn:ietf:params:oauth:grant-profile:wag"
	IDJAGGrantProfile  = "urn:ietf:params:oauth:grant-profile:id-jag"
	ProfileWAG         = "wag"
	ProfileIDJAG       = "idjag"
	cimdSupportedField = "client_id_metadata_document_supported"
)

var profiles = map[string]string{ProfileWAG: WAGGrantProfile, ProfileIDJAG: IDJAGGrantProfile}

// ErrInvalidArgument wraps every refusal (the vectors' invalid_argument).
var ErrInvalidArgument = errors.New("metadata: invalid argument")

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidArgument, fmt.Sprintf(format, a...))
}

// ASOptions are the optional arguments of AuthorizationServer.
type ASOptions struct {
	// Base is existing metadata to extend; it is copied, never modified.
	Base map[string]any
	// Profiles lists "wag" and/or "idjag". Nil means ["wag"]; an empty,
	// non-nil list is an error.
	Profiles []string
	// CIMD adds client_id_metadata_document_supported: true.
	CIMD bool
}

// AuthorizationServer returns RFC 8414 metadata: jwt-bearer in
// grant_types_supported, each profile's URN in
// authorization_grant_profiles_supported and, with the wag profile, "none"
// in token_endpoint_auth_methods_supported (WAG requests carry no client
// authentication; ID-JAG clients authenticate). Existing values are kept and
// never duplicated. Base's issuer and token_endpoint, if present, must equal
// the arguments, which must be https URLs (loopback http allowed).
func AuthorizationServer(issuer, tokenEndpoint string, opt ASOptions) (map[string]any, error) {
	if err := wag.CheckURL(issuer, true, false); err != nil {
		return nil, bad("issuer: %v", err)
	}
	if err := wag.CheckURL(tokenEndpoint, true, false); err != nil {
		return nil, bad("token_endpoint: %v", err)
	}
	ps := opt.Profiles
	if ps == nil {
		ps = []string{ProfileWAG}
	}
	if len(ps) == 0 {
		return nil, bad("profiles must list wag and/or idjag")
	}
	for _, p := range ps {
		if _, ok := profiles[p]; !ok {
			return nil, bad("unknown profile %q; expected wag or idjag", p)
		}
	}
	doc := make(map[string]any, len(opt.Base)+5)
	for k, v := range opt.Base {
		doc[k] = v
	}
	if v, ok := doc["issuer"]; ok && v != issuer {
		return nil, bad("base metadata has a different issuer")
	}
	if v, ok := doc["token_endpoint"]; ok && v != tokenEndpoint {
		return nil, bad("base metadata has a different token_endpoint")
	}
	doc["issuer"] = issuer
	doc["token_endpoint"] = tokenEndpoint
	doc["grant_types_supported"] = appendOnce(doc["grant_types_supported"], JWTBearer)
	wagProfile := false
	for _, p := range ps {
		doc["authorization_grant_profiles_supported"] = appendOnce(doc["authorization_grant_profiles_supported"], profiles[p])
		wagProfile = wagProfile || p == ProfileWAG
	}
	if wagProfile {
		doc["token_endpoint_auth_methods_supported"] = appendOnce(doc["token_endpoint_auth_methods_supported"], "none")
	}
	if opt.CIMD {
		doc[cimdSupportedField] = true
	}
	return doc, nil
}

// appendOnce returns a new list: values (a list, or a single string) plus
// item if it is not already there.
func appendOnce(values any, item string) []any {
	var out []any
	switch v := values.(type) {
	case string:
		out = []any{v}
	case []any:
		out = append(out, v...)
	case []string:
		for _, s := range v {
			out = append(out, s)
		}
	}
	for _, x := range out {
		if x == item {
			return out
		}
	}
	return append(out, item)
}

// PROptions are the optional arguments of ProtectedResource.
type PROptions struct {
	// ScopesSupported is listed when non-nil.
	ScopesSupported []string
	// ResourceName is listed when non-empty.
	ResourceName string
}

// ProtectedResource returns RFC 9728 protected resource metadata with
// bearer_methods_supported ["header"]. At least one authorization server is
// required; clients (Anthropic's included) use the first.
func ProtectedResource(resource string, authorizationServers []string, opt PROptions) (map[string]any, error) {
	if err := wag.CheckURL(resource, true, false); err != nil {
		return nil, bad("resource: %v", err)
	}
	if len(authorizationServers) == 0 {
		return nil, bad("at least one authorization server is required")
	}
	for _, s := range authorizationServers {
		if err := wag.CheckURL(s, true, false); err != nil {
			return nil, bad("authorization server: %v", err)
		}
	}
	doc := map[string]any{
		"resource":                 resource,
		"authorization_servers":    append([]string{}, authorizationServers...),
		"bearer_methods_supported": []string{"header"},
	}
	if opt.ScopesSupported != nil {
		doc["scopes_supported"] = append([]string{}, opt.ScopesSupported...)
	}
	if opt.ResourceName != "" {
		doc["resource_name"] = opt.ResourceName
	}
	return doc, nil
}
