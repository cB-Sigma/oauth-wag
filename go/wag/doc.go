// Package wag validates Workload Authorization Grants (WAG), the signed JWT
// authorization grants that AI-agent platforms present at an OAuth token
// endpoint with grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
// (draft-carleton-workload-authz-grant, RFC 7523).
//
// A Validator is built from administrator-configured issuer Registrations.
// For each assertion it:
//
//   - accepts only a compact JWS signed with an allow-listed asymmetric
//     algorithm (never "none" or HMAC), with no "crit" header;
//   - matches the assertion to exactly one Registration by issuer and, where
//     the issuer is shared, a pinned tenant claim;
//   - requires typ "oauth-wag+jwt" (the Claude Tag profile widens this);
//   - verifies the signature only under keys obtained for that Registration,
//     never under key material or URLs carried in the assertion;
//   - checks sub, aud (string or one-element array), exp, iat, nbf, jti,
//     a maximum assertion lifetime, aud_tenant, and rejects "cnf";
//   - records the jti as single-use when a replay cache is configured.
//
// The result is a Grant whose AgentKey identifies the agent by (issuer,
// pinned tenant, sub), never by sub alone. Authorization policy is up to the
// caller; see the policy package of this module for the gateway's.
//
// Errors are *Error values carrying an OAuth error code and a description
// that says who must act: the agent platform or the authorization server's
// administrator.
package wag
