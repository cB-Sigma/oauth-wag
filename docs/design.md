# oauth-wag design

This document is the behavioural contract every oauth-wag library implements, and
the log of design decisions. The test vectors in `spec/vectors/` are the
executable form of this document; when the two disagree, that is a bug in one of
them and is fixed in both.

Target specification: **draft-carleton-workload-authz-grant-02**, the
Workload Authorization Grant (WAG). Also read: the Anthropic acceptor contract
(Claude Managed Agents), the Claude Tag authorization-server guide, and the MCP
`ext-auth` workload-identity-federation extension.

## 1. What a Workload Authorization Grant (WAG) is

A WAG is an RFC 7523 JWT authorization grant, signed by a platform's
**Workload Identity Provider** (WIdP) and naming one agent (`sub`). The agent
presents it at an OAuth authorization server's token endpoint:

```
POST /token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<WAG>
&resource=https://mcp.example.com/mcp      (RFC 8707, recommended; MCP requires it)
&scope=tickets:read                         (optional)
```

The authorization server has registered the WIdP once (issuer + keys + optional
tenant pin) and accepts agents it has never seen, under its own policy.

## 2. Roles of the libraries

Each language package provides:

| Component | Purpose |
|---|---|
| **Verifier** | Validate a WAG against registrations, apply policy, enforce single-use `jti`, return the agent identity and granted scope or a typed error. |
| **Signer** | Issue WAGs (WIdP side, and tests). |
| **Metadata helpers** | RFC 8414 AS metadata advertising `jwt-bearer` and `urn:ietf:params:oauth:grant-profile:wag`; RFC 9728 protected-resource metadata. |
| **Key sources** | Inline JWKS, `jwks_uri`, or discovery (OIDC or RFC 8414) with caching and rate-limited refetch on unknown `kid`. |
| **Replay stores** | Pluggable atomic "insert if absent with TTL": in-memory and Redis provided. |
| **Framework helpers** | Token-endpoint glue (form parsing, OAuth error responses) and MCP helpers where the ecosystem has them. |

Non-goals: issuing access tokens (the AS does that with its own machinery), client
registration, proof of possession (not yet specified; `cnf` is rejected).

## 3. Configuration model

### Verifier

| Field | Default | Meaning |
|---|---|---|
| `issuer` | required | This AS's issuer identifier. The only accepted `aud`. |
| `token_endpoint` | none | If set, also accepted as `aud` (draft §5.1 MAY). |
| `clock_skew` | 30 s | Tolerance for `exp`, `nbf`, `iat`. Capped at 60. |
| `max_lifetime` | 300 s | Maximum `exp - iat`. A registration may override. |
| `require_resource` | false | Refuse requests without `resource` (`invalid_target`). MCP helpers set it to true. |
| `key_cache_ttl` | 300 s | How long fetched keys/discovery documents are reused. |
| `key_refetch_interval` | 30 s | Minimum time between fetches triggered by an unknown `kid`. |

### Registration (one trusted WIdP partition)

| Field | Meaning |
|---|---|
| `id` | Local name, for logs and errors. |
| `issuer` | WIdP issuer identifier: `https`, no query, no fragment. Compared by simple string comparison. |
| keys: exactly one of `jwks` (inline JWK Set), `jwks_uri`, `discovery: "openid" \| "oauth"` | Where keys come from. Never from the token. |
| `tenant` | `{claim, value}`: required when several registrations share an issuer. The assertion must carry `claim` with exactly `value`. |
| `aud_tenants` | Accepted values of the `aud_tenant` claim (Anthropic). If configured, the claim is required and must be listed; if not configured, a present `aud_tenant` is rejected. |
| `algorithms` | Allow-list. Default `["ES256"]`. Supported: ES256, ES384, EdDSA (Ed25519), RS256, PS256. `none` and HMAC are configuration errors. |
| `max_lifetime` | Overrides the verifier's. |
| `policy` | **Required.** See below. |
| `profile` | `"claude_tag"`: the Claude Tag compatibility profile (section 7). Off unless set. |

### Policy

A policy decides which agents of a matched registration get what. All listed
constraints must hold.

| Field | Meaning |
|---|---|
| `subjects` | Exact, case-sensitive allow-list of `sub` values. |
| `subject_prefix` | `sub` must start with this non-empty string. |
| `claims` | `{name: [allowed values]}`: the claim must be present and equal one value; an array claim matches if any element is allowed. |
| `scopes` | Scopes that may be granted. Absent = none. |
| `default_scope` | Granted when neither request nor grant names a scope. |
| `resources` | If set, the `resource` parameter (when present) must be one of these exactly. |

**Policy is never issuer-only** (D3). A policy must set at least one of
`subjects`, a non-empty `subject_prefix`, or non-empty `claims` (the Claude Tag
profile supplies its own subject constraint). A registration without a policy,
or with one that constrains nothing but the issuer, is a configuration error.
Language APIs may additionally accept a custom policy callback; that is the
application's responsibility.

### Configuration errors

Raised when the verifier is constructed, never at request time:

| Code | When |
|---|---|
| `policy_missing` | Registration without policy. |
| `policy_issuer_only` | Policy constrains nothing beyond the issuer. |
| `issuer_invalid` | Issuer not https, or has query/fragment. |
| `issuer_ambiguous` | Two registrations an assertion could both match: same issuer and (either one unpinned, or same tenant claim+value). |
| `keys_missing` | Not exactly one key source. |
| `alg_forbidden` | `none`, `HS*`, or an unsupported algorithm in `algorithms`. |
| `tenant_required` | Claude Tag profile without a pinned org. |

## 4. Verification algorithm

Checks run in this order; **the first failure is the result**. Every library
must produce the same reason code for the same input; the vectors enforce it.

1. **malformed**: input over 16384 bytes; not exactly three `.`-separated
   segments (JWE and JWS JSON serialization are rejected); a segment that is not
   unpadded base64url; header or payload that is not a JSON object; duplicate
   member names in header or payload.
2. **typ_invalid**: `typ` must be a string equal to `oauth-wag+jwt`, compared
   case-insensitively, with an optional `application/` prefix (RFC 7515 §4.1.9).
3. **alg_not_allowed**: `alg` missing, `none`, HMAC, or not a supported algorithm.
4. **crit_unsupported**: any `crit` header.
5. `iss` present (**claim_missing**) and a non-empty string (**claim_invalid**).
6. **Registration match** on `iss` (simple string comparison) and tenant pin:
   no registration for `iss` → **issuer_unknown**; registrations exist for `iss`
   but none whose tenant claim equals its value (a non-string claim never
   matches) → **tenant_unknown**; more than one → **issuer_ambiguous**.
7. `alg` not in the matched registration's allow-list → **alg_not_allowed**.
8. **Key selection**, only among the matched registration's keys. Keys whose
   `alg` (if set) differs from the header `alg`, or whose type/curve cannot
   produce it, are skipped; `use` other than `sig` is skipped. With `kid`: the
   key with that `kid`; if none, and keys come from a URL, refetch once (if the
   last fetch is older than `key_refetch_interval`) and look again. Without
   `kid`: exactly one fitting key, else fail. No key → **key_not_found**. Fetch
   failure, non-200, invalid JWK Set, discovery `issuer` not identical to the
   registration's issuer, or a non-https `jwks_uri` → **keys_unavailable**
   (fail closed, retryable). Header `jwk`, `jku`, `x5u`, `x5c` are never used.
9. **signature_invalid**: signature does not verify. ECDSA signatures are raw
   `r||s` of the exact length (RFC 7518 §3.4).
10. Required claims in order `sub`, `aud`, `exp`, `iat`, `jti`: absent →
    **claim_missing**; wrong type → **claim_invalid**. A claim present with
    value `null` is present and invalid. Types: `sub`, `jti` non-empty strings;
    `exp`, `iat` JSON numbers (not booleans); `aud` a string or a non-empty
    array of strings. Then optional `nbf` (number) and `scope` (string).
11. **cnf_unsupported**: `cnf` present (any value).
12. **aud_mismatch**: `aud` must be the verifier issuer (or the configured token
    endpoint) exactly, either as a string or as the only element of an array. An
    array with more than one element is rejected even if it contains ours.
13. Time, with skew `s`: `now >= exp + s` → **expired**; `nbf > now + s` or
    `iat > now + s` → **not_yet_valid**; `exp - iat > max_lifetime` →
    **lifetime_exceeded**.
14. **aud_tenant_invalid** (see registration).
15. **agent_not_allowed**: policy `subjects` / `subject_prefix` / `claims`, and
    the Claude Tag subject rule.
16. Resource: missing and `require_resource` → **resource_missing**; present,
    policy has `resources`, not listed → **resource_not_allowed**.
17. Scope (space-separated, empty tokens dropped):
    * requested = request `scope` if non-empty, else the grant's `scope` claim if
      non-empty, else none;
    * if both request and grant carry scopes, every requested scope must be in
      the grant's → else **scope_not_allowed**;
    * if requested is none, granted = `default_scope` (or empty);
    * otherwise every requested scope must be in policy `scopes` → else
      **scope_not_allowed**; granted = requested, in order, de-duplicated.
18. **Replay**: atomically insert `(issuer, tenant value or none, jti)` with TTL
    `exp + skew - now` (at least 1 s). Already present → **replay**. Store
    failure → **replay_unavailable** (fail closed). Done last, so a request that
    fails any other check does not consume the `jti`.

On success the verifier returns:

* `agent`: `{issuer, tenant, subject}`, the key to index agents by. Never
  `sub` alone (draft §4).
* `scope`: granted scope string.
* `claims`: all verified claims (including unknown ones; `nickname` is display
  only and never used for authorization).
* the matched registration id, `jti`, `exp`, and the `resource`.

### Errors

Each failure carries an OAuth `error`, a stable `reason`, an `actor` who must fix
it (draft §7 asks the `error_description` to say who must act), and a human
`description`. `temporarily_unavailable` is not a token-endpoint error code in
RFC 6749; framework helpers map it to HTTP 503 with `Retry-After`, everything
else to HTTP 400.

| reason | error | actor |
|---|---|---|
| malformed, typ_invalid, alg_not_allowed, crit_unsupported, claim_missing, claim_invalid, key_not_found, signature_invalid, cnf_unsupported, aud_mismatch, expired, not_yet_valid, lifetime_exceeded, replay | invalid_grant | platform |
| issuer_unknown, tenant_unknown, issuer_ambiguous, aud_tenant_invalid, agent_not_allowed | invalid_grant | administrator |
| resource_missing | invalid_target | platform |
| resource_not_allowed | invalid_target | administrator |
| scope_not_allowed | invalid_scope | administrator |
| keys_unavailable, replay_unavailable | temporarily_unavailable | server |

Descriptions should not echo attacker-controlled values verbatim beyond a
bounded length.

## 5. Signing

`sign(key, issuer, subject, audience, now?, ttl=60, jti?, scope?, nickname?, claims?)`

* Header: `typ: oauth-wag+jwt`, `alg` from the key, `kid` from the key (if any).
* Payload order: `iss, sub, aud, iat, exp, jti, scope?, nickname?, extra…`.
* `jti` default: 128+ random bits, base64url.
* Refused (`invalid_argument`): ttl ≤ 0 or > 3600; non-https issuer; empty
  subject; audience that is not one string (a one-element array is kept as an
  array); `nickname` over 64 characters; extra claims named `iss`, `sub`, `aud`,
  `iat`, `exp`, `nbf`, `jti`, or `cnf`.

## 6. Metadata helpers

* `authorization_server_metadata(issuer, token_endpoint, base?)`: adds
  `urn:ietf:params:oauth:grant-type:jwt-bearer` to `grant_types_supported` and
  `urn:ietf:params:oauth:grant-profile:wag` to
  `authorization_grant_profiles_supported`, preserving existing values and
  never duplicating. `base.issuer`, if present, must equal `issuer`.
* `protected_resource_metadata(resource, authorization_servers, scopes_supported?, resource_name?)`:
  RFC 9728 document with `bearer_methods_supported: ["header"]`. At least one
  authorization server. Anthropic uses the first listed.

## 7. Claude Tag compatibility profile

Off by default; enabled per registration with `profile: "claude_tag"` and a
pinned org (`tenant.value`, e.g. `org_…`). It expands to:

* issuer `https://identity.anthropic.com/agents`, keys via OIDC discovery
  (`jwks_uri` `https://identity.anthropic.com/agents/jwks.json`);
* `algorithms: ["ES256"]`; tenant claim `tenant`;
* `max_lifetime: 600` (Claude Tag grants live 10 minutes);
* subject rule: `sub` must start with
  `wimse://identity.anthropic.com/org/<org>/agent/` (in addition to any policy);
* `typ` may also be `JWT` or absent. Claude Tag's documentation does not
  promise the `oauth-wag+jwt` type, and one issuer serves every Claude Tag org,
  so the pinned org and the subject rule carry the weight that explicit typing
  carries elsewhere. Any other explicit type is still rejected.

Claude Managed Agents grants need no profile: each customer has its own issuer
(`https://identity.anthropic.com/issuers/iss_…`), use `typ: oauth-wag+jwt`, a
one-element `aud` array and a 45-second lifetime, all inside the defaults.

## 8. Key sources and caching

* Fetched documents are cached per registration for `key_cache_ttl`; after it
  expires the next verification refetches.
* An unknown `kid` triggers at most one refetch per `key_refetch_interval` per
  registration. Concurrent requests share one in-flight fetch.
* HTTP: https only, no redirects followed, 5 s timeout, 1 MiB body limit.
* Discovery: `openid` fetches `<issuer>/.well-known/openid-configuration`;
  `oauth` inserts `/.well-known/oauth-authorization-server` between host and
  path (RFC 8414 §3). The document's `issuer` must be identical to the
  registration issuer.

## 9. Replay stores

Interface: `insert_if_absent(key, ttl_seconds) -> bool`, atomic. Provided:
in-memory (bounded, expiring; single process only) and Redis (`SET key 1 NX EX
ttl`). Store errors fail closed.

## 10. Test vectors

`spec/vectors/*.json`, generated by `spec/generator/generate.py`, schema in
`spec/schema/`. Each language's CI runs all of them. See `spec/README.md`.

## Decision log

* **D1 (2026-12-09) One repo, shared vectors.** Libraries for every language
  live here and run the same vectors so they agree byte-for-byte on which
  grants they accept. Order: Python, TypeScript, Rust; Go arrives by moving the
  wag-gateway validator here once it stabilises (no second Go validator).
* **D2 Strict by default.** Reject `cnf`, `crit`, JWE, JSON serialization,
  duplicate JSON members, multi-valued `aud`; ES256 only unless widened.
  Rationale: a verifier that is too lenient is a vulnerability; one that is too
  strict is a config change.
* **D3 No issuer-only policies.** The draft and Anthropic's docs both warn that
  checking only `iss` admits every agent of a platform tenant. The library
  refuses such configuration; a deliberate "all agents of this customer" is
  written as the customer's `subject_prefix`.
* **D4 Single-use `jti` always on.** The draft leaves replay open; Anthropic's
  contract requires it. jti is namespaced by (issuer, tenant) and consumed only
  on success.
* **D5 Reason codes and order are the contract.** Agreed with the wag-gateway
  Go validator (tenant_unknown, aud_tenant_invalid, keys/replay_unavailable,
  agent_not_allowed came from that discussion).
* **D6 Default lifetime cap 300 s, skew 30 s.** The draft example uses 5
  minutes; Anthropic Managed Agents uses 45 s; Claude Tag 10 minutes via its
  profile.
* **D7 Claude Tag profile relaxes `typ`.** See section 7. Explicit, per
  registration, off by default.
* **D8 Deterministic vectors.** RFC 6979 ECDSA, Ed25519 and RSASSA-PKCS1-v1_5
  make the generator reproducible, so CI checks that committed vectors match
  their definitions.
* **D9 `aud_tenant` present but unconfigured is rejected.** A grant addressed to
  a specific account must not be accepted by a deployment that cannot check the
  account.
