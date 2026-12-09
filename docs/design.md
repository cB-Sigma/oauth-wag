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
| `clock_skew` | 30 s | Tolerance for `exp`, `nbf`, `iat`. Integer 0–60. |
| `max_lifetime` | 300 s | Maximum `exp - iat`. A registration may override. |
| `require_resource` | false | Refuse requests without `resource` (`invalid_target`). MCP helpers set it to true. |
| `key_cache_ttl` | 300 s | How long fetched keys/discovery documents are reused (≥ 1). |
| `key_refetch_interval` | 30 s | Minimum time between two fetch *attempts* (≥ 1). |

### Registration (one trusted WIdP partition)

| Field | Meaning |
|---|---|
| `id` | Local name, for logs and errors. |
| `issuer` | WIdP issuer identifier matching the URL grammar below. Compared to `iss` by simple string comparison (after JSON unescaping, no other normalisation). |
| keys: exactly one of `jwks` (inline JWK Set), `jwks_uri`, `discovery: "openid" \| "oauth"` | Where keys come from. Never from the token. |
| `tenant` | `{claim, value}` (non-empty strings): required when several registrations share an issuer; they must all pin the **same claim name** with distinct values. The assertion must carry `claim` as a string equal to `value`. |
| `aud_tenants` | Accepted values of the `aud_tenant` claim (Anthropic). If configured, the claim is required and must be a listed string; if not configured, a present `aud_tenant` is rejected. |
| `algorithms` | Allow-list. Default `["ES256"]`. Supported: ES256, ES384, EdDSA (Ed25519), RS256, PS256. `none` and HMAC are configuration errors. |
| `max_lifetime` | Overrides the verifier's. |
| `policy` | **Required.** See below. |
| `profile` | `"claude_tag"`: the Claude Tag compatibility profile (section 7). Off unless set. |

### Policy

A policy decides which agents of a matched registration get what. All listed
constraints must hold.

| Field | Meaning |
|---|---|
| `subjects` | Exact, case-sensitive allow-list of `sub` values (non-empty list). No Unicode normalisation. |
| `subject_prefix` | `sub` must start with this non-empty string. |
| `claims` | `{name: [allowed strings]}`: the claim must be a string equal to one value, or an array containing such a string; any other type never matches. `nickname` may not be used. |
| `scopes` | Scopes that may be granted. Absent = none. |
| `default_scope` | Granted when neither request nor grant names a scope; its scopes must be in `scopes`. |
| `resources` | If set, the `resource` parameter (when present) must be one of these exactly. |

Every list is a JSON array of strings; a string where a list is expected is a
configuration error (`policy_invalid`), never a substring match.

**Policy is never issuer-only** (D3). A policy must set at least one of
`subjects`, a non-empty `subject_prefix`, or `claims` on something other than
`iss`, `aud` and the registration's tenant claim (the Claude Tag profile supplies
its own subject constraint). A registration without a policy,
or with one that constrains nothing but the issuer, is a configuration error.
Language APIs may additionally accept a custom policy callback; that is the
application's responsibility.

### URL grammar

Issuer identifiers, `jwks_uri` values and the authorization server's own issuer
and token endpoint must match, exactly and in full:

```
url      = "https://" host [ ":" port ] path            ; jwks_uri may add [ query ]
host     = label *( "." label ) / "[" 1*( HEXDIG / ":" / "." ) "]"   ; IPv6 checked loosely
label    = ALPHA-or-DIGIT [ *( ALPHA / DIGIT / "-" ) ALPHA-or-DIGIT ]
port     = 1*5DIGIT                                     ; at most 65535
path     = *( "/" *pchar )
pchar    = ALPHA / DIGIT / "-" / "." / "_" / "~" / "!" / "$" / "&" / "'" / "(" / ")"
         / "*" / "+" / "," / ";" / "=" / ":" / "@" / "%" HEXDIG HEXDIG
query    = "?" *( pchar / "/" / "?" )
```

The scheme is the literal lower-case `https://` (no userinfo, no fragment, no
whitespace or non-ASCII). The authorization server's own issuer and token
endpoint may also be `http://localhost`, `http://127.0.0.1` or `http://[::1]`
(literal, lower case) with an optional port and path, for development.

### Configuration errors

Raised when the verifier is constructed, never at request time. Verifier
settings are checked first (`issuer_invalid` for the AS issuer or token endpoint,
then `verifier_invalid`); then each registration in order, its checks in this
order; then `issuer_ambiguous` across registrations. When configuration comes
in the JSON shape the vectors use, its structure is checked before anything
else: an unknown or `null` verifier setting is `verifier_invalid` (a `null`
`token_endpoint` means unset), and an unknown or `null` registration field, a
missing `id`, or a `tenant` that is not an object is `policy_invalid`. Values
that are not a single JSON object (trailing data, or duplicate member names
where the implementation reads raw JSON) are refused the same way.

| Code | When |
|---|---|
| `tenant_required` | Claude Tag profile without a pinned org. (A Claude Tag registration that also sets keys, algorithms, lifetime, another tenant claim or an issuer other than the Claude Tag issuer: `policy_invalid`.) |
| `issuer_invalid` | Issuer not https, has userinfo, `?` or `#`. |
| `keys_missing` | Not exactly one key source; inline JWK Set with no usable key; `jwks_uri` not https or with a fragment. |
| `alg_forbidden` | Empty list, `none`, `HS*`, or an unsupported algorithm in `algorithms`. |
| `policy_missing` | Registration without policy. |
| `policy_invalid` | Wrong types (string instead of list, non-string claim values, `null` fields), empty `subjects` or `aud_tenants`, `nickname` in `claims`, `default_scope` outside `scopes`, empty tenant pin, non-positive `max_lifetime`, missing registration id. |
| `policy_issuer_only` | Policy constrains nothing beyond the issuer. |
| `issuer_ambiguous` | Duplicate registration id, or two registrations an assertion could both match: same issuer and either one unpinned, different tenant claim names, or the same value. |
| `verifier_invalid` | Unknown, `null` or wrongly typed verifier settings (integer settings accept integral numbers such as `30.0`) (e.g. a non-boolean `require_resource`), `clock_skew` outside 0–60, `max_lifetime` < 1, `key_cache_ttl` or `key_refetch_interval` < 1, a replay store without an insert operation. |

Implementations may accept `http://localhost` (127.0.0.1, [::1]) as the
authorization server's own issuer for local development; never for a
Workload Identity Provider.

## 4. Verification algorithm

Checks run in this order; **the first failure is the result**. Every library
must produce the same reason code for the same input; the vectors enforce it.

1. **malformed**:
   * input over 16384 bytes (UTF-8); not exactly three `.`-separated segments
     (JWE and JWS JSON serialization are rejected);
   * a header containing `jku`, `jwk`, `x5u`, `x5c` (key material is never
     taken from the grant) or `b64` (RFC 7797);
   * a segment that is not strict unpadded base64url: only `A–Z a–z 0–9 - _`, no
     `=`, length mod 4 ≠ 1, unused trailing bits zero (this applies to the
     signature segment too; an empty signature segment is valid base64url);
   * header or payload that is not I-JSON (RFC 7493) text for a JSON object:
     strict UTF-8 without BOM, no unpaired surrogates (escaped or not), no
     NaN/Infinity, every number finite as an IEEE double, no duplicate member
     names at any depth (compared after unescaping), no Unicode noncharacters
     (U+FDD0–U+FDEF, U+xFFFE, U+xFFFF), nesting depth at most 32 (the outer
     object counts as 1).
2. **typ_invalid**: `typ`, if present, must be a string. Normalise: ASCII
   lower-case, then strip one leading `application/`. The result must be
   `oauth-wag+jwt` or `jwt`, or `typ` must be absent. `jwt` and absent are
   decided at step 6b. No parameters or whitespace are allowed.
3. **alg_not_allowed**: `alg` missing, not a string, `none`, HMAC, or not a
   supported algorithm.
4. **crit_unsupported**: any `crit` header.
5. `iss` present (**claim_missing**) and a non-empty string (**claim_invalid**).
6. **Registration match** on `iss` (simple string comparison) and tenant pin:
   no registration for `iss` → **issuer_unknown**; registrations exist for `iss`
   but none whose tenant claim is a string equal to its value →
   **tenant_unknown**; more than one → **issuer_ambiguous** (configuration
   validation makes this unreachable).
   6b. If `typ` was `jwt` or absent: **typ_invalid** unless the matched
   registration uses the Claude Tag profile.
7. `alg` not in the matched registration's allow-list → **alg_not_allowed**.
8. **Key selection**, only among the matched registration's keys (section 8).
   `kid`, if present, must be a non-empty string, else **key_not_found**. A
   key *fits* `alg` when its type and curve can produce it and its `alg`, if
   set, equals it. Keys with `use` other than `sig`, `key_ops` that is not an
   array containing `verify`, unknown `kty`/`crv`, invalid points, RSA moduli
   outside 2048–4096 bits, or RSA exponents that are even, under 3 or at least
   2^31 are skipped. Member names are exact (`KTY` is not `kty`); private
   members (`d`, `p`, `q`, …) are ignored and the public part is used.
   Fetched JWK Sets and discovery documents are ordinary JSON, not I-JSON:
   a duplicate member name takes its last value. With `kid`: every fitting key with exactly that `kid` (a key
   without `kid` never matches); if no key has that `kid` at all, a refresh may
   be attempted (section 8) and the selection repeated. Without `kid`: exactly
   one fitting key, never a refresh. No candidate → **key_not_found**.
   Fetch problems → **keys_unavailable** (section 8). Header `jwk`, `jku`,
   `x5u`, `x5c` are refused at step 1.
9. **signature_invalid**: no candidate key verifies the signature. ECDSA
   signatures are raw `r||s` of exactly 64 (ES256) or 96 (ES384) bytes;
   Ed25519 signatures with S ≥ L are invalid; RSA signatures are exactly the
   modulus length; PS256 uses a 32-byte salt. RSA moduli and exponents with
   leading zero bytes are read as their numeric value; an RSA exponent must be odd
   and at least 3, and a JWK whose `kid`, `alg` or `use` is `null` is unusable.
10. Required claims in order `sub`, `aud`, `exp`, `iat`, `jti`: absent →
    **claim_missing**; wrong type → **claim_invalid**. A claim present with
    value `null` is present and invalid. Types: `sub`, `jti` non-empty strings;
    `exp`, `iat` JSON numbers (NumericDate, compared as doubles; not
    booleans); `aud` a string or a non-empty array of strings. Then: `exp <=
    iat` → **claim_invalid**; `nbf` if present must be a number, and `scope` and
    `nickname` if present strings (null included) → **claim_invalid**.
11. **cnf_unsupported**: `cnf` present (any value).
12. **aud_mismatch**: `aud` must be the verifier issuer (or the configured token
    endpoint) exactly, either as a string or as the only element of an array. An
    array with more than one element is rejected even if it contains ours.
13. Time, with skew `s`: `now >= exp + s` → **expired**; `nbf > now + s` or
    `iat > now + s` → **not_yet_valid**; `exp - iat > max_lifetime` →
    **lifetime_exceeded**.
14. **aud_tenant_invalid** (see registration).
15. **agent_not_allowed**: the Claude Tag subject rule, then policy
    `subjects`, `subject_prefix`, `claims`. (A custom policy callback, where an
    implementation offers one, runs after step 17 so it can see the granted
    scope; a refusal there is also **agent_not_allowed**.)
16. Resource: missing (absent or empty) and `require_resource` →
    **resource_missing**; present, policy has `resources`, not listed →
    **resource_not_allowed**.
17. Scope. Scope strings are split on U+0020 only; empty tokens are dropped
    and duplicates removed keeping the first.
    * If the request `scope` has tokens: when the grant's `scope` claim has
      tokens, every requested token must be in it; every requested token
      must be in policy `scopes`; otherwise **scope_not_allowed**. Granted =
      requested.
    * Else, if the grant's `scope` claim has tokens: granted = those tokens
      that are in policy `scopes`, in grant order (the AS may grant a subset,
      draft §5.1); none → **scope_not_allowed**.
    * Else granted = `default_scope` (or empty).
18. **Replay**: atomically insert the replay key (below) with TTL
    `ceil(exp + skew - now)`, at least 1 s. Already present → **replay**. Store
    failure → **replay_unavailable** (fail closed). Done last, so a request that
    fails any other check does not consume the `jti`.

The replay key is `"oauth-wag:jti:" + hex(SHA-256(n(issuer) + n(tenant claim) +
n(tenant value) + n(jti)))`, where `n(x)` is the netstring `"<byte length>:" +
UTF-8 bytes + ","` and `"~"` for an absent tenant. Every language computes the
same key (`replay_keys` in the vectors), so processes in different languages
can share one Redis.

On success the verifier returns:

* `agent`: `{issuer, tenant, subject}`, the key to index agents by. Never
  `sub` alone (draft §4).
* `scope`: granted scope string (space-separated).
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
  subject; empty `jti`; audience that is not one string (a one-element array is
  kept as an array); `nickname` over 64 Unicode code points; extra claims named
  `iss`, `sub`, `aud`, `iat`, `exp`, `nbf`, `jti`, `cnf`, `scope` or `nickname`
  (pass those two as arguments); values that are not JSON (NaN, Infinity).

## 6. Metadata helpers

* `authorization_server_metadata(issuer, token_endpoint, base?)`: adds
  `urn:ietf:params:oauth:grant-type:jwt-bearer` to `grant_types_supported`,
  `urn:ietf:params:oauth:grant-profile:wag` to
  `authorization_grant_profiles_supported` and `none` to
  `token_endpoint_auth_methods_supported` (WAG requests carry no client
  authentication), preserving existing values and never duplicating.
  `base.issuer` and `base.token_endpoint`, if present, must equal the
  arguments. Issuer and endpoint must be https (loopback http allowed).
* `protected_resource_metadata(resource, authorization_servers, scopes_supported?, resource_name?)`:
  RFC 9728 document with `bearer_methods_supported: ["header"]`. At least one
  authorization server. Anthropic uses the first listed.

## 7. Claude Tag compatibility profile

Off by default; enabled per registration with `profile: "claude_tag"` and a
pinned org (`tenant.value`, e.g. `org_…`). It expands to:

* issuer `https://identity.anthropic.com/agents`, keys from the documented
  `jwks_uri` `https://identity.anthropic.com/agents/jwks.json` (no discovery);
* `algorithms: ["ES256"]`; tenant claim `tenant`;
* `max_lifetime: 600` (Claude Tag grants live 10 minutes);
* subject rule: `sub` must be exactly
  `wimse://identity.anthropic.com/org/<org>/agent/<id>` with `<id>` one or more of
  `[A-Za-z0-9_-]` (in addition to any policy);
* the verifier's clock skew applies unchanged (Anthropic suggests up to 60 s
  on `exp`; set `clock_skew` accordingly if needed);
* `typ` may also be `JWT` (any case, optional `application/`) or absent, decided
  after matching (step 6b). Claude Tag's documentation does not
  promise the `oauth-wag+jwt` type, and one issuer serves every Claude Tag org,
  so the pinned org and the subject rule carry the weight that explicit typing
  carries elsewhere. Any other explicit type is still rejected.

Claude Managed Agents grants need no profile: each customer has its own issuer
(`https://identity.anthropic.com/issuers/iss_…`), use `typ: oauth-wag+jwt`, a
one-element `aud` array and a 45-second lifetime, all inside the defaults.

## 8. Key sources and caching

Per registration, a key source keeps the last good key set, the time of the last
successful fetch and the time of the last fetch **attempt**.

* A *refresh* fetches the discovery document (if the registration uses
  discovery) and then the JWK Set. Discovery: `openid` appends
  `/.well-known/openid-configuration` to the issuer after removing one trailing
  `/`; `oauth` inserts `/.well-known/oauth-authorization-server` between host
  and path, after removing one terminating `/` of the path (RFC 8414 §3.1).
  The document must be a JSON object whose `issuer` is identical to the
  registration issuer and whose `jwks_uri` is https (a query is allowed, a
  fragment is not).
* A refresh may only be *attempted* when `now - last_attempt >=
  key_refetch_interval` (or there was none). Successful or not, it sets
  `last_attempt = now`.
* Before selecting keys: if the keys are stale (`now - last_success >=
  key_cache_ttl`, or never fetched) and an attempt is allowed, refresh. A failed
  refresh keeps the previous keys. If there are still no keys at all →
  **keys_unavailable**.
* If a `kid` is not in the key set and an attempt is allowed, refresh once and
  select again; if that refresh fails → **keys_unavailable**.
* Failures: transport error, status other than 200 (redirects are not
  followed), body over 1 MiB (bytes) or not JSON (key documents are parsed as
  ordinary JSON, not with the strict grant parser), not a JWK Set (`keys` array), or a
  bad discovery document. Unusable keys inside a JWK Set are skipped, not a
  failure.
* HTTP: https only, an overall 5 s deadline per document (connection, DNS and
  body included), `Accept: application/json`.
* Concurrent requests for one registration share one refresh. Requests whose
  `kid` is in fresh cached keys never wait for a refresh in progress.

Rationale: an attacker without a valid grant can name an unknown `kid`; the
attempt-based limit bounds outbound fetches to one per interval, including
while the Workload Identity Provider is failing.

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
  account. (Anthropic only sets it when the customer configured one for that
  credential.)
* **D10 Contract revision 2 (2026-12-09), after three independent reviews.**
  I-JSON parsing with a depth limit; strict base64url on every segment;
  `typ: JWT`/absent decided after matching so the result never depends on
  unrelated registrations; `exp <= iat` and null optional claims rejected;
  attempt-based refetch limit and stale keys on failure; same tenant claim name
  per shared issuer; a language-neutral replay key; scope from the grant
  narrowed to the policy instead of refused; strict policy types; the Claude Tag
  profile reads the documented `jwks_uri`; new config codes `policy_invalid`,
  `verifier_invalid`; about 120 new vectors including two-fault ordering cases.
* **D11 Access tokens from the helpers live 300 s by default** even though
  Anthropic grants live 45 s: Anthropic's own example uses `expires_in: 300` and
  Claude Tag only caches tokens of at least 300 s. Configurable.
* **D13 Access-token `sub` is the agent's `sub`.** In tokens minted by the
  helpers, `sub` is unique only together with `client_id` (`wag:<registration>`)
  and the `wag` claim (`iss`, `tenant`); the MCP SDK's principal is
  `(client_id, iss, sub)`, which is unique. Applications that key on `sub` alone
  must use the full agent key instead.
* **D14 Verifier settings are immutable** after construction (frozen in
  Python), so validation cannot be bypassed by mutation.
* **D15 No limits beyond the contract's.** `sub` and `jti` have no length
  limit of their own (the 16384-byte token limit bounds them), lifetimes have no
  upper bound, and any claim name may be the tenant pin claim. The Go module
  dropped wag-gateway's extra limits (1024-byte `sub`, 256-byte `jti`, one-hour
  lifetimes, reserved tenant claims) so all four languages agree; the gateway
  keeps them as its own policy. Very large integer settings saturate instead of
  overflowing.
* **D16 RSA key bounds every backend can honour.** Go's `crypto/rsa` refuses
  exponents of 2^31 or more and go-jose moduli over 4096 bits, while other
  backends accept them; so every language now skips such keys instead of one
  failing at the signature. Real issuers use `e = 65537` and 2048–4096-bit
  keys. Go verifies signatures with the standard library directly (not
  go-jose's JWS parser), so PS256 enforces the 32-byte salt and unknown header
  members such as a numeric `nonce` are ignored as elsewhere.
* **D12 MCP helpers only mint tokens for their own resource** and require
  `require_resource`, so a token for this server can never be minted for
  another audience.
