# ID-JAG design

The behavioural contract for the `idjag` packages: accepting an **Identity
Assertion JWT Authorization Grant** at a resource authorization server (RAS), and
signing one for tests. `spec/vectors/idjag.json` is its executable form.

Target: **draft-ietf-oauth-identity-assertion-authz-grant-06** (OAuth WG,
Standards Track, an Internet-Draft, not an RFC), as profiled by MCP
Enterprise-Managed Authorization (2026-07-28). Section numbers below (§) are the
draft's.

## 1. What an ID-JAG is

An enterprise identity provider (IdP) issues an ID-JAG to a client after single
sign-on: "this client may act for this person at that RAS". The client presents
it at the RAS token endpoint with client authentication:

```
POST /token
Authorization: Basic ...                    (or private_key_jwt, or a CIMD client)
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<ID-JAG>
```

The RAS has registered the IdP once (issuer, keys, tenant). Where WAG says "this
agent, as itself", ID-JAG says "this client, on behalf of this person".

## 2. Shared core

`idjag` reuses the WAG core unchanged: the strict JWS and I-JSON parser
(design.md §4 step 1), the key sources and refetch rules (§8), the URL grammar,
the algorithm set, the clock rules, the replay store and replay key (§9), and the
error/actor model. Tokens are dispatched **only** on `typ`:

| `typ` | Handled by |
|---|---|
| `oauth-wag+jwt` (and `JWT`/absent for the Claude Tag profile) | `wag` |
| `oauth-id-jag+jwt` | `idjag` |
| anything else | refused (`typ_invalid`) |

A shared helper `dispatch(assertion)` returns `"idjag"` for
`oauth-id-jag+jwt`, `"wag"` for `oauth-wag+jwt`, `JWT` or absent (the WAG
verifier then applies its own rule), and `"none"` for anything else or a
malformed assertion; it never treats an arbitrary JWT as either.

## 3. Configuration

### Verifier

The WAG verifier settings (design.md §3) with these differences:

| Field | Default | Meaning |
|---|---|---|
| `issuer` | required | The RAS issuer identifier: the only accepted `aud` (no token-endpoint alternative, §4.4.1). |
| `resources` | required | Resource identifiers this RAS governs (exact strings). Every `resource` in a grant must be one of them. |
| `require_resource` | false | Refuse grants with no `resource` claim. |
| `single_use` | true | Accept each `jti` once (§4.4.4 makes this MAY; on by default, D-I3). |
| `allow_loopback` | false | **Development only.** Registration issuers and their `jwks_uri` / discovery URLs may then also be `http://localhost`, `http://127.0.0.1` or `http://[::1]` (optional port and path), for local test IdPs. Everything else still needs https; never enable it in production (D-I7). |
| `max_lifetime` | 300 s | Maximum `exp - iat`. A registration may override. |
| `clock_skew`, `key_cache_ttl`, `key_refetch_interval` | as WAG | |

`token_endpoint` is not a verifier setting here.

### Registration (one trusted IdP, or one tenant of a multi-tenant IdP)

| Field | Meaning |
|---|---|
| `id` | Unique name. |
| `issuer` | IdP issuer identifier (URL grammar as WAG). |
| `jwks` \| `jwks_uri` \| `discovery` | Exactly one key source. `discovery` is `oauth` (RFC 8414, the draft's SHOULD) or `openid`. |
| `algorithms` | Default `["RS256", "ES256"]` (§3: RS256 mandatory, ES256 SHOULD). Same allowed set as WAG. |
| `tenant` | Required when `multi_tenant` is true: the IdP tenant (`tenant` claim) this registration trusts. Set without `multi_tenant` → `policy_invalid`. |
| `multi_tenant` | Default false. True for issuers that serve many tenants (§6.1); then `tenant` is required (`tenant_required`). |
| `aud_tenants` | As WAG: if set, `aud_tenant` must be one of them; if unset, `aud_tenant` must be absent. |
| `max_lifetime` | Overrides the verifier's. |
| `trust_email`, `trust_aud_sub` | Default false. Only when true are `email` / `aud_sub` returned for user resolution (§9.8). |
| `policy` | Required (`policy_missing`). |

### Policy

| Field | Meaning |
|---|---|
| `clients` | Allowed `client_id` values (exact). Absent = any authenticated client. |
| `subjects`, `subject_prefix`, `claims` | As WAG: restrict which users. |
| `scopes` | Allowed scopes; granted scopes are intersected with it. Absent = the grant's scopes as issued. |
| `default_scope` | Granted when the grant has no `scope` claim. Must be within `scopes`. |

Policy `claims` may name `email` only when the registration sets
`trust_email`, and `aud_sub` only with `trust_aud_sub`; `email_verified` (a
boolean) can never be named, since claim values match strings only
(`policy_invalid`). An empty `scopes` list, or a `claims` entry with an empty
list, is `policy_invalid` (as empty `clients` and `subjects` are). The result's `claims` still holds every verified claim;
use `email`/`aud_sub` from the result, which are gated, not `claims`.

Unlike WAG, an issuer-only policy is allowed: the IdP already decided which
person may use which client (§4.3.3), and the client is authenticated. `policy:
{}` is valid and means "trust the IdP's decision".

Config errors reuse the WAG codes in the same order (`tenant_required`,
`issuer_invalid`, `keys_missing`, `alg_forbidden`, `policy_missing`,
`policy_invalid`, `issuer_ambiguous`, `verifier_invalid`), minus
`policy_issuer_only`. An empty or missing `resources` is `verifier_invalid`.

## 4. Request

`verify(assertion, request)` where the request carries what the token endpoint
saw:

| Field | Meaning |
|---|---|
| `client_id` | The **authenticated** client, or null when the request had no client authentication. The library never authenticates clients itself; `cimd` (and the application's own client store) do. A CIMD client with method `none` is not authenticated: pass null. |
| `resource` | The RFC 8707 `resource` parameter, if sent. |
| `scope` | The `scope` parameter, if sent. |
| `actor_token` | Whether an `actor_token` parameter was sent. |
| `dpop` | Whether a `DPoP` header was sent. |

## 5. Verification order

First failure wins. Reason codes are WAG's (design.md §5) plus the new ones in
bold; the OAuth error follows in brackets.

0. Request checks, before the assertion is parsed:
   a. `actor_token` sent → **actor_token_unsupported** [`invalid_request`].
   b. `dpop` sent → **dpop_unsupported** [`invalid_request`] (no DPoP support yet;
      §9.11.1.2 would require validating the proof).
   c. `client_id` null → **client_auth_required** [`invalid_client`] (§4.4: no
      client authentication and no sender constraint).
1. malformed — as WAG.
2. `typ` (case-insensitive, optional `application/` prefix) must be
   `oauth-id-jag+jwt` → typ_invalid [`invalid_grant`]. No `JWT`/absent
   exception.
3. alg, 4. crit, 5. iss — as WAG.
6. Registration: by `iss`, then by the `tenant` claim: a multi-tenant
   registration matches only a string equal to its pin; a single-tenant
   registration matches only when the claim is **absent** (a `tenant` claim
   means the issuer is multi-tenant, so treating it as single-tenant would merge
   users of different tenants) → issuer_unknown / tenant_unknown /
   issuer_ambiguous, as WAG.
7. Per-registration algorithm, 8. key selection, 9. signature — as WAG.
10. Claim types, in this order: `sub`, `aud`, `client_id` (non-empty string, else
    claim_missing / claim_invalid), `exp`, `iat`, `jti` as WAG; then
    `exp <= iat`, `nbf` (optional, as WAG), `scope` (string), `resource` (a
    non-empty string, or a non-empty array of unique non-empty strings),
    `tenant`, `aud_tenant`, `aud_sub`, `email` (strings when present),
    `email_verified` (boolean when present),
    `act` (object), `authorization_details` (array), `sub_id` (object) →
    claim_invalid.
11. `cnf` present → cnf_unsupported [`invalid_grant`] (§9.11: an unsupported
    confirmation method is rejected).
12. `aud` is exactly the verifier `issuer` (string, or one-element array) →
    aud_mismatch.
13. Time: expired, not_yet_valid, lifetime_exceeded — as WAG.
14. `aud_tenant` — as WAG.
15. `client_id` claim equals the authenticated client → **client_mismatch**
    [`invalid_grant`] (§4.4.1).
16. Policy: `clients` → **client_not_allowed** [`access_denied`]; `subjects`,
    `subject_prefix`, `claims` → agent_not_allowed, reported as [`access_denied`]
    (§4.4.3: valid grant, not authorized here).
17. Resource (§4.4.1, RFC 8707):
    * every `resource` in the grant must be in the verifier's `resources` →
      resource_not_allowed [`invalid_grant`];
    * grant has no `resource` and `require_resource` → resource_missing
      [`invalid_grant`];
    * a `resource` request parameter must be one of the grant's resources, or,
      when the grant has none, one of the verifier's → **resource_mismatch**
      [`invalid_grant`]. (The draft says not to return `invalid_target` at the
      RAS, §4.4.3.)
    * The granted audience is the request's `resource` if sent, else the grant's
      resources, else empty (the application picks a default).
18. Scope, as WAG step 17 with policy `scopes` optional (absent = no
    restriction):
    * request `scope` with tokens: each must be in the grant's `scope` tokens
      (or, when the grant has no `scope`, in `default_scope`) and in `scopes`
      (when set), else scope_not_allowed [`invalid_scope`]; granted =
      requested. Unlike WAG, a grant without `scope` never authorizes a
      requested scope beyond `default_scope`: the IdP authorized none;
    * else grant `scope` with tokens: granted = those in `scopes` (all, when
      unset), in grant order; none → scope_not_allowed [`access_denied`];
    * else granted = `default_scope` (or empty).
    A `scope` claim that is empty or only spaces counts as absent.
19. Replay (when `single_use`): as WAG step 18, with the same replay key
    (`oauth-wag:jti:` + hash of issuer, tenant claim `tenant` or absent, tenant
    value, `jti`), so one store can serve both.

New reason codes and errors:

| Reason | Error | Actor |
|---|---|---|
| `actor_token_unsupported` | `invalid_request` | client |
| `dpop_unsupported` | `invalid_request` | client |
| `client_auth_required` | `invalid_client` | client |
| `client_mismatch` | `invalid_grant` | client |
| `client_not_allowed` | `access_denied` | administrator |
| `resource_mismatch` | `invalid_grant` | client |

`resource_missing` keeps WAG's actor (`platform`: the IdP issued a grant
without one).

Changed mappings for `idjag`: `agent_not_allowed` → `access_denied`,
`resource_not_allowed` and `resource_missing` → `invalid_grant`,
`scope_not_allowed` → `invalid_scope` for a request-scope mismatch and
`access_denied` for a policy intersection that is empty. The "client" actor is
new: the calling client sent a bad request.

`error_description` never says whether a user exists or is licensed (§10).

## 6. Result

| Field | Meaning |
|---|---|
| `user` | `{issuer, tenant, subject}`: the stable key for the person (iss + tenant + sub, §3.1). Default user resolution keys on this. |
| `client_id` | The authenticated client. |
| `scope` | Granted scopes (space-separated string). |
| `resources` | Granted audience (list). |
| `email`, `email_verified`, `aud_sub` | Only when the registration trusts them; otherwise absent. `email_verified` is the claim's value, `false` when the claim is absent: map people by email only when it is `true`. |
| `registration` | The matched registration id. |
| `claims` | All verified claims (`act`, `authorization_details`, `sub_id`, `amr` … passed through, not interpreted). |

Applications resolve the person to a local account with a hook
(`resolve_user(result) -> account or None`); a `None` is `access_denied` with
reason **user_unknown** (administrator). The access token issued afterwards must
be audience-restricted to `resources` (MCP EMA §5.1); refresh tokens should not
be issued (§4.4.4).

### API shape

Every language offers the WAG pattern: `check(assertion, request)` runs steps
0–18 and returns the result **without** writing to the replay store;
`consume(result)` performs step 19 using the replay key and expiry fixed
when `check` produced the result (changing a result's fields cannot change
what is spent; a result another verifier produced is refused as a
programming error), and first re-checks the time (`now >= exp +
skew` → expired), so slow work between the two cannot accept an expired grant; `verify` is `check` then `consume`. An
acceptor that applies its own policy between the two calls `check`, decides,
then `consume`s, so a refused request never spends the `jti`. The ID-JAG
replay key is exported (`idjag_replay_key(result)` or the language's
equivalent); it is the WAG function applied to (`iss`, `"tenant"` or absent,
tenant value, `jti`). Errors have the WAG shape (`error`, `reason`, `actor`,
`description`).

## 7. Signer (tests and mock IdPs)

`sign_idjag(key, issuer, subject, audience, client_id, now?, ttl=300, jti?,
scope?, resource?, tenant?, aud_tenant?, email?, claims?)`: header
`{typ: oauth-id-jag+jwt, alg, kid}`, claims as named. Refused
(`invalid_argument`): ttl ≤ 0 or > 3600, non-https issuer, empty subject or
client_id, `claims` overriding a named claim or containing `cnf`.

## 8. Metadata

`authorization_grant_profiles_supported` lists
`urn:ietf:params:oauth:grant-profile:id-jag` (and/or the WAG profile), and then
`grant_types_supported` must include `jwt-bearer` (§7.2). The shared metadata
helper takes the set of profiles. It never lists trusted issuers (§9.7).

## 9. Decisions

* **D-I1 Request-level checks first.** Missing client authentication,
  `actor_token` and DPoP are decided before the assertion is parsed: they do not
  depend on it, and a client without credentials learns nothing about the
  grant.
* **D-I2 `cnf` is refused** until DPoP and mTLS binding are implemented; the
  draft requires refusing unsupported methods.
* **D-I3 Single use on by default.** The draft allows resubmitting an ID-JAG
  after the access token expires; with 300 s grants and longer access tokens
  this never happens in practice, and replay protection is the safer default.
  `single_use: false` turns it off.
* **D-I4 Issuer-only policies allowed** (unlike WAG D3): the IdP decided, the
  client is authenticated, and the person is named.
* **D-I5 No `token_endpoint` audience.** §4.4.1 names the RAS issuer only.
* **D-I7 Loopback IdPs only by explicit opt-in.** Local conformance runs use mock
  IdPs at `http://127.0.0.1:port`. `allow_loopback` admits exactly the loopback
  hosts over http for registration issuers and key URLs, off by default, with
  the same host rule as the AS's own loopback issuer (design.md URL grammar);
  a non-loopback `http` issuer stays `issuer_invalid` even with it on.
* **D-I6 Packaging.** `idjag` and `cimd` ship inside the existing `oauth-wag`
  packages as sibling modules (`oauth_wag.idjag`, `oauth-wag/idjag`,
  `oauth_wag::idjag`, `github.com/cB-Sigma/oauth-wag/go/idjag`) sharing the
  core, released together with one version.
