# CIMD design

The behavioural contract for the `cimd` packages: an authorization server
accepting clients whose `client_id` is the URL of a **Client ID Metadata
Document**, and authenticating them with `private_key_jwt` using the document's
keys. `spec/vectors/cimd.json` is its executable form.

Target: **draft-ietf-oauth-client-id-metadata-document-03** (OAuth WG,
Standards Track, an Internet-Draft, not an RFC). Section numbers below (§) are
the draft's.

## 1. Pieces

| Function | Purpose | Vectors |
|---|---|---|
| `check_client_id(url, settings)` | Is this a valid Client Identifier URL this AS will fetch? | `client_id` |
| `is_special_use(ip)` | RFC 6890 special-use address check used by the fetcher. | `special_use` |
| `validate_document(client_id, body, settings)` | Parse and validate a fetched document; select the auth method. | `document` |
| `cache_ttl(headers, settings)` | How long a valid document may be cached. | `cache` |
| `verify_client_assertion(form, metadata, settings)` | `private_key_jwt` client authentication with the document's keys. | `client_assertion` |
| `Resolver` | Fetch + validate + cache, with the SSRF guard. | network-free tests per language |

## 2. Settings

| Field | Default | Meaning |
|---|---|---|
| `issuer` | required | This AS's issuer identifier (assertion `aud`, identifier confusion check). |
| `token_endpoint` | none | This AS's token endpoint: refused as a `client_id` (§10.1). Never accepted as a client-assertion `aud`. |
| `trusted_identifiers` | `[]` | Other AS/RS identifiers this AS trusts; a `client_id` equal to one is refused (§10.1). |
| `allowed_hosts` | none | If set, only these hosts: exact names, or `*.example.com` (any subdomain, not the apex). |
| `allow_query` | false | Allow a query component (§3: SHOULD NOT). |
| `auth_methods` | `["private_key_jwt", "none"]` | Methods this AS supports, in its preference order. Secret-based methods cannot be listed. |
| `grant_types` | `["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"]` | Grant types this AS supports. |
| `response_types` | `["code"]` | Response types this AS supports. |
| `max_document_bytes` | 5120 | §10.11. |
| `fetch_timeout` | 5 s | |
| `min_cache_ttl` / `max_cache_ttl` | 300 s / 86400 s | §6.2 bounds. |
| `min_fetch_interval` | 10 s | Minimum time between fetch attempts for one `client_id` after a failure. |
| `max_entries` | 10000 | Bound on cached documents and remembered failures. |
| `max_jwks_bytes` | 16384 | Read limit for a document's `jwks_uri`. |
| `clock_skew`, `max_assertion_lifetime` | 30 s / 300 s | For client assertions. |
| `allow_loopback` | false | Development only (§10.7): permits `localhost`/loopback hosts and addresses, and `http` for them. |

## 3. Client Identifier URL (§3, §10.1)

Checked on the exact string, never normalised (§3-5). In order, first failure
wins; every failure is reason **client_id_invalid** [`invalid_client`] unless
noted:

1. Scheme literal lower-case `https://` (or, with `allow_loopback`, `http://`
   for a loopback host).
2. No userinfo; host is DNS labels or a bracketed IPv6 literal, as the shared URL
   grammar; optional port ≤ 65535.
3. Path present and not `/`; no `.` or `..` segments, also percent-encoded
   (`%2e`, `%2E`, mixed).
4. No fragment. A query only with `allow_query`.
5. Host is not `localhost`/`*.localhost`, and an IP-literal host is not
   special-use (§4) — unless `allow_loopback` and it is loopback. A host whose
   last label is all digits or starts with `0x` must be a canonical
   dotted-decimal IPv4 address (four parts 0–255, no leading zeros): `127.1`,
   `2130706433`, `0x7f.1`, `0177.0.0.1` are refused, since URL parsers turn
   them into other addresses.
6. `allowed_hosts`, when set, contains the host → **client_host_not_allowed**
   [`invalid_client`].
7. Not equal to `issuer`, `token_endpoint` or any `trusted_identifiers` →
   **client_id_confusable** [`invalid_client`].

## 4. Special-use addresses (§10.7, RFC 6890)

IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`,
`169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`,
`192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`,
`203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4` (includes `255.255.255.255`).

IPv6: `::/96` (unspecified, loopback and the deprecated IPv4-compatible
addresses), `::ffff:0:0/96` (checked as the embedded IPv4), `::ffff:0:0:0/96`,
`64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `2001::/23`, `2001:db8::/32`,
`2002::/16`, `3fff::/20`, `5f00::/16`, `fc00::/7`, `fe80::/10`,
`fec0::/10` (deprecated site-local), `ff00::/8`.

The fetcher resolves the host, refuses the fetch if **any** resolved address is
special-use, and connects to an address it checked (no second resolution, no
proxy), so DNS rebinding cannot swap in an internal address. The same check, and
`allowed_hosts`, apply to a document's `jwks_uri`. With `allow_loopback`, a
`localhost` name must resolve only to loopback addresses.

## 5. Fetching (§6, §10.7, §10.11, §11.1)

`GET`, `Accept: application/json`, `Accept-Encoding: identity` (compressed
responses are never requested or decoded, so the size cap counts bytes read
from the network), no cookies or credentials, no redirects
(a 3xx is an error), status must be 200, at most `max_document_bytes` read (more
is an error), `fetch_timeout` as a hard deadline for the whole exchange: when it
passes the connection is closed, whatever stage it is in (a server dripping
bytes cannot hold it open). Failures are **client_metadata_unavailable**
[`invalid_client`, HTTP 503] only for connection refused/reset, temporary DNS
failures, timeouts and 5xx (transient), and **client_metadata_invalid**
[`invalid_client`] for everything else, including malformed HTTP, TLS
certificate failures, other status codes and errors the fetcher cannot classify
(terminal).

The resolver's state is bounded: at most `max_entries` cached documents and at
most `max_entries` remembered failures (oldest evicted first, in O(1) or
O(log n) per operation).

Concurrent resolutions of one `client_id` share a single fetch. After a failed
fetch, the same `client_id` is not fetched again for `min_fetch_interval`
(measured from when the failure completed)
(default 10 s); requests in between fail with the same reason without a fetch
(rate limiting, §6.2-5; the failure itself is not cached as a document).

## 6. Document validation (§4, §4.1, §5, §6)

On the body bytes, in order (reason **client_metadata_invalid**
[`invalid_client`] unless noted):

1. UTF-8 JSON object (I-JSON: duplicate member names refused), within the size
   limit.
2. `client_id` is a string equal to the URL that was fetched (simple string
   comparison) → **client_id_mismatch** [`invalid_client`].
3. No `client_secret` or `client_secret_expires_at` member.
4. Not both `jwks` and `jwks_uri`. `jwks` is an object with a `keys` array and
   no key carries private members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`).
   `jwks_uri` passes the shared URL grammar (https, query allowed) and the host
   rules of §3 step 5.
5. `token_endpoint_auth_methods_supported` (array of strings) and
   `token_endpoint_auth_method` (string), when present, have the right types;
   neither contains a shared-secret method (any value starting
   `client_secret`: `client_secret_basic`, `client_secret_post`,
   `client_secret_jwt`); if both are present the singular is in the array.
6. Declared methods: the array, else the singular as a one-element list, else
   `["none"]` (§5-5; never RFC 7591's `client_secret_basic`). The selected
   method is the first of the AS's `auth_methods` that the client declares →
   none in common: **client_auth_method_unsupported** [`invalid_client`].
7. Selected `private_key_jwt` with neither `jwks` nor `jwks_uri` →
   client_metadata_invalid (§5-11).
8. `redirect_uris`, `grant_types`, `response_types`, when present: arrays of
   strings. `redirect_uris` entries are absolute URIs without fragments, with
   scheme `https`; or `http` with host `localhost`, `127.0.0.1` or `[::1]`
   (RFC 8252 §7.3); or a private-use scheme containing a `.` (RFC 8252 §7.1,
   e.g. `com.example.app:/cb`). Anything else (`javascript:`, `data:`, plain
   `http`) is refused.
9. Grant and response types (RFC 7591 defaults `["authorization_code"]` and
   `["code"]` when absent) are intersected with the AS's; either intersection
   empty → **client_grant_types_unsupported** [`invalid_client`] (§6-2).

The result: `client_id`, `auth_method`, `grant_types`, `response_types` (the
intersections), `redirect_uris`, `jwks` or `jwks_uri`, `client_name`,
`client_uri`, `logo_uri`, and the raw document.

Redirect URIs match by simple string comparison, except that for `http`
loopback redirect URIs (`127.0.0.1`, `[::1]`) the port is ignored (§4.2,
RFC 9700 §4.1.3): `matches_redirect_uri(metadata, uri)`.

## 7. Caching (§6.2)

`cache_ttl(headers)`: `Cache-Control` `no-store`, `no-cache`, `private` or
`max-age=0` → `min_cache_ttl`; `max-age=N` → `clamp(N, min, max)`; no
`Cache-Control` → `min_cache_ttl` (`Expires` is ignored). Errors and invalid
documents are never cached. A transient failure while refreshing keeps serving
the cached valid document until `max_cache_ttl` after it was fetched (§6.1).

## 8. Client authentication

With `auth_method` `none`, a request that carries client authentication
(`client_assertion`, `client_secret`, an `Authorization` header) →
**client_auth_unexpected** [`invalid_client`] (§5-5).

With `private_key_jwt` (RFC 7523 §2.2 and §3), in order, every failure
**client_assertion_invalid** [`invalid_client`] unless noted:

1. `client_assertion_type` is
   `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and
   `client_assertion` is present.
2. Malformed (WAG step 1 parser) → client_assertion_invalid.
3. `typ`, if present, is `client-authentication+jwt` or `JWT`
   (case-insensitive, optional `application/`). Anything else — notably
   `oauth-wag+jwt`, `oauth-id-jag+jwt`, `at+jwt` — is refused, so other tokens
   cannot be replayed as client assertions.
4. `alg` in the shared allowed set; no `crit`.
5. Keys: the document's `jwks`, or `jwks_uri` fetched under §4–§5; key
   selection and signature as WAG steps 8–9. A key set (inline or fetched) may
   hold at most 16 keys and no two keys with the same `kid`; a fetched set is
   read up to `max_jwks_bytes` (default 16384). Otherwise the set is invalid
   (terminal). Fetched key sets are cached under
   §7's rules and refetched (rate-limited like WAG keys) for an unknown `kid`.
   So that a client can revoke a key: a terminal failure (any status other than
   200 and 5xx, an invalid set, or a set with no usable key) drops the cached
   keys at once → keys_unavailable is **not** used; the assertion fails with
   client_assertion_invalid. Only a transient failure keeps serving the old
   keys, and never longer than `max_cache_ttl` after the last successful
   fetch (then keys_unavailable).
6. `iss` and `sub` both equal the `client_id`; a `client_id` form parameter, if
   sent, equals it too.
7. `aud`: the `issuer` as its sole value, a string or a one-element array
   (draft-ietf-oauth-rfc7523bis §4: "MUST use the issuer identifier of the
   authorization server as its sole value"; the token endpoint "MUST NOT be
   used", which closes audience injection).
8. `exp` required, `iat` and `nbf` optional, with the WAG clock rules and
   `max_assertion_lifetime` (when `iat` is absent, `exp - now` must be at most
   `max_assertion_lifetime + clock_skew`).
9. `jti` required; single use in the replay store under
   `"oauth-wag:client-assertion:" + hex(SHA-256(n(client_id) + n(jti)))`;
   seen → **client_assertion_replay**; store error →
   replay_unavailable [`temporarily_unavailable`].

The result is `{client_id, authenticated}`: `authenticated` is true only for
`private_key_jwt` (a credential was verified) and false for `none`. An ID-JAG
token endpoint must pass `client_id` to the ID-JAG verifier **only when
`authenticated` is true**; a public client presenting an ID-JAG is
client_auth_required (design-idjag §5 step 0c).

## 9. Metadata

The AS metadata helper adds `client_id_metadata_document_supported: true` and
lists the supported `token_endpoint_auth_methods_supported` (never secret
methods for CIMD clients).

## 10. Decisions

* **D-C1 Strict parsing of documents.** Documents are small and written for this
  purpose, so they are parsed as I-JSON (duplicates refused), unlike issuer key
  sets (design.md §8), which are ordinary JSON for compatibility.
* **D-C2 `allow_query` off by default.** §3 says SHOULD NOT; refusing keeps one
  canonical identifier per client.
* **D-C3 Cache floor even for `no-store`.** The draft asks for a minimum
  effective duration; honouring `no-store` literally would let a client force a
  fetch on every request.
* **D-C4 Every resolved address checked, then pinned.** The draft forbids
  fetching special-use addresses; checking every address and connecting only to
  a checked one also closes DNS rebinding, which the draft does not name.
