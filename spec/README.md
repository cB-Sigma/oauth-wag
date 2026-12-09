# Workload Authorization Grant (WAG) test vectors

Language-neutral test vectors for verifying and signing **Workload Authorization
Grants (WAG)** ([draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant)).
They are the single source of truth for every oauth-wag library and are free for
anyone else's WAG implementation to use (Apache-2.0).

```
spec/
  keys/test-keys.json        TEST-ONLY private JWKs used to sign the vectors
  vectors/verify.json        verifier cases (accept / reject with a reason code)
  vectors/sign.json          signer cases
  vectors/metadata.json      RFC 8414 / RFC 9728 metadata helper cases
  vectors/idjag.json         ID-JAG verifier, dispatch, signer and metadata cases
  vectors/cimd.json          CIMD client_id, address, document, cache and
                             client-assertion cases
  schema/vectors.schema.json JSON Schema for the three WAG files
  schema/idjag.schema.json   JSON Schema for idjag.json
  schema/cimd.schema.json    JSON Schema for cimd.json
  generator/                 generate.py, idjag.py, cimd.py (+ jose.py)
```

ID-JAG and CIMD rules are in [docs/design-idjag.md](../docs/design-idjag.md) and
[docs/design-cimd.md](../docs/design-cimd.md). Their files follow the same
conventions as `verify.json`; the ID-JAG request adds `client_id` (the
authenticated client, or null), `actor_token` and `dpop`, and a success result
names the `user`, `client_id`, `scope` and `resources`.

Regenerate with `python spec/generator/generate.py`; CI runs `--check`. Never
edit the JSON by hand. The only dependency is `cryptography` ≥ 44.

The rules the vectors encode are in [docs/design.md](../docs/design.md).

## verify.json

```jsonc
{
  "format": "oauth-wag-vectors/1",
  "reasons": { "<reason>": {"error": "invalid_grant", "actor": "platform"}, ... },
  "cases": [
    {
      "id": "replayed-assertion",
      "tags": ["oktadev:replayed-assertion"],
      "verifier": {"issuer": "https://as.example.com", "token_endpoint": null, "clock_skew": 30,
                   "max_lifetime": 300, "require_resource": false,
                   "key_cache_ttl": 300, "key_refetch_interval": 30},
      "registrations": [{"id": "acme", "issuer": "https://wip.example.com",
                         "jwks": {"keys": [...]},           // or "jwks_uri", or "discovery": "openid"|"oauth"
                         "tenant": {"claim": "tenant", "value": "t1"},   // optional
                         "aud_tenants": [...], "algorithms": [...], "max_lifetime": 600,  // optional
                         "profile": "claude_tag",                         // optional
                         "policy": {"subject_prefix": "agent/", "scopes": [...], "default_scope": "..."}}],
      "http": {"https://wip.example.com/jwks.json": [{"status": 200, "json": {...}}, ...]},
      "expect_fetches": {"https://wip.example.com/jwks.json": 1},       // optional
      "replay_store": "failing",                                         // optional
      "steps": [
        {"now": 1785271700,
         "request": {"assertion": "eyJ...", "resource": "...", "scope": "..."},
         "expect": {"ok": true, "agent": {"issuer": "...", "tenant": null, "subject": "..."},
                    "scope": "tickets:read", "claims": {...subset...}}},
        {"now": 1785271701, "request": {...},
         "expect": {"ok": false, "error": "invalid_grant", "reason": "replay"}}
      ]
    },
    {"id": "config-policy-missing", "registrations": [...], "expect_config_error": "policy_missing", ...}
  ]
}
```

How to run a case:

1. Build a verifier from `verifier` + `registrations`. If the case has
   `expect_config_error`, construction must fail with that code; stop.
2. Install a fake HTTP fetcher serving `http`: each request to a URL returns
   that URL's next response; the last one repeats. A response has a `status`
   and either `json` (serialise it) or `body` (raw text), or neither (empty
   body). Any URL not listed fails like a network error. Never touch the
   network.
3. Use one fresh in-memory replay store per case (or one that always errors if
   `replay_store` is `failing`).
4. Run `steps` in order against the **same** verifier and store, with the clock
   set to each step's `now`.
5. Compare: `ok`, then `reason` and `error` for failures, or `agent`, `scope`
   and the `claims` subset for successes.
6. If `expect_fetches` is present, the number of requests per listed URL must
   match exactly.

`replay_keys` lists inputs and the expected replay-store key (design §4), so
stores can be shared across languages: check your key function against it.

Tags starting with `oktadev:` mark the scenarios of the oktadev/wag-dev
sandbox (Unseen Agent, Wrong typ, Untrusted issuer, Tampered signature,
Unregistered key, Wrong audience, Expired, Missing jti, Replayed assertion, No
resource).

## sign.json

`input` names a key from `keys/test-keys.json` by `kid` and fixes `now` (and
usually `jti`). `expect` is either `{"header", "payload"}`, compared as JSON
objects (member order does not matter) after decoding the produced token, whose
signature must verify under the key's public part, or `{"error":
"invalid_argument"}`. With `"jti_generated": true` the payload must contain a
random `jti` (≥ 22 base64url characters) in addition to the listed members.

## metadata.json

`kind` is `authorization_server` or `protected_resource`; `input` holds the
helper's arguments; `expect` is the exact JSON document or `{"error":
"invalid_argument"}`.
