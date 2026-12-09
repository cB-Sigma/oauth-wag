# Security

## Reporting a vulnerability

Please report security issues privately through
[GitHub security advisories](https://github.com/cB-Sigma/oauth-wag/security/advisories/new),
not in public issues. Include the library and version, and a test vector if you
can: a grant that is accepted but should not be (or the reverse) is the most
useful report.

## Design choices

- **Strict by default.** Unknown or ambiguous input is refused: JWE, JSON
  serialization, duplicate JSON names, unpaired surrogates, non-canonical
  base64url, `crit`, `cnf`, multi-valued `aud`.
- **Keys only from the registration.** Never from `jwk`, `jku`, `x5u` or `x5c`
  headers. Discovery documents must name exactly the registered issuer.
- **No issuer-only trust.** A registration must say which agents it admits.
- **Single-use grants.** `jti` is consumed only after every other check
  passed, namespaced by issuer and tenant.
- **Bounded work for unauthenticated callers.** Assertion size, JSON depth and
  outbound key fetches (one attempt per interval per registration, including
  while the platform is failing) are all capped.
- **Fail closed.** If keys or the replay store are unavailable, the grant is
  refused with a retryable error.

Every library is reviewed against the [behaviour contract](design.md) and runs
the shared [test vectors](vectors.md), including two-fault cases that pin the
order of the checks.

## Code-scanning notes

**CodeQL alert 3, "Failure to use HTTPS URLs" (`rust/non-https-url`) at
`rust/src/cimd.rs` in `SafeFetcher::get_document`: false positive.** The
`"http://"` literals CodeQL treats as sources are `strip_prefix` /
`starts_with` comparisons inside the URL validators (`split_url`,
`check_issuer_url` and the `jwks_uri` host check in `rust/src/cimd.rs`). They
return a boolean or a host part to be checked; none of them builds the URL that
is fetched. `get_document` only ever receives the original, validated
`client_id` or `jwks_uri`, and `SafeFetcher::precheck` refuses every scheme
except `https`, with one exception: `http` to a loopback host when
`allow_loopback` is set, a development-only setting that is off by default
(design-cimd.md §2, §10.7). Plain-http fetches of public hosts are impossible.
Maintainers can dismiss the alert as a false positive.
