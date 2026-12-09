# oauth-wag for Go

```sh
go get github.com/cB-Sigma/oauth-wag/go
```

Verify Workload Authorization Grants (WAG) in Go. This is the validator that
powers [wag-gateway](https://github.com/cB-Sigma/wag-gateway); it runs the
shared [test vectors](../spec/) and behaves like the Python, TypeScript and
Rust libraries.

- `config`: build a verifier from the shared JSON configuration shape.
- `wag`: the validator, registrations, policy and reason codes.
- `wag/keys`: static, JWKS-URI and discovery key sources.
- `replay`: in-memory and Redis single-use `jti` stores.
- `idjag`: verify (and, for tests, sign) Identity Assertion JWT Authorization
  Grants (ID-JAG); `idjag.Dispatch` routes a jwt-bearer assertion by `typ`.
- `cimd`: Client ID Metadata Documents: client_id checks, an SSRF-safe
  fetcher, a caching resolver and `none`/`private_key_jwt` client
  authentication.
- `metadata`: RFC 8414 / RFC 9728 metadata for WAG, ID-JAG and CIMD.

Quick start: <https://cb-sigma.github.io/oauth-wag/quickstart/go/>.
Licensed under Apache-2.0.
