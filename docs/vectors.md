# Test vectors

`spec/vectors/` holds language-neutral JSON test vectors for verifying and
signing Workload Authorization Grants. They are the single source of truth for
every oauth-wag library and are free to use for any other WAG implementation
(Apache-2.0).

- [`verify.json`](https://github.com/cB-Sigma/oauth-wag/blob/main/spec/vectors/verify.json):
  verifier cases, each a configuration plus steps (grant, request parameters,
  clock) with the expected agent and scope or the expected reason code. Key
  fetching is simulated with fake HTTP responses; replay is expressed as
  several steps against one verifier.
- [`sign.json`](https://github.com/cB-Sigma/oauth-wag/blob/main/spec/vectors/sign.json)
  and [`metadata.json`](https://github.com/cB-Sigma/oauth-wag/blob/main/spec/vectors/metadata.json).
- [Format and how to run a case](https://github.com/cB-Sigma/oauth-wag/blob/main/spec/README.md),
  [JSON Schema](https://github.com/cB-Sigma/oauth-wag/blob/main/spec/schema/vectors.schema.json).

Signatures are deterministic (RFC 6979 ECDSA, Ed25519, RSASSA-PKCS1-v1_5), so CI
regenerates the vectors and fails if the committed files differ. The signing
keys in `spec/keys/` are test-only.
