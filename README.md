# oauth-wag

Libraries to **accept (verify)** and **issue (sign)** **Workload Authorization
Grants (WAG)**: the OAuth profile
([draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant))
that AI-agent platforms such as Claude Managed Agents and Claude Tag use to give
each agent its own short-lived identity at your authorization server, with no
per-agent client registration.

A Workload Authorization Grant is an RFC 7523 JWT (`typ: oauth-wag+jwt`) signed
by the platform's Workload Identity Provider and presented with
`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`. oauth-wag gives you the
verifier (registrations, key discovery and caching, policy, single-use `jti`,
OAuth errors), the signer, and the RFC 8414 / RFC 9728 metadata helpers.

| Language | Package | Status |
|---|---|---|
| Python | `oauth-wag` (PyPI) | in progress |
| TypeScript / JavaScript | `oauth-wag` (npm) | planned |
| Rust | `oauth-wag` (crates.io) | in progress |
| Go | `github.com/cB-Sigma/oauth-wag/go` | planned |

Every library runs the same language-neutral [test vectors](spec/) so they accept
and reject exactly the same grants. The rules are in
[docs/design.md](docs/design.md).

## License

[Apache License 2.0](LICENSE).
