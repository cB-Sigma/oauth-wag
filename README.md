# oauth-wag

Libraries to **accept (verify)** and **issue (sign)** **Workload Authorization
Grants (WAG)**: the OAuth profile that gives each AI agent its own short-lived
identity at your authorization server, with no per-agent client registration.

**Workload Authorization Grants are live in Claude today**
([announcement](https://claude.com/resources/articles/workload-authorization-grant)):
in public beta in
[Claude Tag](https://claude.com/docs/claude-tag/admins/federated-access/authorization-server),
and in private beta
([by request](https://claude.com/form/workload-authorization-grants)) in
[Claude Managed Agents](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants),
hosted and self-hosted.
WAG is described in an individual Internet-Draft at the IETF,
[draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant),
co-authored by people from Anthropic, OpenAI, Okta, Ping Identity and Defakto.

A Workload Authorization Grant is an RFC 7523 JWT (`typ: oauth-wag+jwt`) signed
by a Workload Identity Provider and presented with
`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`. oauth-wag gives you the
verifier (registrations, key discovery and caching, policy, single-use `jti`,
OAuth errors), the signer, and the RFC 8414 / RFC 9728 metadata helpers.

| Language | Package | Status |
|---|---|---|
| Python | `oauth-wag` (PyPI) | [0.2.0](CHANGELOG.md) |
| TypeScript / JavaScript | `oauth-wag` (npm) | [0.2.0](CHANGELOG.md) |
| Rust | `oauth-wag` (crates.io) | [0.2.0](CHANGELOG.md) |
| Go | `github.com/cB-Sigma/oauth-wag/go` | [0.2.0](CHANGELOG.md) |

Every library runs the same language-neutral [test vectors](spec/) so they accept
and reject exactly the same grants. The rules are in
[docs/design.md](docs/design.md).

## Who issues grants

Any Workload Identity Provider you register: agent platforms such as Claude,
and agentic identity providers such as Defakto (whose
[agent identity work](https://datatracker.ietf.org/doc/html/draft-klrc-aiagent-auth)
covers workload attestation). Whether and how a workload is attested before a
grant is signed is the issuer's choice; it is not part of WAG. oauth-wag verifies
grants from any registered issuer, and can also sign them if you run your own
issuer.

## Compatibility

- The libraries follow what Anthropic's implementation actually sends (typed
  `oauth-wag+jwt` grants, a one-element `aud` array, 45-second grants in Managed
  Agents); every shape is in the test vectors.
- Claude Tag's grants differ (one shared issuer, 10-minute grants, no promised
  `typ`), so they are accepted through an explicit, opt-in compatibility profile.
- If the specification changes, the vectors in `spec/` change first and every
  library follows them.

## License

[Apache License 2.0](LICENSE).
