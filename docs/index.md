# oauth-wag

**Verify and sign Workload Authorization Grants (WAG)**: the OAuth profile that
gives every AI agent its own short-lived identity at your authorization server,
without registering each agent.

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

A Workload Authorization Grant is an RFC 7523 JWT (`typ: oauth-wag+jwt`) that a
platform's Workload Identity Provider signs for one agent. The agent presents it
at your token endpoint with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`;
you check it against the platforms you trust, decide what that agent may do, and
issue a normal access token. The MCP `ext-auth` workload identity federation
extension builds on it.

| Language | Package | Install |
|---|---|---|
| Python | [`oauth-wag`](https://pypi.org/project/oauth-wag/) | `pip install oauth-wag` |
| TypeScript / JavaScript | [`oauth-wag`](https://www.npmjs.com/package/oauth-wag) | `npm install oauth-wag` |
| Rust | [`oauth-wag`](https://crates.io/crates/oauth-wag) | `cargo add oauth-wag` |
| Go | `github.com/cB-Sigma/oauth-wag/go` | `go get github.com/cB-Sigma/oauth-wag/go` |

## What you get

- **Verifier**: registrations for the platforms you trust (inline JWKS,
  `jwks_uri`, or OIDC / RFC 8414 discovery), strict JOSE parsing, an algorithm
  allow-list (ES256 by default; never `none` or HMAC), audience and lifetime
  checks, a policy per registration (never issuer-only), single-use `jti` with
  in-memory or Redis stores, and OAuth errors that say who has to act.
- **Signer** for Workload Identity Providers and tests.
- **Metadata helpers** for RFC 8414 authorization server metadata (advertising
  `urn:ietf:params:oauth:grant-profile:wag`) and RFC 9728 protected resource
  metadata.
- **Framework glue**: token endpoints for Starlette and the Fetch API, plus MCP
  SDK and FastMCP helpers.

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

## Same answer in every language

Every library runs the same [test vectors](vectors.md): more than 260
language-neutral cases (every scenario of the oktadev/wag-dev sandbox, the Claude
Managed Agents and Claude Tag shapes, malformed input, key rotation, replay, and
two-fault cases that pin the order of the checks). The rules are written down in
the [behaviour contract](design.md).

[Get started](quickstart/index.md){ .md-button .md-button--primary }
[Accept Claude agents](guides/anthropic.md){ .md-button }
