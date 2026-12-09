# oauth-wag

**Verify and sign Workload Authorization Grants (WAG)**, the OAuth profile
([draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant))
that AI-agent platforms use to give every agent its own short-lived identity at
your authorization server, without registering each agent.

A Workload Authorization Grant is an RFC 7523 JWT (`typ: oauth-wag+jwt`) that a
platform's Workload Identity Provider signs for one agent. The agent presents it
at your token endpoint with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`;
you check it against the platforms you trust, decide what that agent may do, and
issue a normal access token. Claude Managed Agents and Claude Tag send grants
like this, and the MCP `ext-auth` workload identity federation extension builds
on it.

| Language | Package | Install |
|---|---|---|
| Python | [`oauth-wag`](https://pypi.org/project/oauth-wag/) | `pip install oauth-wag` |
| TypeScript / JavaScript | [`oauth-wag`](https://www.npmjs.com/package/oauth-wag) | `npm install oauth-wag` |
| Rust | [`oauth-wag`](https://crates.io/crates/oauth-wag) | `cargo add oauth-wag` |
| Go | `github.com/cB-Sigma/oauth-wag/go` | planned |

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

## Same answer in every language

Every library runs the same [test vectors](vectors.md): more than 260
language-neutral cases (every scenario of the oktadev/wag-dev sandbox, the Claude
Managed Agents and Claude Tag shapes, malformed input, key rotation, replay, and
two-fault cases that pin the order of the checks). The rules are written down in
the [behaviour contract](design.md).

[Get started](quickstart/index.md){ .md-button .md-button--primary }
[Accept Claude agents](guides/anthropic.md){ .md-button }
