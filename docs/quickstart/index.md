# Quick starts

Pick your language. Every library has the same concepts, configuration
fields and error codes, so the guides apply to all of them.

- [Python](python.md): `pip install oauth-wag`, with Starlette, MCP SDK and FastMCP helpers.
- [TypeScript / JavaScript](typescript.md): `npm install oauth-wag`, zero dependencies, Node, Deno, Bun and edge runtimes.
- [Rust](rust.md): `cargo add oauth-wag`.
- [Go](go.md): `github.com/cB-Sigma/oauth-wag/go`.

The minimum you need for any of them:

1. **Your issuer identifier**: the `issuer` in your RFC 8414 metadata, e.g.
   `https://auth.example.com`. Grants must name it in `aud`.
2. **The platforms you trust**: for each, its issuer and where its keys are
   (discovery, `jwks_uri`, or an inline JWK Set).
3. **A policy per platform**: which agents (subject prefix, exact subjects, or
   claims) get which scopes and resources.
4. **A replay store** shared by every process that verifies grants (Redis), or
   the in-memory store if there is only one process.
