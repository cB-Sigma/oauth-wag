# MCP servers

The MCP `ext-auth` extension *Workload Identity Federation* lets an MCP client
running as a workload get an access token for an MCP server by presenting a
Workload Authorization Grant. Requirements for the authorization server:

- the token request **must** include `resource` (the MCP server's canonical URI),
  and the access token must be audience-restricted to it;
- RFC 8414 metadata **must** list `urn:ietf:params:oauth:grant-profile:wag` in
  `authorization_grant_profiles_supported` and the jwt-bearer grant in
  `grant_types_supported`.

oauth-wag's MCP helpers do both: the verifier must have `require_resource`, and
the token endpoint only mints tokens for the MCP server it protects.

## FastMCP (Python)

```python
from fastmcp import FastMCP
from oauth_wag import Policy, Registration, SigningKey, Verifier
from oauth_wag.access_tokens import AccessTokenIssuer
from oauth_wag.fastmcp import WagAuthProvider

base = "https://mcp.example.com"
verifier = Verifier(issuer=base, require_resource=True, registrations=[
    Registration(id="acme", issuer="https://agents.acme.example", discovery="openid",
                 policy=Policy(subject_prefix="agent/", scopes=["tickets:read"], default_scope="tickets:read")),
])
auth = WagAuthProvider(verifier=verifier, tokens=AccessTokenIssuer(base, SigningKey.generate()), base_url=base)
mcp = FastMCP("tickets", auth=auth)
```

The provider serves `POST /token`, `/.well-known/oauth-authorization-server`,
`/.well-known/oauth-protected-resource/mcp` and `/jwks.json`, and verifies the
access tokens it minted on every MCP request. Keep the signing key stable
across restarts (`SigningKey.from_jwk(...)`) if tokens must survive one.

## MCP Python SDK

```python
from oauth_wag.mcp import WagTokenVerifier, wag_auth_routes

token_verifier = WagTokenVerifier(tokens, resource="https://mcp.example.com/mcp")
routes = wag_auth_routes(verifier, tokens, "https://mcp.example.com/mcp")
```

Pass `token_verifier` to the server and mount `routes` at the origin root.

## An existing authorization server

If your MCP server already uses an authorization server, add WAG there: verify
grants at its token endpoint with oauth-wag and advertise the grant profile
with `authorization_server_metadata(...)`.
