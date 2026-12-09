# oauth-wag for Python

Verify and sign **Workload Authorization Grants (WAG)**: the OAuth jwt-bearer
profile that gives each AI agent its own short-lived identity at your
authorization server, without registering each agent.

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

```
pip install oauth-wag              # core: depends only on cryptography
pip install "oauth-wag[redis]"     # Redis replay store
pip install "oauth-wag[starlette]" # token endpoint + metadata routes
pip install "oauth-wag[mcp]"       # MCP Python SDK helpers
pip install "oauth-wag[fastmcp]"   # FastMCP auth provider
```

Python 3.10+. The behaviour is defined in
[docs/design.md](https://github.com/cB-Sigma/oauth-wag/blob/main/docs/design.md)
and checked by the shared [test vectors](https://github.com/cB-Sigma/oauth-wag/tree/main/spec),
which every oauth-wag language passes.

## Accept grants (authorization server)

```python
from oauth_wag import Verifier, Registration, Policy, RedisReplayStore, WagError

verifier = Verifier(
    issuer="https://auth.example.com",           # your AS issuer: the only accepted aud
    require_resource=True,
    replay_store=RedisReplayStore(redis_client),  # in-memory by default (single process only)
    registrations=[
        Registration(
            id="acme-agents",
            issuer="https://agents.acme.example",  # the Workload Identity Provider
            discovery="openid",                    # or jwks_uri=..., or jwks={...}
            policy=Policy(
                subject_prefix="agent/",           # never issuer-only
                scopes=["tickets:read", "comments:write"],
                default_scope="tickets:read",
                resources=["https://mcp.example.com/mcp"],
            ),
        ),
    ],
)

# in your token endpoint, for grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
try:
    grant = verifier.verify(form["assertion"], resource=form.get("resource"), scope=form.get("scope"))
    # or: grant = await verifier.averify(...)
except WagError as e:
    return e.status_code, e.to_oauth()     # {"error": "invalid_grant", "error_description": "..."}

grant.agent      # AgentKey(issuer, tenant, subject): key agent records on this, never on subject alone
grant.scope      # scope to grant, already checked against the policy
grant.claims     # every claim, e.g. workspace, agent_id (nickname is display-only)
```

Every refusal carries a stable `reason` (`expired`, `replay`, `issuer_unknown`,
...), the OAuth `error`, and the `actor` who has to fix it (platform,
administrator, or server). Unsafe configuration (no policy, issuer-only policy,
`none`/HMAC algorithms, ambiguous registrations) raises `ConfigError` at
construction.

### Claude Managed Agents

Each customer has their own issuer; register it with discovery:

```python
Registration(
    id="customer-42",
    issuer="https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv",
    discovery="openid",
    aud_tenants=["acme-prod"],          # only if you use aud_tenant
    policy=Policy(
        subject_prefix="wimse://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv/agent/",
        claims={"workspace": ["wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ"]},
        scopes=["tickets:read"],
    ),
)
```

### Claude Tag (compatibility profile, opt-in)

```python
Registration.claude_tag("org_01Hx7rQkPzT9sN3mVbJw2eYd",
                        Policy(scopes=["tickets:read"], default_scope="tickets:read"))
```

Pins the org on the shared issuer `https://identity.anthropic.com/agents`,
restricts `sub` to that org, allows 10-minute grants and Claude Tag's `typ`.

## Issue grants (Workload Identity Provider)

```python
from oauth_wag import SigningKey, sign

key = SigningKey.from_jwk(private_jwk)     # or SigningKey.generate("ES256", kid="2026-12")
publish(key.public_jwk())                  # in your JWK Set
assertion = sign(key, issuer="https://agents.acme.example", subject="agent/7f3d9as3",
                 audience="https://auth.example.com", ttl=60, scope="tickets:read")
```

## Metadata

```python
from oauth_wag import authorization_server_metadata, protected_resource_metadata

authorization_server_metadata("https://auth.example.com", "https://auth.example.com/token", base=existing)
# adds jwt-bearer to grant_types_supported and urn:ietf:params:oauth:grant-profile:wag
protected_resource_metadata("https://mcp.example.com/mcp", ["https://auth.example.com"])
```

## MCP servers

An MCP server can be its own authorization server for workloads: agents trade a
grant for a short-lived access token bound to the MCP endpoint.

FastMCP:

```python
from fastmcp import FastMCP
from oauth_wag import Verifier, SigningKey
from oauth_wag.access_tokens import AccessTokenIssuer
from oauth_wag.fastmcp import WagAuthProvider

base = "https://mcp.example.com"
verifier = Verifier(issuer=base, require_resource=True, registrations=[...])
auth = WagAuthProvider(verifier=verifier, tokens=AccessTokenIssuer(base, SigningKey.generate()), base_url=base)
mcp = FastMCP("tickets", auth=auth)   # serves /token, metadata and /jwks.json; verifies tokens on /mcp
```

MCP Python SDK: use `oauth_wag.mcp.WagTokenVerifier(tokens, resource)` as the
server's `token_verifier` and mount `oauth_wag.mcp.wag_auth_routes(...)`.
Plain Starlette apps can use `oauth_wag.starlette.token_route(...)` with their
own access-token minting.

## License

Apache-2.0.
