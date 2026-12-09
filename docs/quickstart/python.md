# Python

```bash
pip install oauth-wag              # core: depends only on cryptography
pip install "oauth-wag[redis]"     # Redis replay store
pip install "oauth-wag[starlette]" # token endpoint + metadata routes
pip install "oauth-wag[mcp]"       # MCP Python SDK helpers
pip install "oauth-wag[fastmcp]"   # FastMCP auth provider
```

Python 3.10 or later.

## Verify grants at your token endpoint

```python
import redis
from oauth_wag import Policy, RedisReplayStore, Registration, Verifier, WagError

verifier = Verifier(
    issuer="https://auth.example.com",
    require_resource=True,
    replay_store=RedisReplayStore(redis.Redis()),
    registrations=[
        Registration(
            id="acme-agents",
            issuer="https://agents.acme.example",
            discovery="openid",
            policy=Policy(
                subject_prefix="agent/",
                scopes=["tickets:read", "comments:write"],
                default_scope="tickets:read",
                resources=["https://mcp.example.com/mcp"],
            ),
        ),
    ],
)

def token_endpoint(form):
    try:
        grant = verifier.verify(form["assertion"], resource=form.get("resource"), scope=form.get("scope"))
    except WagError as e:
        return e.status_code, e.to_oauth()
    token = mint_access_token(subject=grant.agent, scope=grant.scope, audience=grant.resource)
    return 200, {"access_token": token, "token_type": "Bearer", "expires_in": 300, "scope": grant.scope}
```

`await verifier.averify(...)` is the non-blocking variant (key fetches run in a
thread, Redis via `AsyncRedisReplayStore`).

`oauth_wag.parse_token_request(form)` checks `grant_type` and the parameters, and
`oauth_wag.error_response(err)` builds the status, headers and body of an error.

## Starlette

```python
from starlette.applications import Starlette
from oauth_wag.starlette import token_route, authorization_server_metadata_route

app = Starlette(routes=[
    token_route(verifier, issue=lambda grant: {...}),   # POST /token
    authorization_server_metadata_route("https://auth.example.com", "https://auth.example.com/token"),
])
```

## Load the configuration from JSON

```python
Verifier.from_config(
    {"issuer": "https://auth.example.com", "require_resource": True},
    [{"id": "acme", "issuer": "https://agents.acme.example", "discovery": "openid",
      "policy": {"subject_prefix": "agent/", "scopes": ["tickets:read"]}}],
)
```

This is the same shape the [test vectors](../vectors.md) use.

Next: [accept Claude agents](../guides/anthropic.md), [MCP servers](../guides/mcp.md),
[issuing grants](../guides/issuing.md).
