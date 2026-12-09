# Concepts

## The parties

| Party | Role |
|---|---|
| **Platform** | Runs agents (workloads), e.g. Claude Managed Agents or Claude Tag. |
| **Workload Identity Provider (WIdP)** | Part of the platform; signs Workload Authorization Grants. Identified by an issuer URL. |
| **Agent** | One workload, named by an opaque, never-reassigned `sub`. |
| **Authorization server (AS)** | Yours. Trusts some WIdPs, decides what each agent may do, issues access tokens. |
| **Resource server** | The API or MCP server the access token is for. |

## The flow

1. **Once per WIdP**: an administrator of your AS *registers* the WIdP: its
   issuer, where its keys are, and (for a shared issuer) which tenant claim
   value is yours. Nothing per agent.
2. **Per agent**: the platform creates agents freely; you hear nothing.
3. **Per access**: the agent gets a grant from its WIdP and posts it to your
   token endpoint:

   ```http
   POST /token
   Content-Type: application/x-www-form-urlencoded

   grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
   &assertion=eyJ0eXAiOiJvYXV0aC13YWcrand0Ii...
   &resource=https://mcp.example.com/mcp
   ```

   You verify the grant, apply your policy, and return an access token. No
   refresh token: the agent presents a fresh grant instead.

## The grant

```json
{ "typ": "oauth-wag+jwt", "alg": "ES256", "kid": "key-2026-10" }
.
{
  "iss": "https://acme.agents.platform.example",
  "sub": "agent/7f3d9as3",
  "aud": "https://as.saas.example",
  "iat": 1785271680, "exp": 1785271980,
  "jti": "7d0f5a2b-93c8-4f0e-9c33-1b6a0e6d5f10",
  "scope": "tickets:read comments:write",
  "nickname": "Database Migration helper"
}
```

- `typ` must be `oauth-wag+jwt`, so no other JWT from the same issuer (an ID
  token, say) can be used as a grant.
- `aud` is *your* issuer identifier.
- `sub` identifies the agent only within its issuer: key your records on
  **(issuer, tenant, sub)**, never `sub` alone. oauth-wag returns exactly that
  as `agent`.
- `nickname` is for display. It never authorizes anything.

## Policy, never issuer-only

Trusting an issuer means trusting every agent that platform tenant will ever
create. oauth-wag therefore refuses a registration whose policy says nothing
about *which* agents: you must restrict subjects (exact list or prefix) or
claims (for example a workspace). See the [behaviour contract](design.md#3-configuration-model).

## Errors say who acts

Every refusal carries the OAuth error (`invalid_grant`, `invalid_scope`,
`invalid_target`), a stable reason code, and the **actor** who has to fix it:
the *platform* (bad grant), your *administrator* (not trusted, not allowed), or
the *server* (keys or replay store temporarily unavailable; retry). See
[errors](guides/errors.md).
