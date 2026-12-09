# Accept Claude agents (Anthropic)

Anthropic sends Workload Authorization Grants from two products. Both use
ES256 and send the grant with no client authentication.

## Claude Managed Agents

Each customer gets their **own issuer**,
`https://identity.anthropic.com/issuers/iss_...`. Get it from the customer
over a channel you trust and register it once per customer account.

| Grant detail | Value |
|---|---|
| `typ` | `oauth-wag+jwt` |
| `aud` | one-element array with your issuer identifier |
| lifetime | 45 seconds (`exp - iat`) |
| `sub` | `wimse://identity.anthropic.com/issuers/<iss id>/agent/<agent_id>` |
| other claims | `tenant`, `workspace`, `agent_id`, `nickname`, `platform`, `scope`, optional `aud_tenant` |

=== "Python"

    ```python
    Registration(
        id="customer-42",
        issuer="https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv",
        discovery="openid",
        aud_tenants=["acme-prod"],        # only if your customers set aud_tenant
        policy=Policy(
            subject_prefix="wimse://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv/agent/",
            claims={"workspace": ["wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ"]},
            scopes=["tickets:read"],
            resources=["https://mcp.example.com/mcp"],
        ),
    )
    ```

=== "TypeScript"

    ```ts
    {
      id: "customer-42",
      issuer: "https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv",
      discovery: "openid",
      aud_tenants: ["acme-prod"],
      policy: {
        subject_prefix: "wimse://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv/agent/",
        claims: { workspace: ["wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ"] },
        scopes: ["tickets:read"],
      },
    }
    ```

Checklist from Anthropic's acceptor contract, and where oauth-wag covers it:

| Anthropic says | oauth-wag |
|---|---|
| `iss` exactly matches a stored customer issuer | registration match |
| Discovery `issuer` must equal the URL; keys from `jwks_uri`; refetch on unknown `kid` | key sources, rate-limited refetch |
| `alg` equals the key's alg (ES256); never none/HMAC | algorithm allow-list, key fit |
| `typ` is `oauth-wag+jwt` | step 2 |
| `aud` is your issuer, string or the only array item | step 12 |
| now between `nbf` and `exp`, small skew on `iat` | step 13 (30 s skew) |
| `aud_tenant` required when you use it | `aud_tenants` |
| identify agents by (iss, sub); never authorize on `nickname` | `grant.agent`; `nickname` refused in policies |
| reject a repeated `jti` | replay store |
| always return `expires_in`; no refresh tokens | your token response |

## Claude Tag (compatibility profile, opt-in)

Claude Tag uses **one shared issuer**, `https://identity.anthropic.com/agents`,
for every Claude organization, 10-minute grants, and does not promise the
`oauth-wag+jwt` type. Because the issuer alone proves only "Anthropic signed
this", the profile pins your organization and restricts `sub` to it.

=== "Python"

    ```python
    Registration.claude_tag("org_01Hx7rQkPzT9sN3mVbJw2eYd",
                            Policy(scopes=["tickets:read"], default_scope="tickets:read"))
    ```

=== "TypeScript"

    ```ts
    claudeTag("org_01Hx7rQkPzT9sN3mVbJw2eYd", { scopes: ["tickets:read"], default_scope: "tickets:read" })
    ```

The profile sets: issuer `https://identity.anthropic.com/agents`, keys from
`https://identity.anthropic.com/agents/jwks.json`, ES256 only, the `tenant`
claim pinned to your org, `sub` under
`wimse://identity.anthropic.com/org/<org>/agent/`, at most 600 s lifetime, and
`typ` `JWT` or absent also accepted. Add `subjects=[...]` to pin individual
agents.

Claude Tag only caches your access token if `expires_in` is between 300 and
86400 seconds, and reads only the `error` code of a refusal.
