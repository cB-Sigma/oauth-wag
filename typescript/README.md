# oauth-wag for TypeScript / JavaScript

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

* Zero dependencies; WebCrypto only. Runs on Node 20+, Deno, Bun and edge
  runtimes (Cloudflare Workers, Vercel Edge).
* The same behaviour as the Python, Rust and Go libraries: all of them pass the
  shared [test vectors](https://github.com/cB-Sigma/oauth-wag/tree/main/spec).
  Rules: [docs/design.md](https://github.com/cB-Sigma/oauth-wag/blob/main/docs/design.md).

```
npm install oauth-wag
```

## Accept grants (authorization server)

```ts
import { Verifier, RedisReplayStore, WagError, tokenHandler } from "oauth-wag";

const verifier = new Verifier({
  issuer: "https://auth.example.com",        // your AS issuer: the only accepted aud
  requireResource: true,
  replayStore: new RedisReplayStore(redis),  // node-redis; in-memory by default (single process only)
  registrations: [
    {
      id: "acme-agents",
      issuer: "https://agents.acme.example", // the Workload Identity Provider
      discovery: "openid",                   // or jwks_uri: "...", or jwks: { keys: [...] }
      policy: {
        subject_prefix: "agent/",            // never issuer-only
        scopes: ["tickets:read", "comments:write"],
        default_scope: "tickets:read",
        resources: ["https://mcp.example.com/mcp"],
      },
    },
  ],
});

try {
  const grant = await verifier.verify(assertion, { resource, scope });
  grant.agent;   // { issuer, tenant, subject }: key agent records on this, never on subject alone
  grant.scope;   // already checked against the policy
} catch (e) {
  if (e instanceof WagError) return Response.json(e.toOAuth(), { status: e.statusCode });
  throw e;
}
```

Or let the library run the endpoint (Fetch API: Hono, Next.js route handlers,
Deno.serve, Bun.serve, Workers):

```ts
const handler = tokenHandler(verifier, async (grant) => ({
  access_token: await mintAccessToken(grant),
  token_type: "Bearer",
  expires_in: 300,
  scope: grant.scope,
}), { resources: ["https://mcp.example.com/mcp"] });

export const POST = handler; // (request: Request) => Promise<Response>
```

Every refusal is a `WagError` with a stable `reason` (`expired`, `replay`,
`issuer_unknown`, ...), the OAuth `error`, and the `actor` who has to fix it.
Unsafe configuration throws `ConfigError` from the constructor.

### Claude Managed Agents and Claude Tag

```ts
import { claudeTag } from "oauth-wag";

// Managed Agents: one registration per customer issuer
{ id: "customer-42", issuer: "https://identity.anthropic.com/issuers/iss_abc...", discovery: "openid",
  policy: { subject_prefix: "wimse://identity.anthropic.com/issuers/iss_abc.../agent/", scopes: ["tickets:read"] } }

// Claude Tag: opt-in compatibility profile pinned to one org
claudeTag("org_01Hx7rQkPzT9sN3mVbJw2eYd", { scopes: ["tickets:read"], default_scope: "tickets:read" })
```

## Issue grants (Workload Identity Provider)

```ts
import { SigningKey, sign } from "oauth-wag";

const key = await SigningKey.fromJwk(privateJwk); // or SigningKey.generate("ES256", "2026-12")
publish(key.publicJwk());
const assertion = await sign(key, {
  issuer: "https://agents.acme.example",
  subject: "agent/7f3d9as3",
  audience: "https://auth.example.com",
  ttl: 60,
  scope: "tickets:read",
});
```

## Metadata

```ts
import { authorizationServerMetadata, protectedResourceMetadata } from "oauth-wag";

authorizationServerMetadata("https://auth.example.com", "https://auth.example.com/token", existing);
protectedResourceMetadata("https://mcp.example.com/mcp", ["https://auth.example.com"]);
```

## License

Apache-2.0.
