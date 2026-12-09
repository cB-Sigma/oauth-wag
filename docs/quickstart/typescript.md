# TypeScript / JavaScript

```bash
npm install oauth-wag
```

Zero dependencies, WebCrypto only: Node 20+, Deno, Bun, Cloudflare Workers,
Vercel Edge.

## Verify grants

```ts
import { Verifier, RedisReplayStore, WagError } from "oauth-wag";

const verifier = new Verifier({
  issuer: "https://auth.example.com",
  requireResource: true,
  replayStore: new RedisReplayStore(redisClient),          // node-redis; pass "ioredis" as 2nd arg for ioredis
  registrations: [{
    id: "acme-agents",
    issuer: "https://agents.acme.example",
    discovery: "openid",
    policy: { subject_prefix: "agent/", scopes: ["tickets:read"], default_scope: "tickets:read" },
  }],
});

try {
  const grant = await verifier.verify(assertion, { resource, scope });
  // grant.agent = { issuer, tenant, subject }, grant.scope, grant.claims
} catch (e) {
  if (e instanceof WagError) return Response.json(e.toOAuth(), { status: e.statusCode });
  throw e;
}
```

## A whole token endpoint (Fetch API)

```ts
import { tokenHandler } from "oauth-wag";

export const POST = tokenHandler(verifier, async (grant) => ({
  access_token: await mintAccessToken(grant),
  token_type: "Bearer",
  expires_in: 300,
  scope: grant.scope,
}), { resources: ["https://mcp.example.com/mcp"] });
```

Works as a Next.js route handler, a Hono handler (`c => handler(c.req.raw)`),
`Deno.serve`, `Bun.serve` or a Workers `fetch`.

## Metadata

```ts
import { authorizationServerMetadata, protectedResourceMetadata } from "oauth-wag";
```
