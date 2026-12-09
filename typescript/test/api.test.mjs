import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ConfigError,
  MemoryReplayStore,
  RedisReplayStore,
  SigningKey,
  Verifier,
  WagError,
  claudeTag,
  sign,
  tokenHandler,
} from "../dist/index.js";

const AS = "https://as.example.com";
const WIP = "https://wip.example.com";
const GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";

async function setup(extra = {}) {
  const key = await SigningKey.generate("ES256", "k1");
  const v = new Verifier({
    issuer: AS,
    registrations: [{ id: "acme", issuer: WIP, jwks: { keys: [key.publicJwk()] },
      policy: { subject_prefix: "agent/", scopes: ["read"], default_scope: "read", resources: ["https://mcp.example.com/mcp"] } }],
    ...extra,
  });
  return { key, v };
}

test("round trip, replay, error shape", async () => {
  const { key, v } = await setup();
  const t = await sign(key, { issuer: WIP, subject: "agent/1", audience: AS, nickname: "Helper" });
  const g = await v.verify(t);
  assert.deepEqual(g.agent, { issuer: WIP, tenant: null, subject: "agent/1" });
  assert.equal(g.scope, "read");
  assert.equal(g.nickname, "Helper");
  await assert.rejects(v.verify(t), (e) => e instanceof WagError && e.reason === "replay" && e.statusCode === 400);
});

for (const alg of ["ES256", "ES384", "EdDSA", "RS256", "PS256"]) {
  test(`algorithm ${alg} round trips`, async () => {
    const k = await SigningKey.generate(alg);
    const v = new Verifier({ issuer: AS, registrations: [{ id: "r", issuer: WIP, jwks: { keys: [k.publicJwk()] },
      algorithms: [alg], policy: { subjects: ["a"] } }] });
    assert.equal((await v.verify(await sign(k, { issuer: WIP, subject: "a", audience: [AS] }))).agent.subject, "a");
  });
}

test("policy types are strict", async () => {
  const key = await SigningKey.generate();
  for (const policy of [{ subjects: "agent/alice" }, { claims: { role: "admin" } }, { subject_prefix: "a", claims: { nickname: ["x"] } }, { subjects: [] }]) {
    assert.throws(
      () => new Verifier({ issuer: AS, registrations: [{ id: "r", issuer: WIP, jwks: { keys: [key.publicJwk()] }, policy }] }),
      (e) => e instanceof ConfigError && e.code === "policy_invalid",
    );
  }
});

test("claudeTag helper", () => {
  const v = new Verifier({ issuer: AS, registrations: [claudeTag("org_1", { scopes: ["x"], default_scope: "x" })] });
  assert.ok(v);
});

test("token handler", async () => {
  const { key, v } = await setup({ requireResource: true });
  const handler = tokenHandler(v, (g) => ({ access_token: `at-${g.agent.subject}`, token_type: "Bearer", expires_in: 300, scope: g.scope }),
    { resources: ["https://mcp.example.com/mcp"] });
  const post = (fields, ctype = "application/x-www-form-urlencoded") =>
    handler(new Request(`${AS}/token`, { method: "POST", headers: { "content-type": ctype }, body: new URLSearchParams(fields) }));
  const t = await sign(key, { issuer: WIP, subject: "agent/7", audience: AS });
  const ok = await post({ grant_type: GRANT, assertion: t, resource: "https://mcp.example.com/mcp" });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("cache-control"), "no-store");
  assert.deepEqual(await ok.json(), { access_token: "at-agent/7", token_type: "Bearer", expires_in: 300, scope: "read" });
  const again = await post({ grant_type: GRANT, assertion: t, resource: "https://mcp.example.com/mcp" });
  assert.equal((await again.json()).error, "invalid_grant");
  const other = await post({ grant_type: GRANT, assertion: await sign(key, { issuer: WIP, subject: "agent/7", audience: AS }), resource: "https://payroll.example/api" });
  assert.equal((await other.json()).error, "invalid_target");
  assert.equal((await (await post({ grant_type: "password" })).json()).error, "unsupported_grant_type");
  assert.equal((await post({ grant_type: GRANT, assertion: "x" }, "application/json")).status, 400);
  const boom = tokenHandler(v, () => { throw new Error("db down"); });
  const r = await boom(new Request(`${AS}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: GRANT, assertion: await sign(key, { issuer: WIP, subject: "agent/8", audience: AS }), resource: "https://mcp.example.com/mcp" }) }));
  assert.equal(r.status, 500);
});

test("keys_unavailable is 503 with Retry-After", async () => {
  const key = await SigningKey.generate();
  const v = new Verifier({ issuer: AS, registrations: [{ id: "r", issuer: WIP, jwks_uri: `${WIP}/jwks`, policy: { subject_prefix: "a" } }],
    fetcher: async () => { throw new Error("down"); } });
  const h = tokenHandler(v, () => ({}));
  const r = await h(new Request(`${AS}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: GRANT, assertion: await sign(key, { issuer: WIP, subject: "a1", audience: AS }) }) }));
  assert.equal(r.status, 503);
  assert.equal(r.headers.get("retry-after"), "5");
});

test("memory store expiry and bound", async () => {
  let now = 0;
  const s = new MemoryReplayStore(2, () => now);
  assert.equal(await s.insertIfAbsent("a", 10), true);
  assert.equal(await s.insertIfAbsent("a", 10), false);
  assert.equal(await s.insertIfAbsent("b", 10), true);
  await assert.rejects(s.insertIfAbsent("c", 10));
  now = 11;
  assert.equal(await s.insertIfAbsent("a", 10), true);
});

test("redis store calls SET NX EX", async () => {
  const calls = [];
  const nodeRedis = { set: async (...a) => { calls.push(a); return calls.length === 1 ? "OK" : null; } };
  const s = new RedisReplayStore(nodeRedis);
  assert.equal(await s.insertIfAbsent("k", 2.2), true);
  assert.equal(await s.insertIfAbsent("k", 2), false);
  assert.deepEqual(calls[0], ["k", "1", { NX: true, EX: 2 }]);
  const io = []; const ioredis = { set: async (...a) => { io.push(a); return "OK"; } };
  await new RedisReplayStore(ioredis, "ioredis").insertIfAbsent("k", 5);
  assert.deepEqual(io[0], ["k", "1", "EX", 5, "NX"]);
});
