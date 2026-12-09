// ID-JAG behaviour the vectors cannot express: check/consume, consume's time re-check, shared
// replay store with WAG, configuration order, immutability, linear-time scope handling.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ConfigError, MemoryReplayStore, SignError, SigningKey, Verifier, WagError, replayKey, sign } from "../dist/index.js";
import { IdJagVerifier, dispatch, idjagReplayKey, signIdJag } from "../dist/idjag.js";

const AS = "https://as.example.com";
const IDP = "https://idp.example.com";
const MCP = "https://mcp.example.com/mcp";
const CLIENT = "https://client.example.com/client.json";
const NOW = 1785271700;

async function setup(over = {}, verifierOver = {}) {
  const key = await SigningKey.generate("ES256", "k1");
  const store = verifierOver.replayStore ?? new MemoryReplayStore();
  const v = new IdJagVerifier({
    issuer: AS,
    resources: [MCP],
    registrations: [{ id: "corp", issuer: IDP, jwks: { keys: [key.publicJwk()] }, policy: {}, ...over }],
    replayStore: store,
    ...verifierOver,
  });
  const tok = (o = {}) => signIdJag(key, { issuer: IDP, subject: "u1", audience: AS, client_id: CLIENT, now: NOW, ...o });
  return { key, v, tok, store };
}

const rejectsWith = (p, reason, error) =>
  assert.rejects(p, (e) => e instanceof WagError && e.reason === reason && (error === undefined || e.error === error));

test("check does not spend the jti; consume does; verify does both", async () => {
  const { v, tok } = await setup();
  const t = await tok({ scope: "a b", resource: MCP });
  const g = await v.check(t, { clientId: CLIENT, now: NOW });
  assert.deepEqual(g.user, { issuer: IDP, tenant: null, subject: "u1" });
  assert.deepEqual(g.resources, [MCP]);
  assert.deepEqual(g.scopes, ["a", "b"]);
  assert.equal(g.email, undefined);
  assert.ok(!("emailVerified" in g));
  await v.check(t, { clientId: CLIENT, now: NOW }); // still unspent
  await v.consume(g, { now: NOW });
  await rejectsWith(v.consume(g, { now: NOW }), "replay", "invalid_grant");
  await rejectsWith(v.verify(t, { clientId: CLIENT, now: NOW }), "replay");
});

test("consume uses the key fixed at check and refuses foreign grants", async () => {
  const { v, tok } = await setup();
  const g = await v.check(await tok(), { clientId: CLIENT, now: NOW });
  await v.consume(g, { now: NOW });
  g.user = { issuer: IDP, tenant: null, subject: "someone-else" };
  g.jti = "other-jti";
  g.exp += 3600;
  await rejectsWith(v.consume(g, { now: NOW }), "replay");
  const { v: other, tok: otherTok } = await setup();
  const foreign = await other.check(await otherTok(), { clientId: CLIENT, now: NOW });
  await assert.rejects(v.consume(foreign, { now: NOW }), TypeError);
  await assert.rejects(v.consume({ ...foreign }, { now: NOW }), TypeError);
  await other.consume(foreign, { now: NOW }); // still unspent
});

test("consume re-checks the time first", async () => {
  const { v, tok, store } = await setup();
  const g = await v.check(await tok({ ttl: 60 }), { clientId: CLIENT, now: NOW });
  await rejectsWith(v.consume(g, { now: NOW + 60 + 30 }), "expired");
  assert.equal(store.size, 0);
  await v.consume(g, { now: NOW + 60 + 29 });
});

test("consume re-checks expiry even with singleUse: false", async () => {
  const store = { insertIfAbsent: async () => { throw new Error("must not be called"); } };
  const { v, tok } = await setup({}, { singleUse: false, replayStore: store });
  const g = await v.check(await tok({ ttl: 60 }), { clientId: CLIENT, now: NOW });
  await rejectsWith(v.consume(g, { now: NOW + 60 + 30 }), "expired");
  await v.consume(g, { now: NOW + 60 + 29 });
});

test("singleUse: false never touches the store", async () => {
  const store = { insertIfAbsent: async () => { throw new Error("must not be called"); } };
  const { v, tok } = await setup({}, { singleUse: false, replayStore: store });
  const t = await tok();
  await v.verify(t, { clientId: CLIENT, now: NOW });
  await v.verify(t, { clientId: CLIENT, now: NOW });
});

test("errors carry the ID-JAG mapping", async () => {
  const { v, tok } = await setup({ policy: { scopes: ["x"] } });
  await assert.rejects(v.verify(await tok(), { clientId: null, now: NOW }), (e) => {
    assert.equal(e.reason, "client_auth_required");
    assert.equal(e.error, "invalid_client");
    assert.equal(e.actor, "client");
    assert.equal(e.statusCode, 400);
    return true;
  });
  await rejectsWith(v.verify(await tok({ scope: "a" }), { clientId: CLIENT, now: NOW }), "scope_not_allowed", "access_denied");
  await rejectsWith(v.verify(await tok({ scope: "x" }), { clientId: CLIENT, scope: "y", now: NOW }), "scope_not_allowed", "invalid_scope");
  await rejectsWith(v.verify(await tok(), { clientId: "other", now: NOW }), "client_mismatch", "invalid_grant");
});

test("one replay store serves WAG and ID-JAG (same key function)", async () => {
  const { v, tok, store } = await setup();
  const g = await v.check(await tok({ jti: "shared" }), { clientId: CLIENT, now: NOW });
  assert.equal(await idjagReplayKey(g), await replayKey(IDP, null, null, "shared"));
  const wagKey = await SigningKey.generate("ES256", "w1");
  const wag = new Verifier({
    issuer: AS,
    replayStore: store,
    registrations: [{ id: "w", issuer: IDP, jwks: { keys: [wagKey.publicJwk()] }, policy: { subject_prefix: "u" } }],
  });
  await v.consume(g, { now: NOW });
  const w = await sign(wagKey, { issuer: IDP, subject: "u1", audience: AS, jti: "shared", now: NOW });
  await rejectsWith(wag.verify(w, { now: NOW }), "replay");
});

test("a sign/dispatch round trip", async () => {
  const { key, tok } = await setup();
  assert.equal(dispatch(await tok()), "idjag");
  assert.equal(dispatch(await sign(key, { issuer: IDP, subject: "u", audience: AS })), "wag");
  assert.equal(dispatch("not-a-jwt"), "none");
  await assert.rejects(signIdJag(key, { issuer: IDP, subject: "u", audience: AS, client_id: CLIENT, claims: { resource: "x" } }), SignError);
  await assert.rejects(signIdJag(key, { issuer: IDP, subject: "u", audience: AS, client_id: CLIENT, resource: ["a", "a"] }), SignError);
});

test("configuration: verifier settings before registrations, then registrations in order", () => {
  const reg = { id: "r", issuer: IDP, jwks_uri: "https://idp.example.com/jwks", policy: {} };
  const cases = [
    [{ issuer: "http://as.example.com", resources: [MCP] }, [reg], "issuer_invalid"],
    [{ issuer: AS, resources: [] }, [{ id: "r" }], "verifier_invalid"],
    [{ issuer: AS, resources: [MCP], single_use: "yes" }, [reg], "verifier_invalid"],
    [{ issuer: AS, resources: [MCP], surprise: 1 }, [reg], "verifier_invalid"],
    [{ issuer: AS, resources: [MCP] }, [{ ...reg, multi_tenant: true }], "tenant_required"],
    [{ issuer: AS, resources: [MCP] }, [{ ...reg, policy: undefined }], "policy_missing"],
    [{ issuer: AS, resources: [MCP] }, [{ ...reg, trust_email: "yes" }], "policy_invalid"],
    [{ issuer: AS, resources: [MCP] }, [{ ...reg, policy: { claims: { email_verified: ["true"] } } }], "policy_invalid"],
    [{ issuer: AS, resources: [MCP] }, [{ ...reg, policy: { clients: [] } }], "policy_invalid"],
    [{ issuer: AS, resources: [MCP] }, [reg, { ...reg, id: "r2" }], "issuer_ambiguous"],
  ];
  for (const [vc, regs, code] of cases) {
    assert.throws(() => IdJagVerifier.fromConfig(vc, regs), (e) => e instanceof ConfigError && e.code === code, `${code}: ${JSON.stringify([vc, regs])}`);
  }
  assert.throws(() => new IdJagVerifier({ issuer: AS, resources: [MCP], registrations: [], replayStore: {} }), (e) => e.code === "verifier_invalid");
});

test("the verifier and its configuration are immutable", async () => {
  const { v } = await setup();
  assert.ok(Object.isFrozen(v));
  assert.ok(Object.isFrozen(v.resources));
  assert.throws(() => { v.issuer = "https://evil.example"; });
});

test("huge scope parameters are handled in linear time", async () => {
  const { v, tok } = await setup();
  const scope = Array.from({ length: 50000 }, (_, i) => `s${i}`).join(" "); // ~340 KB
  const t = await tok({ scope: "s1" }); // the grant itself is bounded by the 16 KiB token limit
  const start = Date.now();
  const g = await v.check(t, { clientId: CLIENT, scope, now: NOW }).catch((e) => e);
  assert.ok(g instanceof WagError && g.reason === "scope_not_allowed");
  assert.ok(Date.now() - start < 1000, `took ${Date.now() - start} ms`);
  const wagKey = await SigningKey.generate("ES256", "w1");
  const wag = new Verifier({ issuer: AS, registrations: [{ id: "w", issuer: IDP, jwks: { keys: [wagKey.publicJwk()] }, policy: { subject_prefix: "u", scopes: scope.split(" ") } }] });
  const s2 = Date.now();
  await wag.verify(await sign(wagKey, { issuer: IDP, subject: "u1", audience: AS, now: NOW }), { scope: scope + " " + scope, now: NOW });
  assert.ok(Date.now() - s2 < 2000, `WAG took ${Date.now() - s2} ms`);
});

test("tenants: multi-tenant pin, single-tenant refuses a tenant claim", async () => {
  const { v, tok } = await setup({ multi_tenant: true, tenant: "t1" });
  const g = await v.verify(await tok({ tenant: "t1" }), { clientId: CLIENT, now: NOW });
  assert.equal(g.user.tenant, "t1");
  assert.equal(await idjagReplayKey(g), await replayKey(IDP, "tenant", "t1", g.jti));
  await rejectsWith(v.verify(await tok({ tenant: "t2" }), { clientId: CLIENT, now: NOW }), "tenant_unknown");
  const single = await setup();
  await rejectsWith(single.v.verify(await single.tok({ tenant: "t1" }), { clientId: CLIENT, now: NOW }), "tenant_unknown");
});

test("allow_loopback (development) still refuses non-loopback http, at config and fetch time", async () => {
  const { loopbackFetcher } = await import("../dist/idjag.js");
  for (const url of ["http://idp.example.com/jwks", "http://127.0.0.1.nip.io/jwks", "http://10.0.0.1/jwks"]) {
    await assert.rejects(loopbackFetcher(url), /loopback/);
  }
  const reg = { id: "corp", issuer: IDP, jwks_uri: "http://idp.example.com/jwks", policy: {} };
  assert.throws(
    () => IdJagVerifier.fromConfig({ issuer: AS, resources: [MCP], allow_loopback: true }, [reg]),
    (e) => e instanceof ConfigError && e.code === "keys_missing",
  );
  assert.throws(
    () => new IdJagVerifier({ issuer: AS, resources: [MCP], registrations: [], allowLoopback: "yes" }),
    (e) => e instanceof ConfigError && e.code === "verifier_invalid",
  );
  // a discovery document naming a public http jwks_uri: keys_unavailable, never fetched
  const key = await SigningKey.generate("ES256", "k1");
  const fetched = [];
  const fetcher = async (url) => {
    fetched.push(url);
    return { status: 200, body: JSON.stringify({ issuer: IDP, jwks_uri: "http://idp.example.com/jwks" }) };
  };
  const v = IdJagVerifier.fromConfig(
    { issuer: AS, resources: [MCP], allow_loopback: true },
    [{ id: "corp", issuer: IDP, discovery: "oauth", policy: {} }],
    { fetcher },
  );
  const t = await signIdJag(key, { issuer: IDP, subject: "u1", audience: AS, client_id: CLIENT, now: NOW });
  await rejectsWith(v.check(t, { clientId: CLIENT, now: NOW }), "keys_unavailable");
  assert.deepEqual(fetched, [`${IDP}/.well-known/oauth-authorization-server`]);
});
