// Regressions from the security review: replay-store flooding, hung key fetches, one-off client
// authentication without a shared replay store, `__proto__` claims, non-string request params.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ConfigError, MemoryReplayStore, SignError, SigningKey, Verifier, WagError, sign } from "../dist/index.js";
import { IdJagVerifier, signIdJag } from "../dist/idjag.js";
import { authenticateClient, cimdSettings, validateDocument } from "../dist/cimd.js";
import { encodeCompact } from "../dist/jose.js";
import { KeySource } from "../dist/keys.js";

const AS = "https://as.example.com";
const IDP = "https://idp.example.com";
const WIP = "https://wip.example.com";

test("MemoryReplayStore: expired entries are evicted from the front; full of live entries fails closed", async () => {
  let now = 1000;
  const s = new MemoryReplayStore(3, () => now);
  assert.equal(await s.insertIfAbsent("a", 10), true);
  assert.equal(await s.insertIfAbsent("b", 10), true);
  assert.equal(await s.insertIfAbsent("c", 10), true);
  assert.equal(await s.insertIfAbsent("a", 10), false);
  await assert.rejects(s.insertIfAbsent("d", 10), /full/);
  now = 1010; // a, b, c expire
  assert.equal(await s.insertIfAbsent("d", 10), true);
  assert.equal(await s.insertIfAbsent("a", 10), true); // expired key may be used again
  assert.equal(await s.insertIfAbsent("a", 10), false);
  assert.equal(s.size, 2);
});

test("MemoryReplayStore: an expired entry behind a longer-lived one is reclaimed when full", async () => {
  let now = 1000;
  const s = new MemoryReplayStore(2, () => now);
  await s.insertIfAbsent("long", 100);
  await s.insertIfAbsent("short", 5);
  now = 1006;
  assert.equal(await s.insertIfAbsent("new", 5), true);
  await assert.rejects(s.insertIfAbsent("more", 5), /full/);
});

test("MemoryReplayStore: inserts into a full store are cheap (no full scan per insert)", async () => {
  const n = 200_000;
  const s = new MemoryReplayStore(n, () => 1000);
  for (let i = 0; i < n; i++) await s.insertIfAbsent("k" + i, 360);
  const t0 = performance.now();
  for (let i = 0; i < 2000; i++) await assert.rejects(s.insertIfAbsent("new" + i, 60), /full/);
  // One full scan per clock second at most; the old store scanned all 200k entries every time.
  assert.ok(performance.now() - t0 < 1000, `2000 refused inserts took ${performance.now() - t0} ms`);
});

test("KeySource: a fetcher that never settles becomes keys_unavailable and does not block the next refresh", async () => {
  const key = await SigningKey.generate("ES256", "k1");
  let calls = 0;
  let hang = true;
  const fetcher = async () => {
    calls++;
    if (hang) return new Promise(() => {});
    return { status: 200, body: JSON.stringify({ keys: [key.publicJwk()] }) };
  };
  const src = new KeySource({ issuer: IDP, jwks_uri: `${IDP}/jwks` }, 300, 30, 50);
  await assert.rejects(src.keysFor("k1", "ES256", 1000, fetcher), (e) => e.reason === "keys_unavailable");
  hang = false;
  const keys = await src.keysFor("k1", "ES256", 1100, fetcher);
  assert.equal(keys.length, 1);
  assert.equal(calls, 2);
});

test("authenticateClient requires a replay store; with one, an assertion is single use", async () => {
  const s = cimdSettings({ issuer: AS });
  const cid = "https://client.example.org/c";
  const k = await SigningKey.generate("ES256", "a");
  const md = validateDocument(cid, JSON.stringify({ client_id: cid, token_endpoint_auth_method: "private_key_jwt", jwks: { keys: [{ ...k.publicJwk(), kid: "a" }] } }), s);
  const now = Math.floor(Date.now() / 1000);
  const a = await encodeCompact({ alg: "ES256", kid: "a" }, { iss: cid, sub: cid, aud: AS, exp: now + 60, jti: "same" }, k);
  const form = { client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion: a };
  const fetcher = async () => ({ status: 404, body: "" });
  assert.throws(() => authenticateClient(form, md, s, { fetcher }), (e) => e instanceof ConfigError && e.code === "verifier_invalid");
  assert.throws(() => authenticateClient(form, md, s), (e) => e instanceof ConfigError);
  const replayStore = new MemoryReplayStore();
  assert.equal((await authenticateClient(form, md, s, { fetcher, replayStore })).authenticated, true);
  await assert.rejects(authenticateClient(form, md, s, { fetcher, replayStore }), (e) => e instanceof WagError && e.reason === "client_assertion_replay");
});

test("signIdJag and sign refuse a __proto__ claim", async () => {
  const k = await SigningKey.generate("ES256", "k");
  const claims = JSON.parse('{"__proto__":{"polluted":1}}');
  await assert.rejects(
    signIdJag(k, { issuer: IDP, subject: "bob", audience: AS, client_id: "cl", claims }),
    (e) => e instanceof SignError && /__proto__/.test(e.message),
  );
  await assert.rejects(sign(k, { issuer: WIP, subject: "a", audience: AS, claims }), (e) => e instanceof SignError && /__proto__/.test(e.message));
  assert.equal({}.polluted, undefined);
});

test("non-string request scope/resource is a TypeError naming the field", async () => {
  const idp = await SigningKey.generate("ES256", "k");
  const v = new IdJagVerifier({ issuer: AS, resources: ["https://mcp.example.com"],
    registrations: [{ id: "c", issuer: IDP, jwks: { keys: [idp.publicJwk()] }, policy: {} }] });
  const g = await signIdJag(idp, { issuer: IDP, subject: "alice", audience: AS, client_id: "cl" });
  for (const bad of [5, ["a"], {}]) {
    await assert.rejects(v.check(g, { clientId: "cl", scope: bad }), (e) => e instanceof TypeError && /request\.scope/.test(e.message));
    await assert.rejects(v.verify(g, { clientId: "cl", resource: bad }), (e) => e instanceof TypeError && /request\.resource/.test(e.message));
  }
  await assert.rejects(v.check(g, null), (e) => e instanceof WagError && e.reason === "client_auth_required");

  const wk = await SigningKey.generate("ES256", "k1");
  const w = new Verifier({ issuer: AS, registrations: [{ id: "r", issuer: WIP, jwks: { keys: [wk.publicJwk()] }, policy: { subjects: ["a"] } }] });
  const t = await sign(wk, { issuer: WIP, subject: "a", audience: AS });
  await assert.rejects(w.verify(t, { scope: 5 }), (e) => e instanceof TypeError && /request\.scope/.test(e.message));
  await assert.rejects(w.verify(t, { resource: ["x"] }), (e) => e instanceof TypeError && /request\.resource/.test(e.message));
});
