// Runs every entry in spec/vectors/idjag.json against oauth-wag/idjag (built output).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ConfigError, MemoryReplayStore, SignError, SigningKey, Verifier, WagError, authorizationServerMetadata, replayKey } from "../dist/index.js";
import { IDJAG_REASONS, IdJagVerifier, dispatch, idjagReplayKey, signIdJag } from "../dist/idjag.js";

const spec = (p) => fileURLToPath(new URL(`../../spec/${p}`, import.meta.url));
const IDJAG = JSON.parse(readFileSync(spec("vectors/idjag.json"), "utf8"));
const KEYS = Object.fromEntries(JSON.parse(readFileSync(spec("keys/test-keys.json"), "utf8")).keys.map((k) => [k.kid, k]));

function fakeHttp(routes) {
  const calls = new Map();
  const fetcher = async (url) => {
    const n = (calls.get(url) ?? 0) + 1;
    calls.set(url, n);
    const seq = routes[url];
    if (!seq) throw new Error(`unexpected fetch ${url}`);
    const r = seq[Math.min(n, seq.length) - 1];
    return { status: r.status, body: "json" in r ? JSON.stringify(r.json) : (r.body ?? "") };
  };
  return { fetcher, calls };
}

const failingStore = { insertIfAbsent: async () => { throw new Error("down"); } };

const build = (c, http) =>
  IdJagVerifier.fromConfig(c.verifier, c.registrations, {
    fetcher: http.fetcher,
    replayStore: c.replay_store === "failing" ? failingStore : new MemoryReplayStore(),
  });

const toRequest = (r, now) => ({
  clientId: r.client_id,
  resource: r.resource,
  scope: r.scope,
  actorToken: r.actor_token,
  dpop: r.dpop,
  now,
});

function compare(step, out) {
  const exp = step.expect;
  if (exp.ok) {
    assert.ok(!(out instanceof WagError), `refused: ${out?.message}`);
    assert.deepEqual(out.user, exp.user);
    assert.equal(out.clientId, exp.client_id);
    assert.equal(out.scope, exp.scope);
    assert.deepEqual(out.resources, exp.resources);
    // email, email_verified and aud_sub: present exactly when expected
    assert.equal(out.email, exp.email);
    assert.equal(out.emailVerified, exp.email_verified);
    assert.equal(out.audSub, exp.aud_sub);
    for (const [k, v] of Object.entries(exp.claims ?? {})) assert.deepEqual(JSON.parse(JSON.stringify(out.claims[k])), v);
  } else {
    assert.ok(out instanceof WagError, `accepted, expected ${exp.reason}`);
    assert.deepEqual([out.reason, out.error], [exp.reason, exp.error]);
    assert.equal(out.actor, IDJAG.reasons[exp.reason].actor);
  }
}

test("idjag reason table matches the vectors", () => {
  const ours = Object.fromEntries(
    Object.entries(IDJAG_REASONS).filter(([k]) => k !== "user_unknown").map(([k, [error, actor]]) => [k, { error, actor }]),
  );
  assert.deepEqual(ours, IDJAG.reasons);
});

for (const mode of ["verify", "check-consume"]) {
  for (const c of IDJAG.cases) {
    test(`idjag ${mode}: ${c.id}`, async () => {
      const http = fakeHttp(c.http);
      if (c.expect_config_error) {
        assert.throws(() => build(c, http), (e) => e instanceof ConfigError && e.code === c.expect_config_error);
        return;
      }
      const v = build(c, http);
      for (const step of c.steps) {
        const { assertion, ...r } = step.request;
        let out;
        try {
          if (mode === "verify") out = await v.verify(assertion, toRequest(r, step.now));
          else {
            out = await v.check(assertion, toRequest(r, step.now));
            await v.consume(out, { now: step.now });
          }
        } catch (e) {
          if (!(e instanceof WagError)) throw e;
          out = e;
        }
        compare(step, out);
      }
    });
  }
}

for (const c of IDJAG.dispatch) {
  test(`idjag dispatch: ${c.id}`, () => assert.equal(dispatch(c.assertion), c.expect));
}

for (const c of IDJAG.sign) {
  test(`idjag sign: ${c.id}`, async () => {
    const { key, ...inp } = c.input;
    const jwk = KEYS[key];
    const sk = await SigningKey.fromJwk(jwk);
    if (c.expect.error) {
      await assert.rejects(() => signIdJag(sk, inp), SignError);
      return;
    }
    const token = await signIdJag(sk, inp);
    const [h, p] = token.split(".");
    const [eh, ep] = c.expect.token.split(".");
    // Header and payload are byte-identical; ECDSA signatures are randomised, so verify them.
    assert.equal(h, eh);
    assert.equal(p, ep);
    if (jwk.kty === "RSA") assert.equal(token, c.expect.token); // RSASSA-PKCS1-v1_5 is deterministic
    const v = new IdJagVerifier({
      issuer: inp.audience,
      resources: ["https://mcp.example.com/mcp", "https://mcp2.example.com/mcp"],
      registrations: [{ id: "r", issuer: inp.issuer, jwks: { keys: [sk.publicJwk()] }, algorithms: [sk.alg], policy: {},
        ...(inp.tenant ? { multi_tenant: true, tenant: inp.tenant } : {}) }],
    });
    await v.check(token, { clientId: inp.client_id, now: inp.now });
  });
}

for (const c of IDJAG.metadata) {
  test(`idjag metadata: ${c.id}`, () => {
    const { issuer, token_endpoint, base, ...opts } = c.input;
    const call = () => authorizationServerMetadata(issuer, token_endpoint, base, opts);
    if (c.expect.error) assert.throws(call);
    else assert.deepEqual(call(), c.expect);
  });
}

test("idjagReplayKey is the WAG replay key", async () => {
  for (const [id, claim, tenant] of [["accept-multi-tenant", "tenant", "t-acme"], ["accept-rs256", null, null]]) {
    const c = IDJAG.cases.find((x) => x.id === id);
    const v = build(c, fakeHttp({}));
    const { assertion, ...r } = c.steps[0].request;
    const g = await v.check(assertion, toRequest(r, c.steps[0].now));
    assert.equal(await idjagReplayKey(g), await replayKey(g.user.issuer, claim, tenant, g.jti));
  }
});

test("WAG verifier still refuses ID-JAGs (typ)", async () => {
  const c = IDJAG.cases.find((x) => x.id === "accept-rs256");
  const reg = c.registrations[0];
  const v = new Verifier({ issuer: c.verifier.issuer, registrations: [{ id: "x", issuer: reg.issuer, jwks: reg.jwks, algorithms: ["RS256"], policy: { subject_prefix: "0" } }] });
  await assert.rejects(v.verify(c.steps[0].request.assertion, { now: c.steps[0].now }), (e) => e instanceof WagError && e.reason === "typ_invalid");
});
