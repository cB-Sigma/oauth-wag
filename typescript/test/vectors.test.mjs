// Runs every case in spec/vectors against the TypeScript implementation (built output).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  ConfigError,
  MemoryReplayStore,
  REASONS,
  SignError,
  SigningKey,
  Verifier,
  WagError,
  authorizationServerMetadata,
  protectedResourceMetadata,
  replayKey,
  sign,
} from "../dist/index.js";

const spec = (p) => fileURLToPath(new URL(`../../spec/${p}`, import.meta.url));
const load = (n) => JSON.parse(readFileSync(spec(`vectors/${n}`), "utf8"));
const VERIFY = load("verify.json");
const SIGN = load("sign.json");
const METADATA = load("metadata.json");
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

test("reason table matches the vectors", () => {
  const ours = Object.fromEntries(Object.entries(REASONS).map(([k, [error, actor]]) => [k, { error, actor }]));
  assert.deepEqual(ours, VERIFY.reasons);
});

test("replay keys match the vectors", async () => {
  for (const v of VERIFY.replay_keys) {
    assert.equal(await replayKey(v.issuer, v.tenant_claim, v.tenant_value, v.jti), v.key);
  }
});

for (const c of VERIFY.cases) {
  test(`verify: ${c.id}`, async () => {
    const http = fakeHttp(c.http);
    const build = () =>
      Verifier.fromConfig(c.verifier, c.registrations, {
        fetcher: http.fetcher,
        replayStore: c.replay_store === "failing" ? failingStore : new MemoryReplayStore(),
      });
    if (c.expect_config_error) {
      assert.throws(build, (e) => e instanceof ConfigError && e.code === c.expect_config_error);
      return;
    }
    const v = build();
    for (const step of c.steps) {
      const { assertion, resource, scope } = step.request;
      let out;
      try {
        out = await v.verify(assertion, { resource, scope, now: step.now });
      } catch (e) {
        if (!(e instanceof WagError)) throw e;
        out = e;
      }
      const exp = step.expect;
      if (exp.ok) {
        assert.ok(!(out instanceof WagError), `refused: ${out?.message}`);
        assert.deepEqual(out.agent, exp.agent);
        assert.equal(out.scope, exp.scope);
        for (const [k, val] of Object.entries(exp.claims ?? {})) assert.deepEqual(out.claims[k], val);
      } else {
        assert.ok(out instanceof WagError, `accepted, expected ${exp.reason}`);
        assert.deepEqual([out.reason, out.error], [exp.reason, exp.error]);
      }
    }
    for (const [url, n] of Object.entries(c.expect_fetches ?? {})) {
      assert.equal(http.calls.get(url) ?? 0, n, `${url} fetch count`);
    }
  });
}

const dec = (s) => JSON.parse(Buffer.from(s, "base64url").toString("utf8"));

for (const c of SIGN.cases) {
  test(`sign: ${c.id}`, async () => {
    const { key, ...inp } = c.input;
    const sk = await SigningKey.fromJwk(KEYS[key]);
    if (c.expect.error) {
      await assert.rejects(() => sign(sk, inp), SignError);
      return;
    }
    const token = await sign(sk, inp);
    const [h, p] = token.split(".");
    assert.deepEqual(dec(h), c.expect.header);
    const payload = dec(p);
    if (c.expect.jti_generated) {
      assert.ok(typeof payload.jti === "string" && payload.jti.length >= 22);
      delete payload.jti;
    }
    assert.deepEqual(payload, c.expect.payload);
    // the signature verifies under the public key
    const v = new Verifier({
      issuer: typeof inp.audience === "string" ? inp.audience : inp.audience[0],
      registrations: [{ id: "r", issuer: inp.issuer, jwks: { keys: [sk.publicJwk()] }, algorithms: [sk.alg],
        policy: { subjects: [inp.subject], scopes: (inp.scope ?? "").split(" ").filter(Boolean) } }],
      maxLifetime: 3600,
    });
    await v.verify(token, { now: inp.now });
  });
}

for (const c of METADATA.cases) {
  test(`metadata: ${c.id}`, () => {
    const i = c.input;
    const call = () =>
      c.kind === "authorization_server"
        ? authorizationServerMetadata(i.issuer, i.token_endpoint, i.base)
        : protectedResourceMetadata(i.resource, i.authorization_servers, i);
    if (c.expect.error) assert.throws(call);
    else assert.deepEqual(call(), c.expect);
  });
}
