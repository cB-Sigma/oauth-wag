// Runs every entry in spec/vectors/cimd.json against oauth-wag/cimd (built output).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ConfigError, MemoryReplayStore, WagError } from "../dist/index.js";
import {
  CIMD_REASONS,
  ClientAuthenticator,
  authenticateClient,
  cacheTtl,
  checkClientId,
  cimdSettings,
  clientAssertionReplayKey,
  isSpecialUse,
  matchesRedirectUri,
  validateDocument,
} from "../dist/cimd.js";

const spec = (p) => fileURLToPath(new URL(`../../spec/${p}`, import.meta.url));
const CIMD = JSON.parse(readFileSync(spec("vectors/cimd.json"), "utf8"));
const DEFAULT = cimdSettings(CIMD.default_settings);
const settingsOf = (e) => (e.settings ? cimdSettings(e.settings) : DEFAULT);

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

test("cimd reason table matches the vectors", () => {
  const ours = Object.fromEntries(Object.entries(CIMD_REASONS).map(([k, [error, actor]]) => [k, { error, actor }]));
  assert.deepEqual(ours, CIMD.reasons);
});

test("default settings validate", () => {
  assert.ok(Object.isFrozen(DEFAULT));
  assert.throws(() => cimdSettings({ ...CIMD.default_settings, surprise: 1 }), (e) => e instanceof ConfigError && e.code === "verifier_invalid");
});

for (const c of CIMD.client_id) {
  test(`cimd client_id: ${c.url} (${c.expect})`, () => {
    const s = settingsOf(c);
    if (c.expect === "ok") {
      checkClientId(c.url, s);
      return;
    }
    assert.throws(
      () => checkClientId(c.url, s),
      (e) => e instanceof WagError && e.reason === c.expect && e.error === CIMD.reasons[c.expect].error,
    );
  });
}

for (const c of CIMD.special_use) {
  test(`cimd special_use: ${c.ip}`, () => assert.equal(isSpecialUse(c.ip), c.special));
}

for (const asBytes of [false, true]) {
  for (const c of CIMD.documents) {
    test(`cimd document (${asBytes ? "bytes" : "string"}): ${c.id}`, () => {
      const body = asBytes ? new TextEncoder().encode(c.body) : c.body;
      const exp = c.expect;
      let out;
      try {
        out = validateDocument(c.client_id, body, settingsOf(c));
      } catch (e) {
        if (!(e instanceof WagError)) throw e;
        out = e;
      }
      if (!exp.ok) {
        assert.ok(out instanceof WagError, `accepted, expected ${exp.reason}`);
        assert.deepEqual([out.reason, out.error], [exp.reason, exp.error]);
        return;
      }
      assert.ok(!(out instanceof WagError), `refused: ${out?.message}`);
      assert.equal(out.client_id, exp.client_id);
      assert.equal(out.auth_method, exp.auth_method);
      assert.deepEqual([...out.grant_types], exp.grant_types);
      assert.deepEqual([...out.response_types], exp.response_types);
      if ("redirect_uris" in exp) assert.deepEqual([...out.redirect_uris], exp.redirect_uris);
      if ("jwks_uri" in exp) assert.equal(out.jwks_uri, exp.jwks_uri);
    });
  }
}

for (const c of CIMD.redirect_uris) {
  test(`cimd redirect_uri: ${c.uri} in ${JSON.stringify(c.redirect_uris)}`, () => {
    assert.equal(matchesRedirectUri(c.redirect_uris, c.uri), c.match);
  });
}

for (const c of CIMD.cache) {
  test(`cimd cache: ${c.description}`, () => {
    assert.equal(cacheTtl(c.headers, DEFAULT), c.ttl);
    assert.equal(cacheTtl(new Headers(c.headers), DEFAULT), c.ttl);
  });
}

test("cimd client assertion replay keys", async () => {
  for (const v of CIMD.client_assertion_replay_keys) assert.equal(await clientAssertionReplayKey(v.client_id, v.jti), v.key);
});

for (const mode of ["authenticator", "function", "urlsearchparams"]) {
  for (const c of CIMD.client_assertion) {
    test(`cimd client_assertion (${mode}): ${c.id}`, async () => {
      const http = fakeHttp(c.http);
      const store = c.replay_store === "failing" ? failingStore : new MemoryReplayStore();
      const settings = cimdSettings(c.settings);
      const auth = new ClientAuthenticator(settings, { fetcher: http.fetcher, replayStore: store });
      for (const step of c.steps) {
        let out;
        try {
          if (mode === "authenticator") out = await auth.authenticate(step.form, c.metadata, { now: step.now });
          else if (mode === "function") {
            out = await authenticateClient(step.form, c.metadata, settings, { fetcher: http.fetcher, replayStore: store, now: step.now });
          } else {
            const { authorization, ...fields } = step.form;
            const form = new URLSearchParams(Object.entries(fields).filter(([, v]) => v !== null));
            out = await auth.authenticate(form, c.metadata, { now: step.now, authorization: Boolean(authorization) });
          }
        } catch (e) {
          if (!(e instanceof WagError)) throw e;
          out = e;
        }
        const exp = step.expect;
        if (exp.ok) {
          assert.ok(!(out instanceof WagError), `refused: ${out?.message}`);
          assert.deepEqual({ ...out }, { client_id: exp.client_id, authenticated: exp.authenticated });
        } else {
          assert.ok(out instanceof WagError, `accepted, expected ${exp.reason}`);
          assert.deepEqual([out.reason, out.error], [exp.reason, exp.error]);
        }
      }
    });
  }
}
