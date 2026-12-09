// CIMD behaviour the vectors cannot express: Resolver caching, the Node safe fetcher, settings.
// No real network: resolvers are injected, and the only servers listen on 127.0.0.1.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ConfigError, WagError, errorResponse } from "../dist/index.js";
import { SigningKey } from "../dist/index.js";
import { encodeCompact } from "../dist/jose.js";
import { IdJagVerifier, signIdJag } from "../dist/idjag.js";
import {
  CLIENT_ASSERTION_TYPE,
  ClientAuthenticator,
  FetchRefused,
  FetchUnavailable,
  Resolver,
  cacheTtl,
  cimdSettings,
  createSafeFetcher,
  isSpecialUse,
  isTransientFetchError,
  validateDocument,
} from "../dist/cimd.js";

const isNode = typeof globalThis.Deno === "undefined" && typeof globalThis.Bun === "undefined" && typeof process !== "undefined" && process.release?.name === "node";
const nodeOnly = { skip: isNode ? false : "the safe fetcher is Node-only" };

const CLIENT = "https://app.example.com/oauth/client.json";
const SETTINGS = cimdSettings({ issuer: "https://as.example.com", token_endpoint: "https://as.example.com/token" });

const doc = (over = {}) => JSON.stringify({ client_id: CLIENT, token_endpoint_auth_method: "none", client_name: "App", ...over });
const ok = (body = doc(), cache) => ({ status: 200, body, headers: cache ? { "cache-control": cache } : {} });

/** A fetcher returning queued outcomes (responses or errors to throw), counting calls. */
function script(...outcomes) {
  const f = async () => {
    f.calls++;
    const out = outcomes[Math.min(f.calls, outcomes.length) - 1];
    if (out instanceof Error) throw out;
    return out;
  };
  f.calls = 0;
  return f;
}

const rejectsWith = (p, reason) => assert.rejects(p, (e) => e instanceof WagError && e.reason === reason);
const down = () => new FetchUnavailable("down", "ECONNREFUSED");

// ------------------------------------------------------------------------------- Resolver

test("resolver caches valid documents for cache_ttl", async () => {
  const f = script(ok(doc(), "max-age=600"));
  const r = new Resolver(SETTINGS, { fetcher: f });
  assert.equal((await r.resolve(CLIENT, { now: 1000 })).client_name, "App");
  assert.equal((await r.resolve(CLIENT, { now: 1599 })).client_name, "App");
  assert.equal(f.calls, 1);
  await r.resolve(CLIENT, { now: 1600 });
  assert.equal(f.calls, 2);
});

test("resolver never caches errors (after min_fetch_interval it fetches again)", async () => {
  const f = script({ status: 404, body: "" }, ok(doc({ client_id: "https://other.example/c" })), ok());
  const r = new Resolver(SETTINGS, { fetcher: f });
  await rejectsWith(r.resolve(CLIENT, { now: 0 }), "client_metadata_invalid");
  await rejectsWith(r.resolve(CLIENT, { now: 10 }), "client_id_mismatch");
  assert.equal((await r.resolve(CLIENT, { now: 20 })).client_id, CLIENT);
  assert.equal(f.calls, 3);
});

test("resolver rate-limits fetches after a failure (min_fetch_interval)", async () => {
  const f = script({ status: 404, body: "" }, ok());
  const r = new Resolver(SETTINGS, { fetcher: f });
  await rejectsWith(r.resolve(CLIENT, { now: 0 }), "client_metadata_invalid");
  await rejectsWith(r.resolve(CLIENT, { now: 9.9 }), "client_metadata_invalid");
  assert.equal(f.calls, 1);
  assert.equal((await r.resolve(CLIENT, { now: 10 })).client_id, CLIENT);
  assert.equal(f.calls, 2);
  const r0 = new Resolver(cimdSettings({ issuer: "https://as.example.com", min_fetch_interval: 0 }), { fetcher: script({ status: 404, body: "" }, ok()) });
  await rejectsWith(r0.resolve(CLIENT, { now: 0 }), "client_metadata_invalid");
  assert.equal((await r0.resolve(CLIENT, { now: 0 })).client_id, CLIENT);
});

test("resolver: concurrent resolutions share one fetch", async () => {
  let release;
  const gate = new Promise((r) => (release = r));
  let calls = 0;
  const fetcher = async () => {
    calls++;
    await gate;
    return ok();
  };
  const r = new Resolver(SETTINGS, { fetcher });
  const all = Promise.all([r.resolve(CLIENT, { now: 0 }), r.resolve(CLIENT, { now: 0 }), r.resolve(CLIENT, { now: 0 })]);
  release();
  const out = await all;
  assert.equal(calls, 1);
  assert.ok(out.every((m) => m === out[0]));
});

test("resolver: transient failure without a cached document is 503", async () => {
  const reset = Object.assign(new Error("socket hang up"), { code: "ECONNRESET" });
  const dns = Object.assign(new TypeError("fetch failed"), { cause: Object.assign(new Error("getaddrinfo EAI_AGAIN"), { code: "EAI_AGAIN" }) });
  for (const outcome of [down(), reset, dns, Object.assign(new Error("t"), { name: "TimeoutError" }), { status: 502, body: "" }]) {
    const r = new Resolver(SETTINGS, { fetcher: script(outcome) });
    await assert.rejects(r.resolve(CLIENT, { now: 0 }), (e) => {
      assert.equal(e.reason, "client_metadata_unavailable");
      assert.equal(e.error, "invalid_client");
      assert.equal(e.statusCode, 503);
      const resp = errorResponse(e);
      assert.equal(resp.status, 503);
      assert.ok(resp.headers.get("retry-after"));
      return true;
    });
  }
});

test("resolver serves stale on transient failure until max_cache_ttl", async () => {
  const f = script(ok(), down());
  const r = new Resolver(SETTINGS, { fetcher: f });
  await r.resolve(CLIENT, { now: 0 });
  assert.equal((await r.resolve(CLIENT, { now: 300 })).client_id, CLIENT); // stale (min ttl 300), refresh failed
  assert.equal((await r.resolve(CLIENT, { now: 305 })).client_id, CLIENT); // rate-limited: stale, no fetch
  assert.equal(f.calls, 2);
  assert.equal((await r.resolve(CLIENT, { now: 86399 })).client_id, CLIENT);
  assert.equal(f.calls, 3);
  await rejectsWith(r.resolve(CLIENT, { now: 86400 }), "client_metadata_unavailable");
});

test("resolver: a terminal failure drops the cached document", async () => {
  const f = script(ok(), { status: 404, body: "" }, down());
  const r = new Resolver(SETTINGS, { fetcher: f });
  await r.resolve(CLIENT, { now: 0 });
  await rejectsWith(r.resolve(CLIENT, { now: 300 }), "client_metadata_invalid");
  await rejectsWith(r.resolve(CLIENT, { now: 400 }), "client_metadata_unavailable"); // nothing stale left
});

test("resolver refuses redirects and refused fetches", async () => {
  await rejectsWith(new Resolver(SETTINGS, { fetcher: script({ status: 302, body: "", headers: { location: "https://evil.example/c" } }) }).resolve(CLIENT, { now: 0 }), "client_metadata_invalid");
  await rejectsWith(new Resolver(SETTINGS, { fetcher: script(new FetchRefused("special-use")) }).resolve(CLIENT, { now: 0 }), "client_metadata_invalid");
});

test("resolver checks the client_id before fetching", async () => {
  const f = script(ok());
  await rejectsWith(new Resolver(SETTINGS, { fetcher: f }).resolve("https://169.254.169.254/latest", { now: 0 }), "client_id_invalid");
  assert.equal(f.calls, 0);
});

test("outside Node the Resolver requires an injected fetcher", () => {
  const fake = isNode;
  if (fake) globalThis.Deno = {};
  try {
    assert.throws(() => new Resolver(SETTINGS), (e) => e instanceof ConfigError && e.code === "verifier_invalid");
    assert.throws(() => createSafeFetcher());
    assert.ok(new Resolver(SETTINGS, { fetcher: script(ok()) }));
  } finally {
    if (fake) delete globalThis.Deno;
  }
});

test("on Node the Resolver has a default safe fetcher", nodeOnly, () => {
  assert.ok(new Resolver(SETTINGS));
});

// ------------------------------------------------------------------------------- settings

test("settings are strict", () => {
  const cases = [
    [{ surprise: 1 }, "verifier_invalid"],
    [{ clock_skew: null }, "verifier_invalid"],
    [{ auth_methods: ["client_secret_basic"] }, "verifier_invalid"],
    [{ auth_methods: [] }, "verifier_invalid"],
    [{ allow_query: "yes" }, "verifier_invalid"],
    [{ min_cache_ttl: 100000 }, "verifier_invalid"],
    [{ allowed_hosts: ["exa mple.com"] }, "verifier_invalid"],
    [{ min_fetch_interval: -1 }, "verifier_invalid"],
    [{ fetch_timeout: 0 }, "verifier_invalid"],
    [{ issuer: "http://as.example.com" }, "issuer_invalid"],
    [{ token_endpoint: "https://as.example.com/t#x" }, "issuer_invalid"],
  ];
  for (const [over, code] of cases) {
    assert.throws(() => cimdSettings({ issuer: "https://as.example.com", ...over }), (e) => e instanceof ConfigError && e.code === code, JSON.stringify(over));
  }
  const s = cimdSettings({ issuer: "https://as.example.com", clock_skew: 30.0, token_endpoint: null });
  assert.ok(Object.isFrozen(s));
  assert.equal(s.clock_skew, 30);
  assert.equal(cimdSettings(s), s);
});

test("isSpecialUse rejects non-addresses and accepts zones", () => {
  assert.throws(() => isSpecialUse("app.example.com"), TypeError);
  assert.equal(isSpecialUse("fe80::1%eth0"), true);
  assert.throws(() => isSpecialUse("010.0.0.1"), TypeError);
});

// ------------------------------------------------------------------------------- safe fetcher: refusals

const resolverFor = (map, calls) => async (host) => {
  calls?.push(host);
  if (!(host in map)) throw new Error(`ENOTFOUND ${host}`);
  return map[host];
};

test("fetcher refuses if any resolved address is special-use", nodeOnly, async () => {
  for (const addrs of [["10.0.0.5"], ["93.184.215.14", "127.0.0.1"], ["2606:4700::1", "fd00::1"], ["::ffff:169.254.169.254"], ["::a00:1"], ["fec0::1"]]) {
    const f = createSafeFetcher({ resolve: resolverFor({ "app.example.com": addrs }) });
    await assert.rejects(f(CLIENT), FetchRefused, JSON.stringify(addrs));
  }
});

test("fetcher refuses without resolving", nodeOnly, async () => {
  for (const url of [
    "http://app.example.com/c",
    "https://localhost/c",
    "https://api.localhost/c",
    "https://127.0.0.1/c",
    "https://[::1]/c",
    "https://10.1.2.3/c",
    "https://0x7f.1/c",
    "https://user@app.example.com/c",
    "https://app.example.com/c#f",
    "ftp://app.example.com/c",
  ]) {
    const calls = [];
    await assert.rejects(createSafeFetcher({ resolve: resolverFor({}, calls) })(url), FetchRefused, url);
    assert.deepEqual(calls, [], url);
  }
});

test("fetcher refuses http to a non-loopback host even with allowLoopback", nodeOnly, async () => {
  const f = createSafeFetcher({ allowLoopback: true, resolve: resolverFor({ "app.example.com": ["127.0.0.1"] }) });
  await assert.rejects(f("http://app.example.com/c"), FetchRefused);
});

test("with allowLoopback, localhost must resolve only to loopback", nodeOnly, async () => {
  const f = createSafeFetcher({ allowLoopback: true, resolve: resolverFor({ localhost: ["127.0.0.1", "93.184.215.14"] }) });
  await assert.rejects(f("http://localhost:1/c"), FetchRefused);
});

test("resolver maps an SSRF refusal to client_metadata_invalid and DNS failure to unavailable", nodeOnly, async () => {
  const refused = createSafeFetcher({ resolve: resolverFor({ "app.example.com": ["192.168.1.10"] }) });
  await rejectsWith(new Resolver(SETTINGS, { fetcher: refused }).resolve(CLIENT, { now: 0 }), "client_metadata_invalid");
  const dnsDown = createSafeFetcher({ resolve: async () => { throw Object.assign(new Error("getaddrinfo EAI_AGAIN"), { code: "EAI_AGAIN" }); } });
  await rejectsWith(new Resolver(SETTINGS, { fetcher: dnsDown }).resolve(CLIENT, { now: 0 }), "client_metadata_unavailable");
  const noSuchHost = createSafeFetcher({ resolve: async () => { throw Object.assign(new Error("getaddrinfo ENOTFOUND"), { code: "ENOTFOUND" }); } });
  await rejectsWith(new Resolver(SETTINGS, { fetcher: noSuchHost }).resolve(CLIENT, { now: 0 }), "client_metadata_invalid");
});

test("fetcher deadline includes DNS", nodeOnly, async () => {
  const slow = () => new Promise((r) => setTimeout(() => r(["93.184.215.14"]), 1000));
  const start = Date.now();
  await assert.rejects(createSafeFetcher({ timeout: 0.2, resolve: slow })(CLIENT), (e) => e.name === "TimeoutError");
  assert.ok(Date.now() - start < 900);
});

// ------------------------------------------------------------------------------- safe fetcher: 127.0.0.1 servers

async function withServer(handler, fn, tls) {
  const mod = tls ? await import("node:https") : await import("node:http");
  const sockets = new Set();
  const seen = [];
  const server = tls ? mod.createServer(tls, (req, res) => { seen.push(req); handler(req, res); }) : mod.createServer((req, res) => { seen.push(req); handler(req, res); });
  server.on("connection", (s) => { sockets.add(s); s.on("close", () => sockets.delete(s)); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    return await fn(server.address().port, seen);
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise((r) => server.close(r));
  }
}

const loopback = (opts = {}, calls) => createSafeFetcher({ allowLoopback: true, resolve: resolverFor({ localhost: ["127.0.0.1"], "app.localhost": ["127.0.0.1"] }, calls), ...opts });

test("fetcher sends Accept, no credentials, and returns headers", nodeOnly, async () => {
  await withServer((req, res) => { res.writeHead(200, { "cache-control": "max-age=600" }); res.end('{"a":1}'); }, async (port, seen) => {
    const resp = await loopback()(`http://localhost:${port}/c.json`);
    assert.equal(resp.status, 200);
    assert.equal(new TextDecoder().decode(resp.body), '{"a":1}');
    assert.equal(resp.headers["cache-control"], "max-age=600");
    const h = seen[0].headers;
    assert.equal(h.accept, "application/json");
    assert.equal(h["accept-encoding"], "identity");
    assert.equal(h.cookie, undefined);
    assert.equal(h.authorization, undefined);
    assert.equal(h.host, `localhost:${port}`);
  });
});

test("fetcher does not follow redirects", nodeOnly, async () => {
  await withServer((req, res) => {
    if (req.url === "/c.json") { res.writeHead(302, { location: "/other" }); res.end(); } else { res.writeHead(200); res.end("{}"); }
  }, async (port, seen) => {
    const resp = await loopback()(`http://localhost:${port}/c.json`);
    assert.equal(resp.status, 302);
    assert.deepEqual(seen.map((r) => r.url), ["/c.json"]);
  });
});

test("fetcher size cap (content-length and chunked)", nodeOnly, async () => {
  for (const chunked of [false, true]) {
    await withServer((req, res) => {
      const body = "x".repeat(req.url === "/big" ? 5121 : 5120);
      if (chunked) { res.writeHead(200); res.write(body.slice(0, 1000)); res.end(body.slice(1000)); } else { res.writeHead(200, { "content-length": body.length }); res.end(body); }
    }, async (port) => {
      const f = loopback({ maxBytes: 5120 });
      await assert.rejects(f(`http://localhost:${port}/big`), FetchRefused);
      assert.equal((await f(`http://localhost:${port}/fits`)).body.length, 5120);
    });
  }
});

test("fetcher deadline closes a slow-drip response", nodeOnly, async () => {
  await withServer((req, res) => {
    res.writeHead(200);
    const t = setInterval(() => res.write(" "), 50); // never ends, always within any idle timeout
    res.on("close", () => clearInterval(t));
  }, async (port) => {
    const start = Date.now();
    await assert.rejects(loopback({ timeout: 0.3 })(`http://localhost:${port}/drip`), (e) => e.name === "TimeoutError");
    assert.ok(Date.now() - start < 1500);
  });
});

test("fetcher deadline covers slow headers", nodeOnly, async () => {
  await withServer(() => { /* never responds */ }, async (port) => {
    await assert.rejects(loopback({ timeout: 0.3 })(`http://localhost:${port}/slow`), (e) => e.name === "TimeoutError");
  });
});

test("malformed HTTP is terminal", nodeOnly, async () => {
  const net = await import("node:net");
  const server = net.createServer((s) => { s.on("data", () => { s.end("HTTP/1.1 abc garbage\r\n\r\n"); }); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    await assert.rejects(loopback()(`http://localhost:${server.address().port}/c`), FetchRefused);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test("fetcher resolves once and connects to the checked address", nodeOnly, async () => {
  await withServer((req, res) => { res.writeHead(200); res.end("{}"); }, async (port) => {
    const calls = [];
    assert.equal((await loopback({}, calls)(`http://app.localhost:${port}/c`)).status, 200);
    assert.deepEqual(calls, ["app.localhost"]);
  });
});

test("resolver end to end over loopback", nodeOnly, async () => {
  let clientId;
  await withServer((req, res) => { res.writeHead(200); res.end(doc({ client_id: clientId })); }, async (port, seen) => {
    clientId = `http://localhost:${port}/client.json`;
    const s = cimdSettings({ issuer: "https://as.example.com", allow_loopback: true });
    const r = new Resolver(s, { fetcher: loopback({ maxBytes: s.max_document_bytes }) });
    assert.equal((await r.resolve(clientId, { now: 0 })).client_id, clientId);
    assert.equal((await r.resolve(clientId, { now: 1 })).client_id, clientId);
    assert.equal(seen.length, 1);
  });
});

const fixture = (n) => readFileSync(fileURLToPath(new URL(`fixtures/${n}`, import.meta.url)), "utf8");

for (const [certName, good] of [["app.example.com", true], ["other.example.com", false]]) {
  test(`TLS pins the address and verifies the host name (${certName})`, nodeOnly, async () => {
    const tls = { key: fixture(`${certName}.key`), cert: fixture(`${certName}.pem`) };
    let sni;
    await withServer((req, res) => { sni = req.socket.servername; res.writeHead(200); res.end("{}"); }, async (port) => {
      // app.example.com "resolves" to loopback, permitted only because allowLoopback is set.
      const f = createSafeFetcher({ allowLoopback: true, resolve: resolverFor({ "app.example.com": ["127.0.0.1"] }), ca: tls.cert });
      const url = `https://app.example.com:${port}/oauth/client.json`;
      if (good) {
        assert.equal((await f(url)).status, 200);
        assert.equal(sni, "app.example.com");
      } else {
        // A certificate failure is terminal (design-cimd.md section 5).
        await assert.rejects(f(url), (e) => e instanceof FetchRefused && /altname|ERR_TLS_CERT|certificate/i.test(`${e.code} ${e.message}`));
      }
    }, tls);
  });
}

// ------------------------------------------------------------------------------- fetch classification (R4, R5)

test("only refused/reset connections, temporary DNS failures and timeouts are transient", () => {
  for (const e of [down(), Object.assign(new Error("x"), { code: "ECONNRESET" }), Object.assign(new Error("x"), { name: "TimeoutError" }),
    Object.assign(new TypeError("fetch failed"), { cause: { code: "UND_ERR_CONNECT_TIMEOUT" } })]) {
    assert.equal(isTransientFetchError(e), true, String(e));
  }
  for (const e of [new Error("down"), new TypeError("fetch failed"), new FetchRefused("x"), Object.assign(new Error("x"), { code: "ENOTFOUND" }),
    Object.assign(new Error("x"), { code: "CERT_HAS_EXPIRED" }), "a string", null, undefined]) {
    assert.equal(isTransientFetchError(e), false, String(e));
  }
});

test("resolver: an unclassifiable fetch error is terminal", async () => {
  const f = script(ok(), new Error("weird"), ok());
  const r = new Resolver(SETTINGS, { fetcher: f });
  await r.resolve(CLIENT, { now: 0 });
  await rejectsWith(r.resolve(CLIENT, { now: 300 }), "client_metadata_invalid"); // drops the cached document
  await rejectsWith(r.resolve(CLIENT, { now: 305 }), "client_metadata_invalid");
  assert.equal(f.calls, 2);
});

test("fetcher never decodes gzip: the cap counts network bytes", nodeOnly, async () => {
  const zlib = await import("node:zlib");
  const member = zlib.gzipSync(Buffer.alloc(0));
  const body = Buffer.concat(Array(Math.ceil(6000 / member.length)).fill(member)); // empty members, > 5120 bytes
  await withServer((req, res) => { res.writeHead(200, { "content-encoding": "gzip" }); res.end(body); }, async (port) => {
    await assert.rejects(loopback({ maxBytes: 5120 })(`http://localhost:${port}/c`), FetchRefused);
  });
  await withServer((req, res) => { res.writeHead(200, { "content-encoding": "gzip" }); res.end(zlib.gzipSync("{}")); }, async (port) => {
    const resp = await loopback({ maxBytes: 5120 })(`http://localhost:${port}/c`);
    assert.equal(resp.body[0], 0x1f); // raw gzip bytes, not decoded
  });
});

test("fetcher: connection refused is transient", nodeOnly, async () => {
  const net = await import("node:net");
  const server = net.createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  await new Promise((r) => server.close(r));
  await assert.rejects(loopback()(`http://localhost:${port}/c`), (e) => e instanceof FetchUnavailable && isTransientFetchError(e));
});

// ------------------------------------------------------------------------------- resolver state (R6, Q4, Q6)

test("resolver: max_entries bounds failures, evicting the oldest only", async () => {
  const s = cimdSettings({ issuer: "https://as.example.com", max_entries: 2 });
  const f = script({ status: 404, body: "" });
  const r = new Resolver(s, { fetcher: f });
  const ids = ["a", "b", "c"].map((x) => `https://app.example.com/${x}`);
  for (const id of ids) await rejectsWith(r.resolve(id, { now: 0 }), "client_metadata_invalid");
  assert.equal(f.calls, 3);
  await rejectsWith(r.resolve(ids[1], { now: 1 }), "client_metadata_invalid"); // still rate-limited
  await rejectsWith(r.resolve(ids[2], { now: 1 }), "client_metadata_invalid");
  assert.equal(f.calls, 3);
  await rejectsWith(r.resolve(ids[0], { now: 1 }), "client_metadata_invalid"); // evicted: fetched again
  assert.equal(f.calls, 4);
});

test("resolver: max_entries bounds cached documents", async () => {
  const s = cimdSettings({ issuer: "https://as.example.com", max_entries: 2 });
  const ids = ["a", "b", "c"].map((x) => `https://app.example.com/${x}`);
  let calls = 0;
  const r = new Resolver(s, { fetcher: async (u) => { calls++; return ok(doc({ client_id: u })); } });
  for (const id of ids) await r.resolve(id, { now: 0 });
  await r.resolve(ids[2], { now: 1 });
  await r.resolve(ids[1], { now: 1 });
  assert.equal(calls, 3);
  await r.resolve(ids[0], { now: 1 });
  assert.equal(calls, 4);
});

test("resolver: min_fetch_interval runs from when the failure completed", async () => {
  let t = 1000;
  const fetcher = async () => {
    t += 8; // a slow failing fetch
    throw down();
  };
  const r = new Resolver(SETTINGS, { fetcher, clock: () => t });
  await rejectsWith(r.resolve(CLIENT), "client_metadata_unavailable");
  t = 1015; // 15 s after the start, 7 s after the failure: still rate-limited
  await rejectsWith(r.resolve(CLIENT), "client_metadata_unavailable");
  assert.equal(t, 1015);
  t = 1018; // 10 s after the failure
  await rejectsWith(r.resolve(CLIENT), "client_metadata_unavailable");
  assert.equal(t, 1026); // fetched again
});

test("resolver: Cache-Control parsing is linear and never throws", () => {
  for (const v of ['max-age="', 'max-age="5', "max-age=", "=", ",,,", '"', "max-age=5 6", "max-age = \"", "\u0000"]) {
    assert.equal(cacheTtl({ "cache-control": v }, SETTINGS), 300, v);
  }
  assert.equal(cacheTtl({ "cache-control": 'max-age="600"' }, SETTINGS), 600);
  assert.equal(cacheTtl({ "cache-control": "max-age = 600" }, SETTINGS), 600);
  assert.equal(cacheTtl({ "cache-control": 7 }, SETTINGS), 300);
  const start = performance.now();
  for (const v of ["a" + " ".repeat(200000) + "x", "a=" + " ".repeat(200000) + "x", "max-age=" + '"'.repeat(200000)]) {
    assert.equal(cacheTtl({ "cache-control": v }, SETTINGS), 300);
  }
  assert.ok(performance.now() - start < 500, "quadratic Cache-Control parsing");
});

test("resolver: a 200 without a body, or an unexpected exception, is a recorded failure", async () => {
  for (const outcome of [{ status: 200 }, { status: 200, body: 42 }, "not a response", { status: 200, body: doc(), get headers() { throw new Error("boom"); } }]) {
    const f = script(outcome);
    const r = new Resolver(SETTINGS, { fetcher: f });
    await rejectsWith(r.resolve(CLIENT, { now: 0 }), "client_metadata_invalid");
    await rejectsWith(r.resolve(CLIENT, { now: 5 }), "client_metadata_invalid"); // rate-limited, no fetch
    assert.equal(f.calls, 1);
  }
  const thrower = async () => { throw "not an Error"; };
  await rejectsWith(new Resolver(SETTINGS, { fetcher: thrower }).resolve(CLIENT, { now: 0 }), "client_metadata_invalid");
});

test("resolver: a hung injected fetcher hits the deadline and leaves no single-flight entry", async () => {
  const s = cimdSettings({ issuer: "https://as.example.com", fetch_timeout: 0.05, min_fetch_interval: 0 });
  let calls = 0;
  const r = new Resolver(s, { fetcher: () => { calls++; return calls === 1 ? new Promise(() => {}) : Promise.resolve(ok()); } });
  await rejectsWith(r.resolve(CLIENT, { now: 0 }), "client_metadata_unavailable");
  assert.equal((await r.resolve(CLIENT, { now: 1 })).client_id, CLIENT);
  assert.equal(calls, 2);
});

// ------------------------------------------------------------------------------- client_id hosts (Q3)

test("numeric host spellings are refused for client_id and jwks_uri", async () => {
  const { checkClientId } = await import("../dist/cimd.js");
  for (const host of ["127.1", "2130706433", "0x7f.1", "0X7F.0.0.1", "0177.0.0.1", "010.0.0.1", "8.8.8.08", "0", "app.example.123", "1.2.3.4.5", "256.1.1.1"]) {
    assert.throws(() => checkClientId(`https://${host}/c`, SETTINGS), (e) => e instanceof WagError && e.reason === "client_id_invalid", host);
    assert.throws(
      () => validateDocument(CLIENT, doc({ token_endpoint_auth_method: "private_key_jwt", jwks_uri: `https://${host}/jwks` }), SETTINGS),
      (e) => e instanceof WagError && e.reason === "client_metadata_invalid",
      host,
    );
  }
  checkClientId("https://8.8.8.8/c", SETTINGS);
  checkClientId("https://app.example.com1/c", SETTINGS);
  checkClientId("https://0xapp.example.com/c", SETTINGS);
});

// ------------------------------------------------------------------------------- client authentication (Q1, Q2, R7)

const JWKS_URI = "https://app.example.com/oauth/jwks.json";
const T0 = 1785271700;

async function clientSetup(fetcher, settingsOver = {}, opts = {}) {
  const key = await SigningKey.generate("ES256", "k1");
  const settings = cimdSettings({ issuer: "https://as.example.com", ...settingsOver });
  const metadata = validateDocument(CLIENT, doc({ token_endpoint_auth_method: "private_key_jwt", jwks_uri: JWKS_URI }), settings);
  const auth = new ClientAuthenticator(settings, { fetcher, ...opts });
  let n = 0;
  const form = async (now, k = key) => ({
    client_assertion_type: CLIENT_ASSERTION_TYPE,
    client_assertion: await encodeCompact({ alg: "ES256", kid: k.kid ?? "k1" }, { iss: CLIENT, sub: CLIENT, aud: "https://as.example.com", exp: now + 60, jti: `j${n++}` }, k),
  });
  const jwks = (keys = [key]) => ({ status: 200, body: JSON.stringify({ keys: keys.map((k) => ({ ...k.publicJwk(), kid: "k1" })) }), headers: {} });
  return { key, auth, metadata, form, jwks };
}

test("authenticate reports whether a credential was verified", async () => {
  const pub = validateDocument(CLIENT, doc(), SETTINGS);
  const auth = new ClientAuthenticator(SETTINGS, { fetcher: script() });
  const r = await auth.authenticate(new URLSearchParams({ client_id: CLIENT }), pub, { now: T0 });
  assert.deepEqual({ ...r }, { client_id: CLIENT, authenticated: false });
  const queue = [];
  const { auth: a2, metadata, form, jwks } = await clientSetup(async () => queue.shift());
  queue.push(jwks());
  assert.deepEqual({ ...(await a2.authenticate(await form(T0), metadata, { now: T0 })) }, { client_id: CLIENT, authenticated: true });
});

test("a public CIMD client cannot present an ID-JAG (pass client_id only when authenticated)", async () => {
  const pub = validateDocument(CLIENT, doc({ grant_types: ["urn:ietf:params:oauth:grant-type:jwt-bearer"] }), SETTINGS);
  const who = await new ClientAuthenticator(SETTINGS, { fetcher: script() }).authenticate(new URLSearchParams({ client_id: CLIENT }), pub, { now: T0 });
  const idp = await SigningKey.generate("ES256", "k");
  const v = new IdJagVerifier({
    issuer: "https://as.example.com",
    resources: ["https://mcp.example.com"],
    registrations: [{ id: "c", issuer: "https://idp.example.com", jwks: { keys: [idp.publicJwk()] }, policy: {} }],
  });
  const g = await signIdJag(idp, { issuer: "https://idp.example.com", subject: "alice", audience: "https://as.example.com", client_id: CLIENT, now: T0 });
  await rejectsWith(v.verify(g, { clientId: who.authenticated ? who.client_id : null, now: T0 }), "client_auth_required");
});

test("jwks_uri: a huge duplicate-kid set is refused cheaply, by size and by key count", async () => {
  const k = await SigningKey.generate("ES256", "a");
  const one = JSON.stringify({ ...k.publicJwk(), kid: "a" });
  const huge = `{"keys":[${Array(5000).fill(one).join(",")}]}`;
  const many = JSON.stringify({ keys: Array.from({ length: 17 }, (_, i) => ({ ...k.publicJwk(), kid: `k${i}` })) });
  const dup = JSON.stringify({ keys: [{ ...k.publicJwk(), kid: "a" }, { ...k.publicJwk(), kid: "a" }] });
  for (const body of [huge, many, dup]) {
    const f = script({ status: 200, body });
    const { auth, metadata, form } = await clientSetup(f);
    const start = performance.now();
    await rejectsWith(auth.authenticate(await form(T0), metadata, { now: T0 }), "client_assertion_invalid");
    await rejectsWith(auth.authenticate(await form(T0 + 1), metadata, { now: T0 + 1 }), "client_assertion_invalid");
    assert.ok(performance.now() - start < 1000);
    assert.equal(f.calls, 1); // rate-limited
  }
  // inline jwks: same limits
  const inline = (keys) => validateDocument(CLIENT, doc({ token_endpoint_auth_method: "private_key_jwt", jwks: { keys } }), SETTINGS);
  const { form } = await clientSetup(script());
  const auth = new ClientAuthenticator(SETTINGS, { fetcher: script() });
  for (const md of [inline(JSON.parse(many).keys), inline(JSON.parse(dup).keys)]) {
    await rejectsWith(auth.authenticate(await form(T0), md, { now: T0 }), "client_assertion_invalid");
  }
});

test("jwks_uri: refusals (special-use, oversize) are terminal, not keys_unavailable", async () => {
  for (const e of [new FetchRefused("the host resolves to a special-use address"), new FetchRefused("the document is larger than 16384 bytes"), new Error("odd")]) {
    const { auth, metadata, form } = await clientSetup(script(e));
    await rejectsWith(auth.authenticate(await form(T0), metadata, { now: T0 }), "client_assertion_invalid");
  }
});

for (const [name, gone] of [["404", { status: 404, body: "" }], ["an empty set", { status: 200, body: '{"keys":[]}' }], ["a 3xx", { status: 302, body: "" }]]) {
  test(`jwks_uri: after the cache TTL, ${name} drops the old key at once`, async () => {
    const queue = [];
    const { auth, metadata, form, jwks } = await clientSetup(async () => queue.shift());
    queue.push(jwks(), gone);
    await auth.authenticate(await form(T0), metadata, { now: T0 });
    await auth.authenticate(await form(T0 + 299), metadata, { now: T0 + 299 }); // cached (min_cache_ttl 300)
    await rejectsWith(auth.authenticate(await form(T0 + 300), metadata, { now: T0 + 300 }), "client_assertion_invalid");
    await rejectsWith(auth.authenticate(await form(T0 + 301), metadata, { now: T0 + 301 }), "client_assertion_invalid"); // rate-limited, still refused
    assert.equal(queue.length, 0);
  });
}

test("jwks_uri: Cache-Control sets the key cache TTL", async () => {
  const queue = [];
  const { auth, metadata, form, jwks } = await clientSetup(async () => queue.shift());
  queue.push({ ...jwks(), headers: { "cache-control": "max-age=1000" } }, { status: 404, body: "" });
  await auth.authenticate(await form(T0), metadata, { now: T0 });
  await auth.authenticate(await form(T0 + 999), metadata, { now: T0 + 999 });
  assert.equal(queue.length, 1);
  await rejectsWith(auth.authenticate(await form(T0 + 1000), metadata, { now: T0 + 1000 }), "client_assertion_invalid");
});

test("jwks_uri: a transient failure keeps old keys at most max_cache_ttl after the last success", async () => {
  let calls = 0;
  const { auth: a, metadata, form, jwks } = await clientSetup(async () => {
    calls++;
    if (calls === 1) return jwks();
    if (calls % 2) return { status: 503, body: "" };
    throw down();
  }, { max_cache_ttl: 3600 });
  await a.authenticate(await form(T0), metadata, { now: T0 });
  await a.authenticate(await form(T0 + 300), metadata, { now: T0 + 300 }); // refresh fails (503): old key
  await a.authenticate(await form(T0 + 3599), metadata, { now: T0 + 3599 });
  await assert.rejects(a.authenticate(await form(T0 + 3600), metadata, { now: T0 + 3600 }), (e) => e.reason === "keys_unavailable" && e.statusCode === 503);
  assert.ok(calls >= 3);
});

test("jwks_uri: an unknown kid refetches (rate-limited) and a fetch is shared", async () => {
  const other = await SigningKey.generate("ES256", "k2");
  let calls = 0;
  let release;
  const gate = new Promise((r) => (release = r));
  const setup = await clientSetup(async () => {
    calls++;
    await gate;
    return setup.jwks();
  });
  const { auth, metadata, form } = setup;
  const all = Promise.all([0, 1, 2].map(async () => auth.authenticate(await form(T0), metadata, { now: T0 })));
  release();
  await all;
  assert.equal(calls, 1);
  const unknown = async (now) => ({
    client_assertion_type: CLIENT_ASSERTION_TYPE,
    client_assertion: await encodeCompact({ alg: "ES256", kid: "k2" }, { iss: CLIENT, sub: CLIENT, aud: "https://as.example.com", exp: now + 60, jti: `u${now}` }, other),
  });
  await rejectsWith(auth.authenticate(await unknown(T0 + 30), metadata, { now: T0 + 30 }), "client_assertion_invalid");
  assert.equal(calls, 2);
  await rejectsWith(auth.authenticate(await unknown(T0 + 31), metadata, { now: T0 + 31 }), "client_assertion_invalid");
  assert.equal(calls, 2);
});

test("key-set limits apply to the exact keys member the parser reads", async () => {
  const k = await SigningKey.generate("ES256", "a");
  const seventeen = Array.from({ length: 17 }, (_, i) => ({ ...k.publicJwk(), kid: `k${i}` }));
  const dup = [{ ...k.publicJwk(), kid: "a" }, { ...k.publicJwk(), kid: "a" }];
  for (const body of [{ keys: seventeen, KEYS: [] }, { KEYS: [], keys: seventeen }, { keys: dup, Keys: [] }]) {
    const { auth, metadata, form } = await clientSetup(script({ status: 200, body: JSON.stringify(body) }));
    await rejectsWith(auth.authenticate(await form(T0), metadata, { now: T0 }), "client_assertion_invalid");
  }
});

test("jwks_uri: after a terminal failure the keys can be refetched once the rate limit passes", async () => {
  const other = await SigningKey.generate("ES256", "k2");
  const queue = [];
  const { auth, metadata, form, jwks } = await clientSetup(async () => queue.shift());
  const long = () => ({ ...jwks(), headers: { "cache-control": "max-age=86400" } });
  queue.push(long(), { status: 404, body: "" }, long());
  await auth.authenticate(await form(T0), metadata, { now: T0 });
  const unknown = {
    client_assertion_type: CLIENT_ASSERTION_TYPE,
    client_assertion: await encodeCompact({ alg: "ES256", kid: "k2" }, { iss: CLIENT, sub: CLIENT, aud: "https://as.example.com", exp: T0 + 100, jti: "u" }, other),
  };
  await rejectsWith(auth.authenticate(unknown, metadata, { now: T0 + 40 }), "client_assertion_invalid"); // refetch: 404, keys dropped
  await rejectsWith(auth.authenticate(await form(T0 + 41), metadata, { now: T0 + 41 }), "client_assertion_invalid"); // revoked, rate-limited
  assert.equal(queue.length, 1);
  assert.deepEqual({ ...(await auth.authenticate(await form(T0 + 70), metadata, { now: T0 + 70 })) }, { client_id: CLIENT, authenticated: true });
  assert.equal(queue.length, 0);
});
