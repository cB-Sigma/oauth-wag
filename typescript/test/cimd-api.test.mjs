// CIMD behaviour the vectors cannot express: Resolver caching, the Node safe fetcher, settings.
// No real network: resolvers are injected, and the only servers listen on 127.0.0.1.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ConfigError, WagError, errorResponse } from "../dist/index.js";
import { FetchRefused, Resolver, cimdSettings, createSafeFetcher, isSpecialUse } from "../dist/cimd.js";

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
  for (const outcome of [new Error("down"), Object.assign(new Error("t"), { name: "TimeoutError" }), { status: 502, body: "" }]) {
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
  const f = script(ok(), new Error("down"));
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
  const f = script(ok(), { status: 404, body: "" }, new Error("down"));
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
  const dnsDown = createSafeFetcher({ resolve: async () => { throw new Error("ENOTFOUND"); } });
  await rejectsWith(new Resolver(SETTINGS, { fetcher: dnsDown }).resolve(CLIENT, { now: 0 }), "client_metadata_unavailable");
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
        await assert.rejects(f(url), (e) => !(e instanceof FetchRefused) && /altname|ERR_TLS_CERT|certificate/i.test(`${e.code} ${e.message}`));
      }
    }, tls);
  });
}
