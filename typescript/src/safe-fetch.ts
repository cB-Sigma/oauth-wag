/**
 * The SSRF-guarded GET of design-cimd.md sections 4 and 5 (Node only), and the RFC 6890
 * special-use address check. No Node module is loaded until a fetch runs, so importing this
 * module is safe on every runtime.
 */

import type { Fetcher, HttpResponse } from "./keys.js";

/** The fetch was refused for a terminal reason (special-use address, scheme, size, malformed HTTP). */
export class FetchRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FetchRefused";
  }
}

/**
 * A transient network failure: connection refused or reset, a temporary DNS failure. Injected
 * fetchers throw this (or {@link FetchTimeout}) for failures worth retrying; any other error is
 * treated as terminal (design-cimd.md section 5).
 */
export class FetchUnavailable extends Error {
  readonly code: string | undefined;
  constructor(message: string, code?: string) {
    super(message);
    this.name = "FetchUnavailable";
    this.code = code;
  }
}

/** Error codes of transient failures: refused/reset connections, temporary DNS failures, timeouts. */
const TRANSIENT_CODES = new Set([
  "ECONNREFUSED", "ECONNRESET", "EPIPE", "ECONNABORTED", "EAI_AGAIN", "ETIMEDOUT",
  "UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_BODY_TIMEOUT", "UND_ERR_SOCKET",
]);

function codeOf(e: unknown): string | undefined {
  if (typeof e !== "object" || e === null) return undefined;
  const code = (e as { code?: unknown }).code;
  if (typeof code === "string") return code;
  const cause = (e as { cause?: unknown }).cause;
  if (typeof cause === "object" && cause !== null && typeof (cause as { code?: unknown }).code === "string") return (cause as { code: string }).code;
  return undefined;
}

/**
 * Is a fetcher's rejection transient (design-cimd.md section 5)? Only {@link FetchUnavailable},
 * timeouts (`TimeoutError`) and errors whose code is a refused/reset connection, a temporary DNS
 * failure or a timeout. {@link FetchRefused} and anything unclassifiable are terminal.
 */
export function isTransientFetchError(e: unknown): boolean {
  if (typeof e !== "object" || e === null) return false;
  const name = (e as { name?: unknown }).name;
  if (e instanceof FetchRefused || name === "FetchRefused") return false;
  if (e instanceof FetchUnavailable || name === "FetchUnavailable" || name === "TimeoutError") return true;
  const code = codeOf(e);
  return code !== undefined && TRANSIENT_CODES.has(code);
}

/** The fetch passed its overall deadline (a transient failure). */
export class FetchTimeout extends Error {
  constructor(message = "fetch deadline exceeded") {
    super(message);
    this.name = "TimeoutError";
  }
}

// ------------------------------------------------------------------------------- addresses

export interface ParsedIp {
  /** 4 or 16 bytes; IPv4-mapped IPv6 (::ffff:a.b.c.d) is returned as its IPv4 address. */
  bytes: number[];
  v6: boolean;
  loopback: boolean;
}

const V4 = /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/;

function parseV4(s: string): number[] | null {
  const m = V4.exec(s);
  if (m === null) return null;
  const b = m.slice(1).map(Number);
  return b.every((x) => x <= 255) ? b : null;
}

function parseV6(text: string): number[] | null {
  let s = text;
  const pct = s.indexOf("%");
  if (pct >= 0) {
    if (pct === s.length - 1) return null;
    s = s.slice(0, pct);
  }
  if (!/^[0-9A-Fa-f:.]+$/.test(s)) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const groups = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    const items = part.split(":");
    for (let i = 0; i < items.length; i++) {
      const it = items[i]!;
      if (it.includes(".")) {
        if (i !== items.length - 1) return null;
        const v4 = parseV4(it);
        if (v4 === null) return null;
        out.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!);
      } else {
        if (!/^[0-9A-Fa-f]{1,4}$/.test(it)) return null;
        out.push(parseInt(it, 16));
      }
    }
    return out;
  };
  const head = groups(halves[0]!);
  const tail = halves.length === 2 ? groups(halves[1]!) : [];
  if (head === null || tail === null) return null;
  if (halves.length === 2 && halves[1]!.includes(".") && halves[0]!.includes(".")) return null;
  if (halves.length === 1 && head.length !== 8) return null;
  if (halves.length === 2 && head.length + tail.length > 7) return null;
  const all = [...head, ...new Array(8 - head.length - tail.length).fill(0), ...tail];
  const bytes: number[] = [];
  for (const g of all) bytes.push(g >> 8, g & 0xff);
  return bytes;
}

/** Parse an IPv4 or IPv6 address (without brackets; an IPv6 zone `%id` is allowed). */
export function parseIp(text: string): ParsedIp | null {
  const v4 = parseV4(text);
  if (v4 !== null) return { bytes: v4, v6: false, loopback: v4[0] === 127 };
  const v6 = parseV6(text);
  if (v6 === null) return null;
  if (v6.slice(0, 10).every((b) => b === 0) && v6[10] === 0xff && v6[11] === 0xff) {
    const b = v6.slice(12); // ::ffff:0:0/96 is checked as the embedded IPv4 address
    return { bytes: b, v6: false, loopback: b[0] === 127 };
  }
  return { bytes: v6, v6: true, loopback: v6.slice(0, 15).every((b) => b === 0) && v6[15] === 1 };
}

function net(cidr: string): [number[], number] {
  const [addr, len] = cidr.split("/");
  const p = parseV4(addr!) ?? parseV6(addr!);
  if (p === null) throw new Error(cidr);
  return [p, Number(len)];
}

const SPECIAL_V4 = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
  "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
  "224.0.0.0/4", "240.0.0.0/4",
].map(net);
const SPECIAL_V6 = [
  "::/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
  "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
].map(net);

function inNet(bytes: number[], [prefix, len]: [number[], number]): boolean {
  for (let i = 0; i < len; i++) {
    const bit = (b: number[]) => (b[i >> 3]! >> (7 - (i & 7))) & 1;
    if (bit(bytes) !== bit(prefix)) return false;
  }
  return true;
}

/**
 * True if `ip` is in an RFC 6890 special-use range (design-cimd.md section 4). IPv4-mapped IPv6
 * addresses are checked as the embedded IPv4 address.
 * @throws TypeError if `ip` is not an IP address.
 */
export function isSpecialUse(ip: string): boolean {
  const p = typeof ip === "string" ? parseIp(ip) : null;
  if (p === null) throw new TypeError(`not an IP address: ${JSON.stringify(String(ip).slice(0, 64))}`);
  return (p.v6 ? SPECIAL_V6 : SPECIAL_V4).some((n) => inNet(p.bytes, n));
}

export function isLoopbackName(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost");
}

// ------------------------------------------------------------------------------- runtime

/** True on Node.js itself (not Deno, Bun or an edge runtime with Node compatibility). */
export function isNodeRuntime(): boolean {
  const g = globalThis as Record<string, unknown> & {
    process?: { versions?: { node?: unknown }; release?: { name?: unknown } };
    navigator?: { userAgent?: unknown };
  };
  if (g.Deno !== undefined || g.Bun !== undefined) return false;
  if (typeof g.process?.versions?.node !== "string" || g.process?.release?.name !== "node") return false;
  const ua = g.navigator?.userAgent;
  return typeof ua !== "string" || ua.startsWith("Node.js");
}

// ------------------------------------------------------------------------------- Node fetcher

export interface SafeFetcherOptions {
  /** Maximum body bytes (default 5120). */
  maxBytes?: number;
  /** Overall deadline in seconds for DNS, connect, TLS, headers and body (default 5). */
  timeout?: number;
  /** Development only: allow localhost/loopback hosts and addresses, and http for them. */
  allowLoopback?: boolean;
  /** Resolve a host name to every address (A and AAAA). Default: `dns.lookup(host, {all: true})`. */
  resolve?: (host: string) => Promise<readonly string[]>;
  /** Extra trusted CA certificates (PEM), for tests. */
  ca?: string | readonly string[];
}

interface NodeIncoming {
  statusCode?: number;
  headers: Record<string, string | string[] | undefined>;
  on(ev: "data", f: (chunk: Uint8Array) => void): unknown;
  on(ev: "end" | "close", f: () => void): unknown;
  on(ev: "error", f: (e: Error) => void): unknown;
  destroy(e?: Error): void;
}
interface NodeRequest {
  on(ev: "error", f: (e: Error & { code?: string }) => void): unknown;
  end(): void;
  destroy(e?: Error): void;
}
interface NodeHttp {
  request(options: Record<string, unknown>, cb: (res: NodeIncoming) => void): NodeRequest;
}
interface NodeDns {
  promises: { lookup(host: string, opts: { all: true; verbatim: boolean }): Promise<{ address: string; family: number }[]> };
}
type LookupCallback = (err: Error | null, address?: string | { address: string; family: number }[], family?: number) => void;

let nodeModules: Promise<{ http: NodeHttp; https: NodeHttp; dns: NodeDns }> | undefined;

function loadNode(): Promise<{ http: NodeHttp; https: NodeHttp; dns: NodeDns }> {
  // Variable specifiers: never resolved by bundlers or type-checked against @types/node.
  const spec = (m: string) => `node:${m}`;
  nodeModules ??= Promise.all([import(spec("http")), import(spec("https")), import(spec("dns"))]).then(([http, https, dns]) => ({
    http: http as NodeHttp,
    https: https as NodeHttp,
    dns: dns as NodeDns,
  }));
  return nodeModules;
}

/**
 * A GET with the SSRF guard of design-cimd.md sections 4 and 5, for Node.
 *
 * Resolves the host once (in a custom `lookup`), refuses the fetch if **any** address is
 * special-use (loopback only with `allowLoopback`; then a `localhost` name must resolve only to
 * loopback addresses), and lets Node connect only to the checked addresses: no second resolution,
 * no proxy, no connection reuse. TLS SNI and certificate verification use the host name. Sends
 * `Accept: application/json` and `Accept-Encoding: identity`, no cookies or credentials, follows no redirects (the 3xx status is
 * returned), reads at most `maxBytes`, and destroys the socket when `timeout` passes, whatever
 * stage the exchange is in.
 *
 * Rejects with {@link FetchRefused} for terminal failures (special-use addresses, size, malformed
 * HTTP, TLS certificate errors, anything unclassifiable), {@link FetchUnavailable} for refused or
 * reset connections and temporary DNS failures, and {@link FetchTimeout} at the deadline.
 *
 * @throws Error when called outside Node (Deno, Bun and edge runtimes need their own fetcher).
 */
export function createSafeFetcher(opts: SafeFetcherOptions = {}): Fetcher {
  if (!isNodeRuntime()) {
    throw new Error("createSafeFetcher runs on Node only; inject a fetcher that refuses special-use addresses on this runtime");
  }
  const o = {
    maxBytes: opts.maxBytes ?? 5120,
    timeoutMs: (opts.timeout ?? 5) * 1000,
    allowLoopback: opts.allowLoopback ?? false,
    resolve: opts.resolve,
    ca: opts.ca,
  };
  if (!(Number.isInteger(o.maxBytes) && o.maxBytes >= 1)) throw new TypeError("maxBytes must be a positive integer");
  if (!(o.timeoutMs > 0 && Number.isFinite(o.timeoutMs))) throw new TypeError("timeout must be a positive number of seconds");
  return (url) => safeFetch(url, o);
}

interface Resolved {
  maxBytes: number;
  timeoutMs: number;
  allowLoopback: boolean;
  resolve: SafeFetcherOptions["resolve"];
  ca: SafeFetcherOptions["ca"];
}

function checkAddresses(host: string, addrs: readonly string[], allowLoopback: boolean): void {
  if (addrs.length === 0) throw new FetchRefused(`${host} did not resolve`);
  for (const a of addrs) {
    const ip = typeof a === "string" ? parseIp(a) : null;
    if (ip === null) throw new FetchRefused("the resolver returned something that is not an IP address");
    if (isLoopbackName(host) && !ip.loopback) throw new FetchRefused("localhost resolves to a non-loopback address");
    if (isSpecialUse(a) && !(allowLoopback && ip.loopback)) throw new FetchRefused("the host resolves to a special-use address");
  }
}

async function safeFetch(url: string, o: Resolved): Promise<HttpResponse> {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new FetchRefused("not a fetchable URL");
  }
  if (typeof url !== "string" || url.includes("#") || u.username || u.password || !u.hostname) throw new FetchRefused("not a fetchable URL");
  const host = u.hostname.toLowerCase().replace(/^\[(.*)\]$/, "$1");
  const literal = parseIp(host);
  const loopbackHost = isLoopbackName(host) || (literal !== null && literal.loopback);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && o.allowLoopback && loopbackHost)) {
    throw new FetchRefused("only https URLs are fetched");
  }
  if (isLoopbackName(host) && !o.allowLoopback) throw new FetchRefused("localhost is never fetched");
  if (literal !== null) checkAddresses(host, [host], o.allowLoopback); // Node never calls lookup for IP literals
  const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
  const mods = await loadNode();
  const resolve = o.resolve ?? (async (h: string) => (await mods.dns.promises.lookup(h, { all: true, verbatim: true })).map((a) => a.address));

  return new Promise<HttpResponse>((resolvePromise, rejectPromise) => {
    let done = false;
    let req: NodeRequest | undefined;
    let res: NodeIncoming | undefined;
    let refusal: FetchRefused | undefined;
    const finish = (err: Error | undefined, value?: HttpResponse) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (err) {
        res?.destroy();
        req?.destroy();
        rejectPromise(err);
      } else {
        resolvePromise(value!);
      }
    };
    // Hard deadline for the whole exchange: destroy the socket whatever stage it is in.
    const timer = setTimeout(() => finish(new FetchTimeout()), o.timeoutMs);

    const lookup = (_hostname: string, options: { all?: boolean } | number | undefined, callback: LookupCallback) => {
      // Call back at most once: if the callback throws inside .then, .catch must not call it again.
      let called = false;
      const cb: LookupCallback = (...args) => {
        called = true;
        callback(...args);
      };
      resolve(host).then(
        (addrs) => {
          checkAddresses(host, addrs, o.allowLoopback);
          const list = addrs.map((a) => ({ address: a.split("%")[0]!, family: a.includes(":") ? 6 : 4 }));
          if (typeof options === "object" && options?.all) cb(null, list);
          else cb(null, list[0]!.address, list[0]!.family);
        },
      ).catch((e: unknown) => {
        if (called) return; // the callback itself threw: it has had its answer
        const err = e instanceof Error ? e : new Error(String(e));
        refusal = isTransientFetchError(err) ? undefined : err instanceof FetchRefused ? err : new FetchRefused(`resolving the host failed (${codeOf(err) ?? err.name})`);
        cb(err);
      });
    };

    const mod = u.protocol === "https:" ? mods.https : mods.http;
    const options: Record<string, unknown> = {
      method: "GET",
      hostname: host,
      port,
      path: `${u.pathname}${u.search}`,
      // identity: compressed bodies are never requested or decoded, so maxBytes counts network bytes.
      headers: { accept: "application/json", "accept-encoding": "identity", "user-agent": "oauth-wag" },
      agent: false,
      lookup,
    };
    if (u.protocol === "https:") {
      if (literal === null) options.servername = host;
      if (o.ca !== undefined) options.ca = o.ca;
    }
    try {
      req = mod.request(options, (r) => {
        res = r;
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(r.headers)) if (v !== undefined) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
        const status = r.statusCode ?? 0;
        if (status !== 200) {
          r.destroy();
          finish(undefined, { status, body: "", headers });
          return;
        }
        const length = headers["content-length"];
        if (length !== undefined && /^[0-9]+$/.test(length) && Number(length) > o.maxBytes) {
          finish(new FetchRefused(`the document is larger than ${o.maxBytes} bytes`));
          return;
        }
        const chunks: Uint8Array[] = [];
        let size = 0;
        r.on("data", (chunk) => {
          size += chunk.length;
          if (size > o.maxBytes) finish(new FetchRefused(`the document is larger than ${o.maxBytes} bytes`));
          else chunks.push(chunk);
        });
        r.on("error", (e) => finish(classify(e, refusal)));
        r.on("end", () => {
          const body = new Uint8Array(size);
          let off = 0;
          for (const c of chunks) {
            body.set(c, off);
            off += c.length;
          }
          finish(undefined, { status, body, headers });
        });
        r.on("close", () => finish(new FetchUnavailable("connection closed before the body ended", "ECONNRESET")));
      });
    } catch (e) {
      finish(e instanceof Error ? new FetchRefused(e.message) : new FetchRefused("invalid request"));
      return;
    }
    req.on("error", (e) => finish(classify(e, refusal)));
    req.end();
  });
}

/**
 * Refusals from the lookup stay terminal; refused/reset connections and temporary DNS failures are
 * {@link FetchUnavailable}; everything else (malformed HTTP, TLS certificate failures, unknown
 * errors) is a terminal {@link FetchRefused} (design-cimd.md section 5).
 */
function classify(e: Error & { code?: string }, refusal: FetchRefused | undefined): Error {
  if (refusal !== undefined) return refusal;
  if (e instanceof FetchRefused || e instanceof FetchUnavailable || e instanceof FetchTimeout) return e;
  const code = codeOf(e);
  if (isTransientFetchError(e)) return new FetchUnavailable(`network failure (${code ?? e.name})`, code);
  if (code !== undefined && code.startsWith("HPE_")) return new FetchRefused(`malformed HTTP response (${code})`);
  const refused = new FetchRefused(`fetch failed (${code ?? e.name}): ${String(e.message).slice(0, 200)}`);
  (refused as FetchRefused & { code?: string }).code = code;
  return refused;
}
