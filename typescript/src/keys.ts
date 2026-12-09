/** Key sources: inline JWK Sets, jwks_uri, and OIDC / RFC 8414 discovery, with caching. */

import { utf8Strict } from "./b64.js";
import { checkIssuerUrl, type ResolvedRegistration } from "./config.js";
import { JoseError } from "./errors.js";
import { parseJwks, type PublicKey } from "./jose.js";

export const MAX_DOCUMENT_BYTES = 1 << 20;
export const FETCH_TIMEOUT_MS = 5000;

export interface HttpResponse {
  status: number;
  body: Uint8Array | string;
  /** Response headers, names in lower case (optional; CIMD reads `cache-control`). */
  headers?: Readonly<Record<string, string>>;
}

export type Fetcher = (url: string) => Promise<HttpResponse>;

/** GET over https with no redirects, a 5 s timeout and a 1 MiB limit, using global fetch. */
export const defaultFetcher: Fetcher = async (url) => {
  if (!url.startsWith("https://")) throw new Error("only https URLs are fetched");
  return get(url);
};

/**
 * Development only (ID-JAG `allowLoopback`, D-I7): {@link defaultFetcher} that also GETs
 * `http://localhost`, `http://127.0.0.1` and `http://[::1]` URLs. Every other non-https URL is
 * refused before any network access. On Node, loopback http goes through `node:http` directly
 * (never through a proxy configured by `NODE_USE_ENV_PROXY`/`HTTP_PROXY`), with no redirects,
 * the 5 s deadline and the 1 MiB cap; other runtimes use global `fetch` (make sure no proxy
 * applies to loopback there).
 */
export const loopbackFetcher: Fetcher = async (url) => {
  if (url.startsWith("https://")) return get(url);
  try {
    checkIssuerUrl(url, "url", true);
  } catch {
    throw new Error("only https URLs and http loopback URLs are fetched");
  }
  const { createSafeFetcher, isNodeRuntime } = await import("./safe-fetch.js");
  if (!isNodeRuntime()) return get(url);
  loopbackDirect ??= createSafeFetcher({
    allowLoopback: true,
    maxBytes: MAX_DOCUMENT_BYTES,
    timeout: FETCH_TIMEOUT_MS / 1000,
  });
  return loopbackDirect(url);
};

let loopbackDirect: Fetcher | undefined;

async function get(url: string): Promise<HttpResponse> {
  const res = await fetch(url, {
    redirect: "manual",
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (res.status !== 200 || !res.body) {
    await res.body?.cancel();
    return { status: res.status, body: "" };
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_DOCUMENT_BYTES) {
      await reader.cancel();
      throw new Error("document too large");
    }
    chunks.push(value);
  }
  const body = new Uint8Array(size);
  let off = 0;
  for (const c of chunks) {
    body.set(c, off);
    off += c.length;
  }
  return { status: 200, body };
}

/** OIDC: append to the issuer; RFC 8414: insert before the path. One terminating "/" is removed. */
export function discoveryUrl(issuer: string, kind: "openid" | "oauth"): string {
  if (kind === "openid") return (issuer.endsWith("/") ? issuer.slice(0, -1) : issuer) + "/.well-known/openid-configuration";
  const u = new URL(issuer);
  const path = u.pathname.endsWith("/") ? u.pathname.slice(0, -1) : u.pathname; // RFC 8414 3.1
  return `${u.protocol}//${u.host}/.well-known/oauth-authorization-server${path}`;
}

class Unavailable extends Error {}

/** `fetcher(url)`, rejecting with Unavailable if it has not settled within `ms`. */
async function fetchWithDeadline(fetcher: Fetcher, url: string, ms: number): Promise<HttpResponse> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Unavailable(`fetch did not complete within ${ms} ms`)), ms);
  });
  try {
    return await Promise.race([Promise.resolve().then(() => fetcher(url)), deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/** Where a key source reads keys from: the key fields of a registration. */
export type KeySourceConfig = Pick<ResolvedRegistration, "issuer" | "jwks" | "jwks_uri" | "discovery">;

function json(resp: HttpResponse, what: string): unknown {
  if (resp.status !== 200) throw new Unavailable(`${what} returned HTTP ${resp.status}`);
  const bytes = typeof resp.body === "string" ? new TextEncoder().encode(resp.body) : resp.body;
  if (bytes.length > MAX_DOCUMENT_BYTES) throw new Unavailable(`${what} is too large`);
  let text: string;
  try {
    text = utf8Strict.decode(bytes);
  } catch {
    throw new Unavailable(`${what} is not UTF-8`);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new Unavailable(`${what} is not JSON`);
  }
}

/**
 * Keys for one registration. Refreshed when older than cacheTtl or on an unknown kid; every
 * refresh attempt (successful or not) starts a refetchInterval with no other attempt; a failed or
 * rate-limited refresh keeps the last good keys.
 */
export class KeySource {
  private keys: PublicKey[] | undefined;
  private fetchedAt: number | undefined;
  private attemptedAt: number | undefined;
  private staticKeys: Promise<PublicKey[]> | undefined;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(
    readonly reg: KeySourceConfig,
    private readonly cacheTtl: number,
    private readonly refetchInterval: number,
    /** Deadline for each fetch, so an injected fetcher that never settles cannot stall later refreshes. */
    private readonly fetchDeadlineMs: number = FETCH_TIMEOUT_MS,
    /** ID-JAG development option: a discovery document may name an http loopback jwks_uri. */
    private readonly allowLoopback = false,
  ) {
    if (reg.jwks !== undefined) this.staticKeys = parseJwks(reg.jwks);
  }

  private urls(): [string | undefined, string | undefined] {
    if (this.reg.discovery !== undefined) return [discoveryUrl(this.reg.issuer, this.reg.discovery), undefined];
    return [undefined, this.reg.jwks_uri];
  }

  private unavailable(why: string): JoseError {
    return new JoseError("keys_unavailable", `cannot load keys for ${this.reg.issuer}: ${why}`);
  }

  /** Attempt a refresh; returns the error instead of throwing. */
  private async refresh(fetcher: Fetcher, now: number): Promise<JoseError | undefined> {
    this.attemptedAt = now;
    const fetch = (url: string) => fetchWithDeadline(fetcher, url, this.fetchDeadlineMs);
    let [disc, jwksUri] = this.urls();
    try {
      if (disc !== undefined) {
        const doc = json(await fetch(disc), "discovery document");
        if (typeof doc !== "object" || doc === null || Array.isArray(doc)) throw new Unavailable("discovery document is not a JSON object");
        const d = doc as Record<string, unknown>;
        if (d.issuer !== this.reg.issuer) throw new Unavailable("discovery document issuer does not match the registration");
        try {
          checkIssuerUrl(d.jwks_uri, "jwks_uri", this.allowLoopback, true);
        } catch {
          throw new Unavailable("discovery document has no https jwks_uri");
        }
        jwksUri = d.jwks_uri as string;
      }
      const set = json(await fetch(jwksUri as string), "JWK Set");
      let keys: PublicKey[];
      try {
        keys = await parseJwks(set);
      } catch {
        throw new Unavailable("key endpoint did not return a JWK Set");
      }
      this.keys = keys;
      this.fetchedAt = now;
      return undefined;
    } catch (e) {
      return this.unavailable(e instanceof Unavailable ? e.message : ((e as Error)?.name ?? "error"));
    }
  }

  private stale(now: number): boolean {
    return this.fetchedAt === undefined || now - this.fetchedAt >= this.cacheTtl;
  }

  private mayAttempt(now: number): boolean {
    return this.attemptedAt === undefined || now - this.attemptedAt >= this.refetchInterval;
  }

  private select(kid: string | undefined, alg: string): PublicKey[] | undefined {
    const keys = this.keys ?? [];
    if (kid === undefined) {
      const fit = keys.filter((k) => k.fits(alg));
      return fit.length === 1 ? fit : [];
    }
    const named = keys.filter((k) => k.kid === kid);
    if (named.length === 0) return undefined;
    return named.filter((k) => k.fits(alg));
  }

  private found(cands: PublicKey[] | undefined, kid: string | undefined): PublicKey[] {
    if (!cands || cands.length === 0) {
      const what = kid !== undefined ? `kid ${JSON.stringify(kid.slice(0, 64))}` : "exactly one key for this alg (no kid)";
      throw new JoseError("key_not_found", `the registration has no usable key matching ${what}`);
    }
    return cands;
  }

  async keysFor(kid: string | undefined, alg: string, now: number, fetch: Fetcher): Promise<PublicKey[]> {
    if (this.staticKeys) {
      this.keys = await this.staticKeys;
      return this.found(this.select(kid, alg), kid);
    }
    // Fresh keys that know this kid: never wait for a refresh in progress.
    if (this.keys !== undefined && !this.stale(now)) {
      const cands = this.select(kid, alg);
      if (cands !== undefined) return this.found(cands, kid);
    }
    // Serialize refreshes so concurrent requests share one fetch.
    const run = this.queue.then(async () => {
      let err: JoseError | undefined;
      if (this.stale(now) && this.mayAttempt(now)) err = await this.refresh(fetch, now);
      if (this.keys === undefined) throw err ?? this.unavailable("no successful fetch yet (retry later)");
      let cands = this.select(kid, alg);
      if (cands === undefined && this.mayAttempt(now)) {
        err = await this.refresh(fetch, now);
        if (err) throw err;
        cands = this.select(kid, alg);
      }
      return this.found(cands, kid);
    });
    this.queue = run.catch(() => undefined);
    return run;
  }
}
