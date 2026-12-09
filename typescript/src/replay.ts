/** Single-use `jti` stores: one atomic "insert if absent with TTL" operation. */

import { utf8 } from "./b64.js";

export interface ReplayStore {
  /** Insert `key` for `ttl` seconds. Resolves true if inserted, false if already present. Errors must reject. */
  insertIfAbsent(key: string, ttl: number): Promise<boolean>;
}

/**
 * Store key for (issuer, tenant pin, jti); identical in every oauth-wag language:
 * "oauth-wag:jti:" + hex(SHA-256(n(issuer) + n(claim) + n(value) + n(jti))), where n(x) is the
 * netstring "<UTF-8 byte length>:<bytes>," and "~" for an absent tenant.
 */
export async function replayKey(
  issuer: string,
  tenantClaim: string | null,
  tenantValue: string | null,
  jti: string,
): Promise<string> {
  return "oauth-wag:jti:" + (await netstringDigest(issuer, tenantClaim, tenantValue, jti));
}

/** hex(SHA-256) over the netstrings of the parts' UTF-8 bytes, "~" for null. */
export async function netstringDigest(...items: (string | null)[]): Promise<string> {
  const parts: Uint8Array[] = [];
  for (const p of items) {
    if (p === null) parts.push(utf8.encode("~"));
    else {
      const b = utf8.encode(p);
      parts.push(utf8.encode(`${b.length}:`), b, utf8.encode(","));
    }
  }
  const all = new Uint8Array(parts.reduce((n, b) => n + b.length, 0));
  let off = 0;
  for (const b of parts) {
    all.set(b, off);
    off += b.length;
  }
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", all as BufferSource));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** In-process store; correct only when one process verifies grants. Refuses (throws) when full. */
export class MemoryReplayStore implements ReplayStore {
  private readonly expiry = new Map<string, number>();
  constructor(
    private readonly maxEntries = 1_000_000,
    private readonly clock: () => number = () => performance.now() / 1000,
  ) {}

  private purge(now: number): void {
    for (const [k, exp] of this.expiry) if (exp <= now) this.expiry.delete(k);
  }

  async insertIfAbsent(key: string, ttl: number): Promise<boolean> {
    const now = this.clock();
    if (this.expiry.size >= this.maxEntries || this.expiry.size % 1024 === 0) this.purge(now);
    const exp = this.expiry.get(key);
    if (exp !== undefined && exp > now) return false;
    if (this.expiry.size >= this.maxEntries) throw new Error("replay store is full");
    this.expiry.set(key, now + Math.max(1, Math.floor(ttl)));
    return true;
  }

  get size(): number {
    this.purge(this.clock());
    return this.expiry.size;
  }
}

/** Minimal client shape: node-redis v4+ (`set(key, value, {NX: true, EX: ttl})`). */
export interface NodeRedisLike {
  set(key: string, value: string, options: { NX: true; EX: number }): Promise<unknown>;
}

/** Minimal client shape: ioredis (`set(key, value, "EX", ttl, "NX")`). */
export interface IoRedisLike {
  set(key: string, value: string, ex: "EX", ttl: number, nx: "NX"): Promise<unknown>;
}

/** Redis store using `SET key 1 NX EX ttl`, for node-redis or ioredis clients. */
export class RedisReplayStore implements ReplayStore {
  constructor(
    private readonly client: NodeRedisLike | IoRedisLike,
    private readonly flavor: "node-redis" | "ioredis" = "node-redis",
  ) {}

  async insertIfAbsent(key: string, ttl: number): Promise<boolean> {
    const ex = Math.max(1, Math.floor(ttl));
    const r =
      this.flavor === "ioredis"
        ? await (this.client as IoRedisLike).set(key, "1", "EX", ex, "NX")
        : await (this.client as NodeRedisLike).set(key, "1", { NX: true, EX: ex });
    return r === "OK";
  }
}
