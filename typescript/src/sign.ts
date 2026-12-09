/** Issuing Workload Authorization Grants (the Workload Identity Provider side). */

import { b64uEncode } from "./b64.js";
import { checkIssuerUrl } from "./config.js";
import { SignError } from "./errors.js";
import { encodeCompact, type Jwk, type SigningKey } from "./jose.js";

export const RESERVED_CLAIMS = new Set(["iss", "sub", "aud", "iat", "exp", "nbf", "jti", "cnf"]);
export const MAX_TTL = 3600;
export const MAX_NICKNAME = 64;

export interface SignOptions {
  /** The Workload Identity Provider's issuer identifier (https). */
  issuer: string;
  /** The agent identifier: opaque, unique, never reassigned. */
  subject: string;
  /** The authorization server's issuer identifier. A one-element array is kept as an array. */
  audience: string | readonly string[];
  /** Lifetime in seconds, 1..3600 (default 60). */
  ttl?: number;
  /** Issue time, Unix seconds. */
  now?: number;
  /** Unique grant id; 128 random bits by default. */
  jti?: string;
  scope?: string;
  /** Display name (≤ 64 characters; never used for authorization). */
  nickname?: string;
  /** Further claims (e.g. a tenant claim). Registered claims and cnf cannot be set here. */
  claims?: Record<string, unknown>;
}

/** Sign a Workload Authorization Grant (`typ: oauth-wag+jwt`). */
export async function sign(key: SigningKey, o: SignOptions): Promise<string> {
  try {
    checkIssuerUrl(o.issuer);
  } catch (e) {
    throw new SignError((e as Error).message);
  }
  if (typeof o.subject !== "string" || o.subject.length === 0) throw new SignError("subject must be a non-empty string");
  let aud: string | string[];
  if (typeof o.audience === "string") aud = o.audience;
  else {
    aud = [...o.audience];
    if (aud.length !== 1 || typeof aud[0] !== "string") throw new SignError("audience must be a single value");
  }
  if ((typeof aud === "string" && !aud) || (Array.isArray(aud) && !aud[0])) throw new SignError("audience must be non-empty");
  const ttl = o.ttl ?? 60;
  if (!Number.isInteger(ttl) || ttl <= 0 || ttl > MAX_TTL) throw new SignError(`ttl must be between 1 and ${MAX_TTL} seconds`);
  if (o.jti !== undefined && (typeof o.jti !== "string" || o.jti.length === 0)) throw new SignError("jti must be a non-empty string");
  if (o.scope !== undefined && typeof o.scope !== "string") throw new SignError("scope must be a string");
  if (o.now !== undefined && !Number.isFinite(o.now)) throw new SignError("now must be a finite number");
  if (o.nickname !== undefined && (typeof o.nickname !== "string" || [...o.nickname].length > MAX_NICKNAME)) {
    throw new SignError(`nickname must be at most ${MAX_NICKNAME} characters`);
  }
  const extra = { ...(o.claims ?? {}) };
  if (Object.prototype.hasOwnProperty.call(extra, "__proto__")) throw new SignError("claims cannot set __proto__");
  const bad = Object.keys(extra).filter((k) => RESERVED_CLAIMS.has(k));
  if (bad.length > 0) throw new SignError(`claims cannot set ${bad.sort().join(", ")}`);
  if ("scope" in extra || "nickname" in extra) throw new SignError("pass scope and nickname as options");
  const iat = Math.floor(o.now ?? Date.now() / 1000);
  const payload: Jwk = {
    iss: o.issuer,
    sub: o.subject,
    aud,
    iat,
    exp: iat + ttl,
    jti: o.jti ?? b64uEncode(globalThis.crypto.getRandomValues(new Uint8Array(16))),
  };
  if (o.scope !== undefined) payload.scope = o.scope;
  if (o.nickname !== undefined) payload.nickname = o.nickname;
  Object.assign(payload, extra);
  const header: Jwk = { typ: "oauth-wag+jwt", alg: key.alg };
  if (key.kid !== undefined) header.kid = key.kid;
  try {
    return await encodeCompact(header, payload, key);
  } catch (e) {
    if (e instanceof Error && e.message === "non-finite number") throw new SignError("claims must be JSON (no NaN or Infinity)");
    throw e;
  }
}
