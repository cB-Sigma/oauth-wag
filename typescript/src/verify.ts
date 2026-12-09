/** The Workload Authorization Grant verifier. Implements docs/design.md section 4. */

import { checkIssuerUrl, checkUnambiguous, resolveRegistration, type Registration, type ResolvedRegistration } from "./config.js";
import { ConfigError, JoseError, WagError } from "./errors.js";
import { isSupportedAlg, parseCompact, verifySignature, type Alg, type ParsedJws } from "./jose.js";
import { defaultFetcher, KeySource, type Fetcher } from "./keys.js";
import { MemoryReplayStore, replayKey, type ReplayStore } from "./replay.js";

export const WAG_TYP = "oauth-wag+jwt";
export const MAX_CLOCK_SKEW = 60;

/** The identity to key agent records on: never `subject` alone. */
export interface AgentKey {
  issuer: string;
  tenant: string | null;
  subject: string;
}

/** A Workload Authorization Grant that passed every check. */
export interface VerifiedGrant {
  agent: AgentKey;
  /** Granted scope (space-separated); may be empty. */
  scope: string;
  scopes: string[];
  claims: Readonly<Record<string, unknown>>;
  registration: string;
  jti: string;
  expiresAt: number;
  resource: string | null;
  nickname: string | null;
}

export interface VerifierOptions {
  /** This authorization server's issuer identifier: the accepted `aud`. */
  issuer: string;
  registrations: readonly Registration[];
  /** Defaults to an in-memory store (single process only). */
  replayStore?: ReplayStore;
  /** If set, also accepted as `aud`. */
  tokenEndpoint?: string;
  /** Seconds, default 30, max 60. */
  clockSkew?: number;
  /** Max `exp - iat` in seconds, default 300. */
  maxLifetime?: number;
  requireResource?: boolean;
  keyCacheTtl?: number;
  keyRefetchInterval?: number;
  fetcher?: Fetcher;
  /** Current Unix time in seconds. */
  clock?: () => number;
}

export interface VerifyRequest {
  resource?: string | null;
  scope?: string | null;
  /** Override the clock (Unix seconds). */
  now?: number;
}

/** Shape used by the test vectors and config files. */
export interface VerifierConfig {
  issuer: string;
  token_endpoint?: string | null;
  clock_skew?: number;
  max_lifetime?: number;
  require_resource?: boolean;
  key_cache_ttl?: number;
  key_refetch_interval?: number;
}

export const has = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

export class Verifier {
  readonly issuer: string;
  readonly tokenEndpoint: string | undefined;
  readonly clockSkew: number;
  readonly maxLifetime: number;
  readonly requireResource: boolean;
  private readonly regs: ResolvedRegistration[];
  private readonly sources = new Map<string, KeySource>();
  private readonly replayStore: ReplayStore;
  private readonly fetcher: Fetcher;
  private readonly clock: () => number;

  /** @throws ConfigError if the configuration is unsafe (see docs/design.md). */
  constructor(opts: VerifierOptions) {
    if (typeof opts?.issuer !== "string") throw new ConfigError("issuer_invalid", "issuer is required");
    try {
      checkIssuerUrl(opts.issuer, "issuer", true);
      if (opts.tokenEndpoint !== undefined) checkIssuerUrl(opts.tokenEndpoint, "token_endpoint", true);
    } catch (e) {
      throw new ConfigError("issuer_invalid", (e as Error).message);
    }
    this.issuer = opts.issuer;
    this.tokenEndpoint = opts.tokenEndpoint;
    this.clockSkew = opts.clockSkew ?? 30;
    this.maxLifetime = opts.maxLifetime ?? 300;
    this.requireResource = opts.requireResource ?? false;
    if (!(Number.isInteger(this.clockSkew) && this.clockSkew >= 0 && this.clockSkew <= MAX_CLOCK_SKEW)) {
      throw new ConfigError("verifier_invalid", `clockSkew must be an integer between 0 and ${MAX_CLOCK_SKEW}`);
    }
    if (!(Number.isInteger(this.maxLifetime) && this.maxLifetime > 0)) {
      throw new ConfigError("verifier_invalid", "maxLifetime must be a positive integer");
    }
    const cacheTtl = opts.keyCacheTtl ?? 300;
    const refetch = opts.keyRefetchInterval ?? 30;
    for (const [name, v] of [["keyCacheTtl", cacheTtl], ["keyRefetchInterval", refetch]] as const) {
      if (!(Number.isInteger(v) && v >= 1)) throw new ConfigError("verifier_invalid", `${name} must be an integer of at least 1`);
    }
    this.regs = opts.registrations.map(resolveRegistration);
    checkUnambiguous(this.regs);
    for (const r of this.regs) {
      this.sources.set(r.id, new KeySource(r, cacheTtl, refetch));
    }
    Object.freeze(this.regs);
    this.replayStore = opts.replayStore ?? new MemoryReplayStore();
    if (typeof this.replayStore.insertIfAbsent !== "function") {
      throw new ConfigError("verifier_invalid", "replayStore must implement insertIfAbsent");
    }
    this.fetcher = opts.fetcher ?? defaultFetcher;
    this.clock = opts.clock ?? (() => Date.now() / 1000);
    Object.freeze(this);
  }

  /** Build from the JSON shape used by the test vectors (and config files). */
  static fromConfig(
    v: VerifierConfig,
    registrations: readonly Registration[],
    extra: Pick<VerifierOptions, "replayStore" | "fetcher" | "clock"> = {},
  ): Verifier {
    const known = ["issuer", "token_endpoint", "clock_skew", "max_lifetime", "require_resource", "key_cache_ttl", "key_refetch_interval"];
    for (const [k, val] of Object.entries(v)) {
      if (!known.includes(k)) throw new ConfigError("verifier_invalid", `unknown verifier field ${k}`);
      if (val === null && k !== "token_endpoint") throw new ConfigError("verifier_invalid", `${k} must not be null`);
    }
    if (v.require_resource !== undefined && typeof v.require_resource !== "boolean") {
      throw new ConfigError("verifier_invalid", "require_resource must be a boolean");
    }
    if (v.token_endpoint !== undefined && v.token_endpoint !== null && typeof v.token_endpoint !== "string") {
      throw new ConfigError("issuer_invalid", "token_endpoint must be a string");
    }
    return new Verifier({
      issuer: v.issuer,
      tokenEndpoint: v.token_endpoint ?? undefined,
      clockSkew: v.clock_skew,
      maxLifetime: v.max_lifetime,
      requireResource: v.require_resource,
      keyCacheTtl: v.key_cache_ttl,
      keyRefetchInterval: v.key_refetch_interval,
      registrations,
      ...extra,
    });
  }

  /**
   * Verify a grant from a token request. Rejects with WagError on refusal.
   * @throws TypeError if `req.scope` or `req.resource` is not a string, null or undefined.
   */
  async verify(assertion: string, req: VerifyRequest = {}): Promise<VerifiedGrant> {
    checkRequestParams(req);
    const now = req.now ?? this.clock();
    let grant: VerifiedGrant;
    let key: string;
    let ttl: number;
    try {
      const p = this.beforeKeys(assertion);
      const source = this.sources.get(p.reg.id)!;
      const keys = await source.keysFor(p.kid, p.alg, now, this.fetcher);
      [grant, key, ttl] = await this.afterKeys(p, keys, req.resource ?? null, req.scope ?? null, now);
    } catch (e) {
      if (e instanceof JoseError) throw new WagError(e.reason, e.detail);
      throw e;
    }
    let inserted: boolean;
    try {
      inserted = await this.replayStore.insertIfAbsent(key, ttl);
    } catch (e) {
      throw new WagError("replay_unavailable", `replay store failed (${(e as Error)?.name ?? "error"})`);
    }
    if (!inserted) throw new WagError("replay", "this grant's jti was already used");
    return grant;
  }

  // ---------------------------------------------------------------- steps 1-7

  private beforeKeys(assertion: string): Pending {
    const parsed = parseCompact(assertion); // 1
    const h = parsed.header;
    const c = parsed.payload;

    const typPresent = has(h, "typ");
    const typ = typPresent ? normTyp(h.typ) : undefined; // 2
    const typOk = typ === WAG_TYP;
    // "jwt" or absent is decided after matching (only the Claude Tag profile allows it).
    if (!typOk && typ !== "jwt" && typ !== undefined) throw new JoseError("typ_invalid", `typ must be "${WAG_TYP}"`);
    const alg = h.alg;
    if (!isSupportedAlg(alg)) throw new JoseError("alg_not_allowed", "alg is missing, none, HMAC or unsupported"); // 3
    if (has(h, "crit")) throw new JoseError("crit_unsupported", "crit header parameters are not supported"); // 4

    if (!has(c, "iss")) throw new JoseError("claim_missing", "iss is required"); // 5
    const iss = c.iss;
    if (typeof iss !== "string" || iss.length === 0) throw new JoseError("claim_invalid", "iss must be a non-empty string");

    const reg = this.match(iss, c); // 6
    if (!typOk && !reg.extraTyps.includes(typ)) throw new JoseError("typ_invalid", `typ must be "${WAG_TYP}"`); // 6b
    if (!reg.algorithms.includes(alg)) throw new JoseError("alg_not_allowed", `alg ${alg} is not allowed for this issuer`); // 7

    const kid = h.kid;
    if (has(h, "kid") && (typeof kid !== "string" || kid.length === 0)) {
      throw new JoseError("key_not_found", "kid must be a non-empty string");
    }
    return { parsed, reg, alg, kid: kid as string | undefined };
  }

  private match(iss: string, c: Record<string, unknown>): ResolvedRegistration {
    const same = this.regs.filter((r) => r.issuer === iss);
    if (same.length === 0) throw new JoseError("issuer_unknown", "the issuer is not registered at this authorization server");
    const hits = same.filter((r) => {
      if (!r.tenant) return true;
      const v = has(c, r.tenant.claim) ? c[r.tenant.claim] : undefined;
      return typeof v === "string" && v === r.tenant.value;
    });
    if (hits.length === 0) throw new JoseError("tenant_unknown", "the issuer is registered, but not for this tenant");
    if (hits.length > 1) throw new JoseError("issuer_ambiguous", "the grant matches more than one registration");
    return hits[0]!;
  }

  // ---------------------------------------------------------------- steps 8-17

  private async afterKeys(
    p: Pending,
    keys: Awaited<ReturnType<KeySource["keysFor"]>>,
    resourceIn: string | null,
    scope: string | null,
    now: number,
  ): Promise<[VerifiedGrant, string, number]> {
    let ok = false;
    for (const k of keys) {
      if (await verifySignature(k, p.alg, p.parsed.signingInput, p.parsed.signature)) {
        ok = true;
        break;
      }
    }
    if (!ok) throw new JoseError("signature_invalid", "signature does not verify"); // 9
    const c = p.parsed.payload;
    const reg = p.reg;

    const sub = reqStr(c, "sub"); // 10
    const aud = req(c, "aud");
    let auds: string[];
    if (typeof aud === "string") auds = [aud];
    else if (Array.isArray(aud) && aud.length > 0 && aud.every((a) => typeof a === "string")) auds = aud as string[];
    else throw new JoseError("claim_invalid", "aud must be a string or a non-empty array of strings");
    const exp = reqNum(c, "exp");
    const iat = reqNum(c, "iat");
    const jti = reqStr(c, "jti");
    if (exp <= iat) throw new JoseError("claim_invalid", "exp must be later than iat");
    let nbf: number | undefined;
    if (has(c, "nbf")) {
      if (!isNum(c.nbf)) throw new JoseError("claim_invalid", "nbf must be a number");
      nbf = c.nbf;
    }
    if (has(c, "scope") && typeof c.scope !== "string") throw new JoseError("claim_invalid", "scope must be a string");
    if (has(c, "nickname") && typeof c.nickname !== "string") throw new JoseError("claim_invalid", "nickname must be a string");

    if (has(c, "cnf")) throw new JoseError("cnf_unsupported", "cnf (proof of possession) is not supported"); // 11

    const accepted = [this.issuer, ...(this.tokenEndpoint ? [this.tokenEndpoint] : [])]; // 12
    if (auds.length !== 1 || !accepted.includes(auds[0]!)) {
      throw new JoseError("aud_mismatch", "aud must be exactly this authorization server's issuer");
    }

    const s = this.clockSkew; // 13
    if (now >= exp + s) throw new JoseError("expired", "the grant has expired");
    if ((nbf !== undefined && nbf > now + s) || iat > now + s) {
      throw new JoseError("not_yet_valid", "the grant is not valid yet (nbf/iat in the future)");
    }
    const maxLife = reg.max_lifetime ?? this.maxLifetime;
    if (exp - iat > maxLife) throw new JoseError("lifetime_exceeded", `exp - iat exceeds ${maxLife} seconds`);

    if (reg.aud_tenants && reg.aud_tenants.length > 0) { // 14
      const t = c.aud_tenant;
      if (typeof t !== "string" || !reg.aud_tenants.includes(t)) {
        throw new JoseError("aud_tenant_invalid", "aud_tenant is missing or not configured for this registration");
      }
    } else if (has(c, "aud_tenant")) {
      throw new JoseError("aud_tenant_invalid", "aud_tenant is present but this registration configures none");
    }

    const pol = reg.policy; // 15
    const tenant = reg.tenant ? reg.tenant.value : null;
    if (
      reg.subjectPrefixRule !== undefined &&
      !(sub.startsWith(reg.subjectPrefixRule) && /^[A-Za-z0-9_-]+$/.test(sub.slice(reg.subjectPrefixRule.length)))
    ) {
      throw new JoseError("agent_not_allowed", "sub does not belong to the pinned organization");
    }
    if (pol.subjects !== undefined && !pol.subjects.includes(sub)) throw new JoseError("agent_not_allowed", "this agent is not allowed");
    if (pol.subject_prefix !== undefined && !sub.startsWith(pol.subject_prefix)) {
      throw new JoseError("agent_not_allowed", "this agent is not allowed");
    }
    for (const [name, allowed] of Object.entries(pol.claims ?? {})) {
      if (!claimMatches(has(c, name) ? c[name] : undefined, allowed, has(c, name))) {
        throw new JoseError("agent_not_allowed", `claim ${name} does not match the policy`);
      }
    }

    let resource: string | null = resourceIn; // 16
    if (resource === null || resource === "") {
      if (this.requireResource) throw new JoseError("resource_missing", "the resource parameter is required");
      resource = null;
    } else if (pol.resources !== undefined && !pol.resources.includes(resource)) {
      throw new JoseError("resource_not_allowed", "this resource is not allowed");
    }

    const granted = grantScope(scope, typeof c.scope === "string" ? c.scope : null, pol.scopes, pol.default_scope); // 17

    const grant: VerifiedGrant = {
      agent: { issuer: c.iss as string, tenant, subject: sub },
      scope: granted,
      scopes: granted ? granted.split(" ") : [],
      claims: Object.freeze({ ...c }),
      registration: reg.id,
      jti,
      expiresAt: exp,
      resource,
      nickname: typeof c.nickname === "string" ? c.nickname : null,
    };
    if (pol.check !== undefined && !(await pol.check(grant))) throw new JoseError("agent_not_allowed", "this agent is not allowed");
    const ttl = Math.max(1, Math.ceil(exp + s - now));
    return [grant, await replayKey(reg.issuer, reg.tenant?.claim ?? null, tenant, jti), ttl];
  }
}

interface Pending {
  parsed: ParsedJws;
  reg: ResolvedRegistration;
  alg: Alg;
  kid: string | undefined;
}

export function normTyp(v: unknown): string {
  if (typeof v !== "string") return "\u0000invalid";
  let t = v.toLowerCase();
  if (t.startsWith("application/")) t = t.slice("application/".length);
  return t;
}

export function isNum(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v);
}

export function req(c: Record<string, unknown>, name: string): unknown {
  if (!has(c, name)) throw new JoseError("claim_missing", `${name} is required`);
  return c[name];
}

export function reqStr(c: Record<string, unknown>, name: string): string {
  const v = req(c, name);
  if (typeof v !== "string" || v.length === 0) throw new JoseError("claim_invalid", `${name} must be a non-empty string`);
  return v;
}

export function reqNum(c: Record<string, unknown>, name: string): number {
  const v = req(c, name);
  if (!isNum(v)) throw new JoseError("claim_invalid", `${name} must be a number`);
  return v;
}

/** A string claim equal to an allowed value, or an array containing one. Nothing else matches. */
export function claimMatches(value: unknown, allowed: readonly string[], present: boolean): boolean {
  if (!present) return false;
  if (typeof value === "string") return allowed.includes(value);
  if (Array.isArray(value)) return value.some((v) => typeof v === "string" && allowed.includes(v));
  return false;
}

/**
 * The request's `scope` and `resource` must be strings, null or absent. Anything else is a bug in
 * the caller (form parameters are strings), so it throws rather than refusing the client.
 * @throws TypeError naming the bad field.
 */
export function checkRequestParams(req: { scope?: unknown; resource?: unknown } | null | undefined): void {
  for (const name of ["scope", "resource"] as const) {
    const v = req?.[name];
    if (v !== undefined && v !== null && typeof v !== "string") {
      throw new TypeError(`request.${name} must be a string, null or undefined (got ${Array.isArray(v) ? "array" : typeof v})`);
    }
  }
}

/** Split on U+0020, drop empty tokens, dedupe keeping the first (linear time). */
export function splitScope(scope: string | null | undefined): string[] {
  return [...new Set((scope ?? "").split(" ").filter((s) => s.length > 0))];
}

function grantScope(
  requestScope: string | null,
  grantScopeClaim: string | null,
  allowed: readonly string[] | undefined,
  dflt: string | undefined,
): string {
  const req = splitScope(requestScope);
  const asserted = splitScope(grantScopeClaim);
  const assertedSet = new Set(asserted);
  if (req.length > 0 && asserted.length > 0 && req.some((s) => !assertedSet.has(s))) {
    throw new JoseError("scope_not_allowed", "requested scope exceeds the grant's scope");
  }
  const ok = new Set(allowed ?? []);
  if (req.length > 0) {
    if (req.some((s) => !ok.has(s))) throw new JoseError("scope_not_allowed", "a requested scope is not allowed for this agent");
    return req.join(" ");
  }
  if (asserted.length > 0) {
    // The grant's own scope claim: the AS may grant the allowed subset (draft 5.1).
    const granted = asserted.filter((s) => ok.has(s));
    if (granted.length === 0) throw new JoseError("scope_not_allowed", "none of the grant's scopes is allowed for this agent");
    return granted.join(" ");
  }
  return splitScope(dflt).join(" ");
}
