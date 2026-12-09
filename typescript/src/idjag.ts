/**
 * Identity Assertion JWT Authorization Grants (ID-JAG) at a resource authorization server.
 *
 * Implements docs/design-idjag.md (draft-ietf-oauth-identity-assertion-authz-grant-06, as profiled
 * by MCP Enterprise-Managed Authorization). An enterprise IdP signs an ID-JAG saying "this client may
 * act for this person at that authorization server"; the client presents it at the token endpoint
 * with client authentication:
 *
 * ```ts
 * import { IdJagVerifier } from "oauth-wag/idjag";
 *
 * const verifier = IdJagVerifier.fromConfig(
 *   { issuer: "https://as.example.com", resources: ["https://mcp.example.com/mcp"] },
 *   [{ id: "corp", issuer: "https://idp.example.com", discovery: "oauth", policy: {} }],
 * );
 * const grant = await verifier.verify(assertion, { clientId: authenticatedClientId, resource });
 * grant.user;      // {issuer, tenant, subject}: key people on this
 * grant.resources; // audience-restrict the access token to these
 * ```
 *
 * The parser, key sources, clock rules, replay key and error model are WAG's; failures are
 * {@link WagError} with the reason table {@link IDJAG_REASONS}. `check` verifies without spending the
 * `jti`; `consume` spends it; `verify` does both.
 *
 * Development only: the option `allowLoopback` (JSON `allow_loopback`, off by default, D-I7) admits
 * mock IdPs at `http://localhost`, `http://127.0.0.1` or `http://[::1]` (issuer, `jwks_uri` and
 * discovery) and lets the default fetcher GET them over http. Every other URL still needs https.
 * Never enable it in production.
 *
 * @module
 */

import { b64uEncode } from "./b64.js";
import { checkAlgorithms, checkIssuerUrl, checkKeySource, isObj, strList, type TenantPin } from "./config.js";
import { ConfigError, IDJAG_REASONS, JoseError, SignError, WagError, type IdJagReason, type OAuthError } from "./errors.js";
import { encodeCompact, isSupportedAlg, parseCompact, verifySignature, type Alg, type Jwk, type ParsedJws, type SigningKey } from "./jose.js";
import { defaultFetcher, FETCH_TIMEOUT_MS, KeySource, loopbackFetcher, type Fetcher } from "./keys.js";
import { IDJAG_GRANT_PROFILE } from "./metadata.js";
import { MemoryReplayStore, replayKey, type ReplayStore } from "./replay.js";
import { MAX_TTL } from "./sign.js";
import { MAX_CLOCK_SKEW, WAG_TYP, checkRequestParams, claimMatches, has, isNum, normTyp, req, reqNum, reqStr, splitScope } from "./verify.js";

export { IDJAG_GRANT_PROFILE, IDJAG_REASONS, loopbackFetcher };
export type { IdJagReason };

export const IDJAG_TYP = "oauth-id-jag+jwt";
const TENANT_CLAIM = "tenant";
const DEFAULT_ALGORITHMS: readonly Alg[] = ["RS256", "ES256"];
const DEFAULT_TTL = 300;

function refuse(reason: IdJagReason, detail: string, error?: OAuthError): WagError {
  return new WagError(reason, detail, { reasons: IDJAG_REASONS, error });
}

// ------------------------------------------------------------------------------- configuration

/**
 * Which people and clients of a registration get which scopes. Unlike WAG, an empty policy is
 * valid: the IdP decided, the client is authenticated and the person is named (D-I4).
 */
export interface IdJagPolicy {
  /** Allowed `client_id` values (exact); absent = any authenticated client. */
  clients?: readonly string[];
  /** Restrict which users, as in WAG. */
  subjects?: readonly string[];
  subject_prefix?: string;
  /** `{claim: non-empty allowed strings}`. `email` needs `trust_email`, `aud_sub` needs `trust_aud_sub`; never `email_verified`. */
  claims?: Readonly<Record<string, readonly string[]>>;
  /** Allowed scopes (non-empty); granted scopes are intersected with it. Absent = no restriction. */
  scopes?: readonly string[];
  /** Granted when the grant has no `scope` claim (within `scopes`). */
  default_scope?: string;
}

/** A trusted enterprise IdP (or one tenant of a multi-tenant IdP). JSON shape of the vectors. */
export interface IdJagRegistration {
  id: string;
  issuer: string;
  /** Required; `{}` trusts the IdP's decision. */
  policy?: IdJagPolicy;
  /** Exactly one key source. `discovery: "oauth"` is the draft's SHOULD. */
  jwks?: { keys: Jwk[] };
  jwks_uri?: string;
  discovery?: "openid" | "oauth";
  /** Default ["RS256", "ES256"]. */
  algorithms?: readonly string[];
  /** The `tenant` claim value this registration trusts; requires `multi_tenant`. */
  tenant?: string;
  multi_tenant?: boolean;
  aud_tenants?: readonly string[];
  max_lifetime?: number;
  /** Only when true are `email`/`email_verified` returned (and `email` usable in policy claims). */
  trust_email?: boolean;
  /** Only when true is `aud_sub` returned (and usable in policy claims). */
  trust_aud_sub?: boolean;
}

interface ResolvedIdJagRegistration {
  id: string;
  issuer: string;
  policy: IdJagPolicy;
  jwks?: { keys: Jwk[] };
  jwks_uri?: string;
  discovery?: "openid" | "oauth";
  algorithms: readonly Alg[];
  tenant: string | undefined;
  multiTenant: boolean;
  pin: TenantPin | undefined;
  aud_tenants?: readonly string[];
  max_lifetime?: number;
  trustEmail: boolean;
  trustAudSub: boolean;
}

const KNOWN_POLICY = new Set(["clients", "subjects", "subject_prefix", "claims", "scopes", "default_scope"]);
const KNOWN_REG = new Set([
  "id", "issuer", "policy", "jwks", "jwks_uri", "discovery", "algorithms", "tenant", "multi_tenant",
  "aud_tenants", "max_lifetime", "trust_email", "trust_aud_sub",
]);

function validatedPolicy(p: unknown, id: string, trustEmail: boolean, trustAudSub: boolean): IdJagPolicy {
  if (!isObj(p)) throw new ConfigError("policy_invalid", `registration ${id}: policy must be an object`);
  for (const [k, v] of Object.entries(p)) {
    if (!KNOWN_POLICY.has(k)) throw new ConfigError("policy_invalid", `registration ${id}: unknown policy field ${k}`);
    if (v === null || v === undefined) throw new ConfigError("policy_invalid", `registration ${id}: policy ${k} must not be null`);
  }
  const out: { -readonly [K in keyof IdJagPolicy]: IdJagPolicy[K] } = {};
  for (const name of ["clients", "subjects", "scopes"] as const) {
    if (p[name] !== undefined) out[name] = Object.freeze(strList(p[name], `policy ${name}`));
  }
  for (const name of ["clients", "subjects", "scopes"] as const) {
    if (out[name] !== undefined && out[name]!.length === 0) {
      throw new ConfigError("policy_invalid", `policy ${name} must not be empty (omit it instead)`);
    }
  }
  for (const name of ["subject_prefix", "default_scope"] as const) {
    if (p[name] !== undefined) {
      if (typeof p[name] !== "string") throw new ConfigError("policy_invalid", `policy ${name} must be a string`);
      out[name] = p[name] as string;
    }
  }
  if (p.claims !== undefined) {
    if (!isObj(p.claims)) throw new ConfigError("policy_invalid", "policy claims must map claim names to lists of strings");
    const claims: Record<string, readonly string[]> = Object.create(null);
    for (const [k, v] of Object.entries(p.claims)) {
      if (k === "email_verified") {
        throw new ConfigError("policy_invalid", `registration ${id}: policy claims cannot name email_verified (a boolean; values match strings only)`);
      }
      if (k === "email" && !trustEmail) {
        throw new ConfigError("policy_invalid", `registration ${id}: policy claims may name email only with trust_email`);
      }
      if (k === "aud_sub" && !trustAudSub) {
        throw new ConfigError("policy_invalid", `registration ${id}: policy claims may name aud_sub only with trust_aud_sub`);
      }
      const list = strList(v, `policy claims[${k}]`);
      if (list.length === 0) throw new ConfigError("policy_invalid", `registration ${id}: policy claims[${k}] must not be empty`);
      claims[k] = Object.freeze(list);
    }
    out.claims = Object.freeze(claims);
  }
  if (out.default_scope && out.scopes !== undefined) {
    const allowed = new Set(out.scopes);
    if (splitScope(out.default_scope).some((sc) => !allowed.has(sc))) {
      throw new ConfigError("policy_invalid", "policy default_scope must be within scopes");
    }
  }
  return Object.freeze(out);
}

/** Validate in the documented order (design-idjag.md section 3). */
function resolveRegistration(input: IdJagRegistration, allowLoopback: boolean): ResolvedIdJagRegistration {
  if (!isObj(input)) throw new ConfigError("policy_invalid", "registration must be an object");
  for (const [k, v] of Object.entries(input)) {
    if (!KNOWN_REG.has(k)) throw new ConfigError("policy_invalid", `unknown registration field ${k}`);
    if (v === null && k !== "policy") throw new ConfigError("policy_invalid", `registration field ${k} must not be null`);
  }
  if (typeof input.id !== "string" || !input.id) throw new ConfigError("policy_invalid", "registration id must be a non-empty string");
  const id = input.id;
  const multi = input.multi_tenant ?? false;
  if (multi === true && (typeof input.tenant !== "string" || !input.tenant)) {
    throw new ConfigError("tenant_required", `registration ${id}: a multi_tenant registration needs a tenant`);
  }
  try {
    checkIssuerUrl(input.issuer, "issuer", allowLoopback);
  } catch (e) {
    throw new ConfigError("issuer_invalid", `registration ${id}: ${(e as Error).message}`);
  }
  checkKeySource(id, input.jwks, input.jwks_uri, input.discovery, allowLoopback);
  const algorithms: unknown = input.algorithms ?? DEFAULT_ALGORITHMS;
  checkAlgorithms(id, algorithms);
  if (input.policy === undefined || input.policy === null) {
    throw new ConfigError("policy_missing", `registration ${id}: a policy is required (it may be empty)`);
  }
  const trustEmail = input.trust_email ?? false;
  const trustAudSub = input.trust_aud_sub ?? false;
  for (const [name, v] of [["multi_tenant", multi], ["trust_email", trustEmail], ["trust_aud_sub", trustAudSub]] as const) {
    if (typeof v !== "boolean") throw new ConfigError("policy_invalid", `registration ${id}: ${name} must be a boolean`);
  }
  if (input.tenant !== undefined && !multi) {
    throw new ConfigError("policy_invalid", `registration ${id}: tenant is only for multi_tenant registrations`);
  }
  let audTenants: readonly string[] | undefined;
  if (input.aud_tenants !== undefined) {
    audTenants = Object.freeze(strList(input.aud_tenants, `registration ${id}: aud_tenants`));
    if (audTenants.length === 0) throw new ConfigError("policy_invalid", `registration ${id}: aud_tenants must not be empty (omit it)`);
  }
  if (input.max_lifetime !== undefined && !(Number.isInteger(input.max_lifetime) && input.max_lifetime > 0)) {
    throw new ConfigError("policy_invalid", `registration ${id}: max_lifetime must be a positive integer`);
  }
  const policy = validatedPolicy(input.policy, id, trustEmail, trustAudSub);
  const tenant = multi ? input.tenant : undefined;
  return Object.freeze({
    id,
    issuer: input.issuer,
    policy,
    jwks: input.jwks === undefined ? undefined : structuredClone(input.jwks),
    jwks_uri: input.jwks_uri,
    discovery: input.discovery,
    algorithms: Object.freeze([...algorithms]),
    tenant,
    multiTenant: multi,
    pin: tenant !== undefined ? Object.freeze({ claim: TENANT_CLAIM, value: tenant }) : undefined,
    aud_tenants: audTenants,
    max_lifetime: input.max_lifetime,
    trustEmail,
    trustAudSub,
  });
}

function checkUnambiguousPins(regs: readonly ResolvedIdJagRegistration[]): void {
  const ids = new Set<string>();
  for (const r of regs) {
    if (ids.has(r.id)) throw new ConfigError("issuer_ambiguous", `duplicate registration id ${r.id}`);
    ids.add(r.id);
  }
  for (let i = 0; i < regs.length; i++) {
    for (let j = i + 1; j < regs.length; j++) {
      const a = regs[i]!;
      const b = regs[j]!;
      if (a.issuer !== b.issuer) continue;
      if (!a.pin || !b.pin || a.pin.value === b.pin.value) {
        throw new ConfigError(
          "issuer_ambiguous",
          `registrations ${a.id} and ${b.id} for ${a.issuer} could match the same grant; pin each to a distinct tenant`,
        );
      }
    }
  }
}

// ------------------------------------------------------------------------------- results

/** The stable key for the person: issuer + tenant + subject (never `subject` alone). */
export interface UserKey {
  issuer: string;
  tenant: string | null;
  subject: string;
}

/** An ID-JAG that passed every check. */
export interface IdJagGrant {
  user: UserKey;
  /** The authenticated client. */
  clientId: string;
  /** Granted scope (space-separated); may be empty. */
  scope: string;
  scopes: string[];
  /** Granted audience: restrict the access token to it (or pick a default when empty). */
  resources: string[];
  /** The matched registration id. */
  registration: string;
  /** Every verified claim (act, authorization_details, sub_id, amr... passed through). */
  claims: Readonly<Record<string, unknown>>;
  jti: string;
  exp: number;
  /** Only with `trust_email` (and a string `email` claim). */
  email?: string;
  /** Only with `trust_email`: the claim's value, false when absent. Map people by email only when true. */
  emailVerified?: boolean;
  /** Only with `trust_aud_sub` (and an `aud_sub` claim). */
  audSub?: string;
}

/** What the token endpoint saw. */
export interface IdJagRequest {
  /** The authenticated client, or null when the request had no client authentication. */
  clientId: string | null;
  /** The RFC 8707 `resource` parameter, if sent. */
  resource?: string | null;
  /** The `scope` parameter, if sent. */
  scope?: string | null;
  /** Whether an `actor_token` parameter was sent. */
  actorToken?: boolean;
  /** Whether a `DPoP` header was sent. */
  dpop?: boolean;
  /** Override the clock (Unix seconds). */
  now?: number;
}

/** The replay-store key of a grant: WAG's key over (iss, "tenant" or absent, tenant, jti). */
export function idjagReplayKey(grant: Pick<IdJagGrant, "user" | "jti">): Promise<string> {
  const tenant = grant.user.tenant;
  return replayKey(grant.user.issuer, tenant !== null ? TENANT_CLAIM : null, tenant, grant.jti);
}

// ------------------------------------------------------------------------------- verifier

export interface IdJagVerifierOptions {
  /** This authorization server's issuer identifier: the only accepted `aud`. */
  issuer: string;
  /** Resource identifiers this server governs (exact strings, non-empty). */
  resources: readonly string[];
  registrations: readonly IdJagRegistration[];
  /** Single-use `jti` store (in-memory by default: one process only). */
  replayStore?: ReplayStore;
  /** Refuse grants without a `resource` claim. */
  requireResource?: boolean;
  /** Accept each `jti` once (default true, D-I3). */
  singleUse?: boolean;
  clockSkew?: number;
  maxLifetime?: number;
  keyCacheTtl?: number;
  keyRefetchInterval?: number;
  /**
   * **Development only** (D-I7, default false). Registration issuers and their `jwks_uri` /
   * discovery-derived key URLs may also be `http://localhost`, `http://127.0.0.1` or `http://[::1]`
   * (local test IdPs), and the default fetcher GETs those over http. Any other http URL is still
   * refused. Never enable it in production.
   */
  allowLoopback?: boolean;
  /** GET function (default {@link defaultFetcher}, or {@link loopbackFetcher} with `allowLoopback`). */
  fetcher?: Fetcher;
  /** Current Unix time in seconds. */
  clock?: () => number;
}

/** The JSON shape of the vectors' `verifier`. */
export interface IdJagVerifierConfig {
  issuer: string;
  resources: readonly string[];
  require_resource?: boolean;
  single_use?: boolean;
  clock_skew?: number;
  max_lifetime?: number;
  key_cache_ttl?: number;
  key_refetch_interval?: number;
  /** Development only: see {@link IdJagVerifierOptions.allowLoopback}. */
  allow_loopback?: boolean;
}

interface Pending {
  parsed: ParsedJws;
  reg: ResolvedIdJagRegistration;
  alg: Alg;
  kid: string | undefined;
  clientId: string;
}

/** What `check` fixed for each grant it returned: `consume` uses only this, never the grant's fields. */
const issued = new WeakMap<IdJagGrant, { owner: IdJagVerifier; key: string; until: number }>();

/** Verifies ID-JAGs presented at a resource authorization server's token endpoint. */
export class IdJagVerifier {
  readonly issuer: string;
  readonly resources: readonly string[];
  readonly requireResource: boolean;
  readonly singleUse: boolean;
  readonly clockSkew: number;
  readonly maxLifetime: number;
  private readonly regs: readonly ResolvedIdJagRegistration[];
  private readonly sources = new Map<string, KeySource>();
  private readonly replayStore: ReplayStore;
  private readonly fetcher: Fetcher;
  private readonly clock: () => number;

  /** @throws ConfigError if the configuration is unsafe (docs/design-idjag.md section 3). */
  constructor(opts: IdJagVerifierOptions) {
    if (typeof opts?.issuer !== "string") throw new ConfigError("issuer_invalid", "issuer is required");
    try {
      checkIssuerUrl(opts.issuer, "issuer", true);
    } catch (e) {
      throw new ConfigError("issuer_invalid", (e as Error).message);
    }
    const res: unknown = opts.resources;
    if (!Array.isArray(res) || res.length === 0 || !res.every((r) => typeof r === "string" && r.length > 0)) {
      throw new ConfigError("verifier_invalid", "resources must be a non-empty list of resource identifiers");
    }
    this.issuer = opts.issuer;
    this.resources = Object.freeze([...(res as string[])]);
    this.singleUse = opts.singleUse ?? true;
    if (typeof this.singleUse !== "boolean") throw new ConfigError("verifier_invalid", "singleUse must be a boolean");
    this.clockSkew = opts.clockSkew ?? 30;
    if (!(Number.isInteger(this.clockSkew) && this.clockSkew >= 0 && this.clockSkew <= MAX_CLOCK_SKEW)) {
      throw new ConfigError("verifier_invalid", `clockSkew must be an integer between 0 and ${MAX_CLOCK_SKEW}`);
    }
    this.requireResource = opts.requireResource ?? false;
    if (typeof this.requireResource !== "boolean") throw new ConfigError("verifier_invalid", "requireResource must be a boolean");
    this.maxLifetime = opts.maxLifetime ?? 300;
    if (!(Number.isInteger(this.maxLifetime) && this.maxLifetime > 0)) {
      throw new ConfigError("verifier_invalid", "maxLifetime must be a positive integer");
    }
    const cacheTtl = opts.keyCacheTtl ?? 300;
    const refetch = opts.keyRefetchInterval ?? 30;
    for (const [name, v] of [["keyCacheTtl", cacheTtl], ["keyRefetchInterval", refetch]] as const) {
      if (!(Number.isInteger(v) && v >= 1)) throw new ConfigError("verifier_invalid", `${name} must be an integer of at least 1`);
    }
    const allowLoopback = opts.allowLoopback ?? false;
    if (typeof allowLoopback !== "boolean") throw new ConfigError("verifier_invalid", "allowLoopback must be a boolean");
    if (!Array.isArray(opts.registrations)) throw new ConfigError("verifier_invalid", "registrations must be a list");
    this.regs = Object.freeze(opts.registrations.map((r) => resolveRegistration(r, allowLoopback)));
    checkUnambiguousPins(this.regs);
    for (const r of this.regs) this.sources.set(r.id, new KeySource(r, cacheTtl, refetch, FETCH_TIMEOUT_MS, allowLoopback));
    this.replayStore = opts.replayStore ?? new MemoryReplayStore();
    if (typeof this.replayStore?.insertIfAbsent !== "function") {
      throw new ConfigError("verifier_invalid", "replayStore must implement insertIfAbsent");
    }
    this.fetcher = opts.fetcher ?? (allowLoopback ? loopbackFetcher : defaultFetcher);
    this.clock = opts.clock ?? (() => Date.now() / 1000);
    Object.freeze(this);
  }

  /** Build from the JSON shape used by the test vectors (and config files). */
  static fromConfig(
    v: IdJagVerifierConfig,
    registrations: readonly IdJagRegistration[],
    extra: Pick<IdJagVerifierOptions, "replayStore" | "fetcher" | "clock"> = {},
  ): IdJagVerifier {
    if (!isObj(v)) throw new ConfigError("verifier_invalid", "verifier settings must be an object");
    const known = ["issuer", "resources", "require_resource", "single_use", "clock_skew", "max_lifetime", "key_cache_ttl", "key_refetch_interval", "allow_loopback"];
    for (const [k, val] of Object.entries(v)) {
      if (!known.includes(k)) throw new ConfigError("verifier_invalid", `unknown verifier field ${k}`);
      if (val === null) throw new ConfigError("verifier_invalid", `${k} must not be null`);
    }
    if (typeof v.issuer !== "string") throw new ConfigError("issuer_invalid", "verifier issuer is required");
    return new IdJagVerifier({
      issuer: v.issuer,
      resources: v.resources,
      requireResource: v.require_resource,
      singleUse: v.single_use,
      clockSkew: v.clock_skew,
      maxLifetime: v.max_lifetime,
      keyCacheTtl: v.key_cache_ttl,
      keyRefetchInterval: v.key_refetch_interval,
      allowLoopback: v.allow_loopback,
      registrations,
      ...extra,
    });
  }

  /**
   * Run every check except spending the `jti` (steps 0-18). Rejects with WagError. Call
   * {@link consume} once the request is otherwise accepted.
   * @throws TypeError if `request.scope` or `request.resource` is not a string, null or undefined.
   */
  async check(assertion: string, request: IdJagRequest): Promise<IdJagGrant> {
    checkRequestParams(request);
    const now = request?.now ?? this.clock();
    try {
      const p = this.beforeKeys(assertion, request);
      const keys = await this.sources.get(p.reg.id)!.keysFor(p.kid, p.alg, now, this.fetcher);
      const grant = await this.afterKeys(p, keys, request.resource ?? null, request.scope ?? null, now);
      issued.set(grant, { owner: this, key: await idjagReplayKey(grant), until: grant.exp + this.clockSkew });
      return grant;
    } catch (e) {
      if (e instanceof JoseError) throw refuse(e.reason, e.detail);
      throw e;
    }
  }

  /**
   * Step 19: re-check the time, then spend the grant's `jti` (no-op without `singleUse`).
   * Uses the replay key and expiry fixed by {@link check}: changing the grant's fields changes
   * nothing here. Rejects with WagError `expired`, `replay` or `replay_unavailable`.
   * @throws TypeError if the grant was not returned by this verifier's {@link check}.
   */
  async consume(grant: IdJagGrant, opts: { now?: number } = {}): Promise<void> {
    const fixed = typeof grant === "object" && grant !== null ? issued.get(grant) : undefined;
    if (fixed === undefined || fixed.owner !== this) {
      throw new TypeError("consume called with a grant that this verifier's check did not return");
    }
    const { key, until } = fixed;
    const now = opts.now ?? this.clock();
    if (now >= until) throw refuse("expired", "the grant expired before it was consumed");
    if (!this.singleUse) return;
    const ttl = Math.max(1, Math.ceil(until - now));
    let inserted: boolean;
    try {
      inserted = await this.replayStore.insertIfAbsent(key, ttl);
    } catch (e) {
      throw refuse("replay_unavailable", `replay store failed (${(e as Error)?.name ?? "error"})`);
    }
    if (!inserted) throw refuse("replay", "this grant's jti was already used");
  }

  /** {@link check} then {@link consume}. Rejects with WagError on refusal. */
  async verify(assertion: string, request: IdJagRequest): Promise<IdJagGrant> {
    const now = request?.now ?? this.clock();
    const grant = await this.check(assertion, { ...request, now });
    await this.consume(grant, { now });
    return grant;
  }

  // ---------------------------------------------------------------- steps 0-8

  private beforeKeys(assertion: string, r: IdJagRequest): Pending {
    // 0: request checks, before the assertion is read (D-I1)
    if (r?.actorToken) throw refuse("actor_token_unsupported", "the actor_token parameter is not supported");
    if (r?.dpop) throw refuse("dpop_unsupported", "DPoP is not supported for this grant yet");
    const clientId = r?.clientId;
    if (typeof clientId !== "string" || clientId.length === 0) {
      throw refuse("client_auth_required", "client authentication is required for this grant");
    }
    const parsed = parseCompact(assertion); // 1
    const h = parsed.header;
    const c = parsed.payload;
    if (!has(h, "typ") || normTyp(h.typ) !== IDJAG_TYP) throw new JoseError("typ_invalid", `typ must be "${IDJAG_TYP}"`); // 2
    const alg = h.alg;
    if (!isSupportedAlg(alg)) throw new JoseError("alg_not_allowed", "alg is missing, none, HMAC or unsupported"); // 3
    if (has(h, "crit")) throw new JoseError("crit_unsupported", "crit header parameters are not supported"); // 4
    if (!has(c, "iss")) throw new JoseError("claim_missing", "iss is required"); // 5
    const iss = c.iss;
    if (typeof iss !== "string" || iss.length === 0) throw new JoseError("claim_invalid", "iss must be a non-empty string");
    const reg = this.match(iss, c); // 6
    if (!reg.algorithms.includes(alg)) throw new JoseError("alg_not_allowed", `alg ${alg} is not allowed for this issuer`); // 7
    const kid = h.kid;
    if (has(h, "kid") && (typeof kid !== "string" || kid.length === 0)) {
      throw new JoseError("key_not_found", "kid must be a non-empty string");
    }
    return { parsed, reg, alg, kid: kid as string | undefined, clientId };
  }

  /** Multi-tenant registrations match a string `tenant` equal to the pin; single-tenant ones only an absent `tenant`. */
  private match(iss: string, c: Record<string, unknown>): ResolvedIdJagRegistration {
    const same = this.regs.filter((r) => r.issuer === iss);
    if (same.length === 0) throw new JoseError("issuer_unknown", "the issuer is not registered at this authorization server");
    const present = has(c, TENANT_CLAIM);
    const hits = same.filter((r) => (r.pin ? present && c[TENANT_CLAIM] === r.pin.value : !present));
    if (hits.length === 0) throw new JoseError("tenant_unknown", "the issuer is registered, but not for this tenant");
    if (hits.length > 1) throw new JoseError("issuer_ambiguous", "the grant matches more than one registration");
    return hits[0]!;
  }

  // ---------------------------------------------------------------- steps 9-18

  private async afterKeys(
    p: Pending,
    keys: Awaited<ReturnType<KeySource["keysFor"]>>,
    resource: string | null,
    scope: string | null,
    now: number,
  ): Promise<IdJagGrant> {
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
    const pol = reg.policy;

    // 10: claim types
    const sub = reqStr(c, "sub");
    const aud = req(c, "aud");
    let auds: string[];
    if (typeof aud === "string") auds = [aud];
    else if (Array.isArray(aud) && aud.length > 0 && aud.every((a) => typeof a === "string")) auds = aud as string[];
    else throw new JoseError("claim_invalid", "aud must be a string or a non-empty array of strings");
    const grantClient = reqStr(c, "client_id");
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
    const grantResources = resourcesClaim(c);
    for (const name of ["tenant", "aud_tenant", "aud_sub", "email"]) {
      if (has(c, name) && typeof c[name] !== "string") throw new JoseError("claim_invalid", `${name} must be a string`);
    }
    if (has(c, "email_verified") && typeof c.email_verified !== "boolean") {
      throw new JoseError("claim_invalid", "email_verified must be a boolean");
    }
    if (has(c, "act") && !isObj(c.act)) throw new JoseError("claim_invalid", "act must be an object");
    if (has(c, "authorization_details") && !Array.isArray(c.authorization_details)) {
      throw new JoseError("claim_invalid", "authorization_details must be an array");
    }
    if (has(c, "sub_id") && !isObj(c.sub_id)) throw new JoseError("claim_invalid", "sub_id must be an object");

    if (has(c, "cnf")) throw new JoseError("cnf_unsupported", "cnf (sender-constrained grants) is not supported"); // 11
    if (auds.length !== 1 || auds[0] !== this.issuer) { // 12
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

    if (grantClient !== p.clientId) throw refuse("client_mismatch", "the grant was issued to another client"); // 15
    if (pol.clients !== undefined && !pol.clients.includes(p.clientId)) { // 16
      throw refuse("client_not_allowed", "this client is not allowed for this identity provider");
    }
    if (pol.subjects !== undefined && !pol.subjects.includes(sub)) throw new JoseError("agent_not_allowed", "this user is not allowed");
    if (pol.subject_prefix !== undefined && !sub.startsWith(pol.subject_prefix)) {
      throw new JoseError("agent_not_allowed", "this user is not allowed");
    }
    for (const [name, allowed] of Object.entries(pol.claims ?? {})) {
      if (!claimMatches(has(c, name) ? c[name] : undefined, allowed, has(c, name))) {
        throw new JoseError("agent_not_allowed", `claim ${name} does not match the policy`);
      }
    }

    for (const r of grantResources) { // 17
      if (!this.resources.includes(r)) throw new JoseError("resource_not_allowed", "the grant names a resource this server does not govern");
    }
    if (grantResources.length === 0 && this.requireResource) throw new JoseError("resource_missing", "the grant has no resource claim");
    let resources: string[];
    if (resource) {
      const covered = grantResources.length > 0 ? grantResources : this.resources;
      if (!covered.includes(resource)) throw refuse("resource_mismatch", "the requested resource is not covered by the grant");
      resources = [resource];
    } else {
      resources = [...grantResources];
    }

    const granted = grantScope(scope, typeof c.scope === "string" ? c.scope : null, pol.scopes, pol.default_scope); // 18

    const grant: IdJagGrant = {
      user: Object.freeze({ issuer: iss(c), tenant: reg.tenant ?? null, subject: sub }),
      clientId: p.clientId,
      scope: granted,
      scopes: granted ? granted.split(" ") : [],
      resources,
      registration: reg.id,
      claims: Object.freeze({ ...c }),
      jti,
      exp,
    };
    if (reg.trustEmail) {
      if (typeof c.email === "string") grant.email = c.email;
      grant.emailVerified = c.email_verified === true;
    }
    if (reg.trustAudSub && typeof c.aud_sub === "string") grant.audSub = c.aud_sub;
    return grant;
  }
}

const iss = (c: Record<string, unknown>) => c.iss as string;

function resourcesClaim(c: Record<string, unknown>): string[] {
  if (!has(c, "resource")) return [];
  const r = c.resource;
  if (typeof r === "string" && r.length > 0) return [r];
  if (
    Array.isArray(r) &&
    r.length > 0 &&
    r.every((x) => typeof x === "string" && x.length > 0) &&
    new Set(r).size === r.length
  ) {
    return [...(r as string[])];
  }
  throw new JoseError("claim_invalid", "resource must be a non-empty string or an array of unique non-empty strings");
}

/** Step 18: as WAG step 17, with `allowed` undefined meaning no restriction. */
function grantScope(
  requestScope: string | null,
  grantScopeClaim: string | null,
  allowed: readonly string[] | undefined,
  dflt: string | undefined,
): string {
  const reqd = splitScope(requestScope);
  const asserted = splitScope(grantScopeClaim); // an empty or all-space claim counts as absent
  const allowedSet = allowed === undefined ? undefined : new Set(allowed);
  if (reqd.length > 0) {
    // Unlike WAG: without a scope claim the IdP authorized nothing beyond default_scope.
    const authorized = new Set(asserted.length > 0 ? asserted : splitScope(dflt));
    if (reqd.some((s) => !authorized.has(s))) throw refuse("scope_not_allowed", "requested scope exceeds the grant's scope");
    if (allowedSet && reqd.some((s) => !allowedSet.has(s))) throw refuse("scope_not_allowed", "a requested scope is not allowed here");
    return reqd.join(" ");
  }
  if (asserted.length > 0) {
    const granted = asserted.filter((s) => !allowedSet || allowedSet.has(s));
    if (granted.length === 0) throw refuse("scope_not_allowed", "none of the grant's scopes is allowed here", "access_denied");
    return granted.join(" ");
  }
  return splitScope(dflt).join(" ");
}

// ------------------------------------------------------------------------------- dispatch

/**
 * Which verifier handles a jwt-bearer assertion, decided only on `typ`: "idjag" for
 * `oauth-id-jag+jwt`; "wag" for `oauth-wag+jwt`, `JWT` or absent (the WAG verifier then decides
 * whether the Claude Tag profile allows the latter two); "none" for any other type or a malformed
 * assertion: refuse it (the WAG verifier would report malformed/typ_invalid).
 */
export function dispatch(assertion: string): "wag" | "idjag" | "none" {
  let header: Record<string, unknown>;
  try {
    header = parseCompact(assertion).header;
  } catch {
    return "none";
  }
  if (!has(header, "typ")) return "wag";
  const typ = normTyp(header.typ);
  if (typ === IDJAG_TYP) return "idjag";
  if (typ === WAG_TYP || typ === "jwt") return "wag";
  return "none";
}

// ------------------------------------------------------------------------------- signer

const NAMED_CLAIMS = new Set([
  "iss", "sub", "aud", "client_id", "iat", "exp", "nbf", "jti", "cnf", "scope", "resource", "tenant", "aud_tenant", "email",
]);

export interface SignIdJagOptions {
  /** The IdP's issuer identifier (https). */
  issuer: string;
  subject: string;
  /** The resource authorization server's issuer. A one-element array is kept as an array. */
  audience: string | readonly string[];
  client_id: string;
  /** Issue time, Unix seconds. */
  now?: number;
  /** Lifetime in seconds, 1..3600 (default 300). */
  ttl?: number;
  /** 128 random bits by default. */
  jti?: string;
  scope?: string;
  resource?: string | readonly string[];
  tenant?: string;
  aud_tenant?: string;
  email?: string;
  /** Further claims; named claims and cnf cannot be set here. */
  claims?: Record<string, unknown>;
}

/**
 * Sign an ID-JAG (`typ: oauth-id-jag+jwt`), for tests and mock IdPs. Payload order: iss, sub, aud,
 * client_id, jti, iat, exp, then scope, resource, tenant, aud_tenant, email and `claims`.
 * @throws SignError for invalid arguments.
 */
export async function signIdJag(key: SigningKey, o: SignIdJagOptions): Promise<string> {
  try {
    checkIssuerUrl(o.issuer);
  } catch (e) {
    throw new SignError((e as Error).message);
  }
  if (typeof o.subject !== "string" || !o.subject) throw new SignError("subject must be a non-empty string");
  if (typeof o.client_id !== "string" || !o.client_id) throw new SignError("client_id must be a non-empty string");
  let aud: string | string[];
  if (typeof o.audience === "string") aud = o.audience;
  else {
    aud = [...o.audience];
    if (aud.length !== 1 || typeof aud[0] !== "string") throw new SignError("audience must be a single value");
  }
  if ((typeof aud === "string" && !aud) || (Array.isArray(aud) && !aud[0])) throw new SignError("audience must be non-empty");
  const ttl = o.ttl ?? DEFAULT_TTL;
  if (!Number.isInteger(ttl) || ttl <= 0 || ttl > MAX_TTL) throw new SignError(`ttl must be between 1 and ${MAX_TTL} seconds`);
  if (o.jti !== undefined && (typeof o.jti !== "string" || !o.jti)) throw new SignError("jti must be a non-empty string");
  if (o.now !== undefined && !(typeof o.now === "number" && Number.isFinite(o.now))) throw new SignError("now must be a finite number");
  for (const name of ["scope", "tenant", "aud_tenant", "email"] as const) {
    if (o[name] !== undefined && typeof o[name] !== "string") throw new SignError(`${name} must be a string`);
  }
  let res: string | string[] | undefined;
  if (o.resource !== undefined) {
    res = typeof o.resource === "string" ? o.resource : [...o.resource];
    if (
      res.length === 0 ||
      (Array.isArray(res) && (!res.every((r) => typeof r === "string" && r.length > 0) || new Set(res).size !== res.length))
    ) {
      throw new SignError("resource must be a non-empty string or a list of unique non-empty strings");
    }
  }
  const extra = { ...(o.claims ?? {}) };
  if (Object.prototype.hasOwnProperty.call(extra, "__proto__")) throw new SignError("claims cannot set __proto__");
  const bad = Object.keys(extra).filter((k) => NAMED_CLAIMS.has(k));
  if (bad.length > 0) throw new SignError(`claims cannot set ${bad.sort().join(", ")} (pass named claims as options)`);
  const iat = Math.floor(o.now ?? Date.now() / 1000);
  const payload: Jwk = {
    iss: o.issuer,
    sub: o.subject,
    aud,
    client_id: o.client_id,
    jti: o.jti ?? b64uEncode(globalThis.crypto.getRandomValues(new Uint8Array(16))),
    iat,
    exp: iat + ttl,
  };
  if (o.scope !== undefined) payload.scope = o.scope;
  if (res !== undefined) payload.resource = res;
  if (o.tenant !== undefined) payload.tenant = o.tenant;
  if (o.aud_tenant !== undefined) payload.aud_tenant = o.aud_tenant;
  if (o.email !== undefined) payload.email = o.email;
  Object.assign(payload, extra);
  const header: Jwk = { typ: IDJAG_TYP, alg: key.alg };
  if (key.kid !== undefined) header.kid = key.kid;
  try {
    return await encodeCompact(header, payload, key);
  } catch (e) {
    if (e instanceof Error && e.message === "non-finite number") throw new SignError("claims must be JSON (no NaN or Infinity)");
    throw e;
  }
}
