/** Registrations, policies and configuration validation. */

import { ConfigError } from "./errors.js";
import { isSupportedAlg, jwkShape, type Alg, type Jwk } from "./jose.js";
import type { VerifiedGrant } from "./verify.js";

export const CLAUDE_TAG_ISSUER = "https://identity.anthropic.com/agents";
export const CLAUDE_TAG_JWKS_URI = "https://identity.anthropic.com/agents/jwks.json";
/** Claims that must never drive an authorization decision (draft section 10). */
const UNAUTHORIZING_CLAIMS = new Set(["nickname"]);
const CLAUDE_TAG_SUBJECT_PREFIX = (org: string) => `wimse://identity.anthropic.com/org/${org}/agent/`;

const LABEL = "[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?";
export const HOST = `(?:${LABEL}(?:\\.${LABEL})*|\\[[0-9A-Fa-f:.]+\\])`;
const PORT = "(?::([0-9]{1,5}))?";
export const PCHAR = "(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})";
export const PATH = `(?:/${PCHAR}*)*`;
const QUERY = `(?:\\?(?:${PCHAR}|[/?])*)?`;
/** docs/design.md section 3 "URL grammar": identical in every oauth-wag language. */
const HTTPS_URL = new RegExp(`^https://${HOST}${PORT}${PATH}$`);
const HTTPS_URL_Q = new RegExp(`^https://${HOST}${PORT}${PATH}${QUERY}$`);
const LOOPBACK_URL = new RegExp(`^http://(?:localhost|127\\.0\\.0\\.1|\\[::1\\])${PORT}${PATH}$`);

/**
 * Check a URL against the grammar of docs/design.md section 3: literal lower-case https://, a DNS
 * name or bracketed IPv6 host, optional port up to 65535, an RFC 3986 path, no userinfo or fragment,
 * a query only if `allowQuery`. `allowLoopbackHttp` admits http://localhost, 127.0.0.1 and [::1]
 * (an authorization server in development; never a Workload Identity Provider).
 */
export function checkIssuerUrl(
  value: unknown,
  what = "issuer",
  allowLoopbackHttp = false,
  allowQuery = false,
): asserts value is string {
  if (typeof value !== "string") throw new Error(`${what} must be a string`);
  let m = (allowQuery ? HTTPS_URL_Q : HTTPS_URL).exec(value);
  if (!m && allowLoopbackHttp) m = LOOPBACK_URL.exec(value);
  if (!m || (m[1] !== undefined && Number(m[1]) > 65535)) {
    throw new Error(`${what} must be an https URL without userinfo, query or fragment: ${JSON.stringify(value.slice(0, 80))}`);
  }
}

export interface TenantPin {
  claim: string;
  value: string;
}

/** Which agents of a registration get which scopes and resources. All set constraints must hold. */
export interface Policy {
  /** Exact, case-sensitive allow-list of `sub` values. */
  subjects?: readonly string[];
  /** `sub` must start with this (non-empty). */
  subject_prefix?: string;
  /** `{claim: allowed strings}`; an array claim matches if any element is allowed. */
  claims?: Readonly<Record<string, readonly string[]>>;
  /** Scopes that may be granted (none if omitted). */
  scopes?: readonly string[];
  /** Granted when neither the request nor the grant names a scope. */
  default_scope?: string;
  /** If set, a requested `resource` must be one of these. */
  resources?: readonly string[];
  /** Extra check after the declarative rules. */
  check?: (grant: VerifiedGrant) => boolean | Promise<boolean>;
}

/** A trusted Workload Identity Provider (or one partition of a shared issuer). */
export interface Registration {
  id: string;
  issuer?: string;
  policy?: Policy;
  /** Exactly one key source: inline JWK Set, jwks_uri, or discovery. Keys never come from the grant. */
  jwks?: { keys: Jwk[] };
  jwks_uri?: string;
  discovery?: "openid" | "oauth";
  tenant?: TenantPin;
  aud_tenants?: readonly string[];
  /** Default ["ES256"]. */
  algorithms?: readonly string[];
  max_lifetime?: number;
  /** "claude_tag": the Claude Tag compatibility profile (off unless set). */
  profile?: "claude_tag";
}

/** A validated registration with the profile applied. */
export interface ResolvedRegistration {
  id: string;
  issuer: string;
  policy: Policy;
  jwks?: { keys: Jwk[] };
  jwks_uri?: string;
  discovery?: "openid" | "oauth";
  tenant?: TenantPin;
  aud_tenants?: readonly string[];
  algorithms: readonly Alg[];
  max_lifetime?: number;
  subjectPrefixRule?: string;
  extraTyps: readonly (string | undefined)[];
}

/** The Claude Tag compatibility profile for one Claude organization (`org_...`). */
export function claudeTag(org: string, policy: Policy, id = "claude-tag"): Registration {
  return { id, profile: "claude_tag", tenant: { claim: "tenant", value: org }, policy };
}

const KNOWN_POLICY = new Set(["subjects", "subject_prefix", "claims", "scopes", "default_scope", "resources", "check"]);
const KNOWN_REG = new Set([
  "id", "issuer", "policy", "jwks", "jwks_uri", "discovery", "tenant", "aud_tenants", "algorithms", "max_lifetime", "profile",
]);

export const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

export function strList(v: unknown, what: string): string[] {
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) {
    throw new ConfigError("policy_invalid", `${what} must be a list of strings`);
  }
  return [...v];
}

function validatedPolicy(p: unknown, id: string): Policy {
  if (!isObj(p)) throw new ConfigError("policy_invalid", `registration ${id}: policy must be an object`);
  for (const [k, v] of Object.entries(p)) {
    if (!KNOWN_POLICY.has(k)) throw new ConfigError("policy_invalid", `registration ${id}: unknown policy field ${k}`);
    if (v === null) throw new ConfigError("policy_invalid", `registration ${id}: policy ${k} must not be null`);
  }
  const out: Policy = {};
  if (p.subjects !== undefined) {
    out.subjects = strList(p.subjects, "policy subjects");
    if (out.subjects.length === 0) throw new ConfigError("policy_invalid", "policy subjects must not be empty (omit it instead)");
  }
  if (p.scopes !== undefined) out.scopes = strList(p.scopes, "policy scopes");
  if (p.resources !== undefined) out.resources = strList(p.resources, "policy resources");
  for (const k of ["subject_prefix", "default_scope"] as const) {
    if (p[k] !== undefined) {
      if (typeof p[k] !== "string") throw new ConfigError("policy_invalid", `policy ${k} must be a string`);
      out[k] = p[k] as string;
    }
  }
  if (p.claims !== undefined) {
    if (!isObj(p.claims)) throw new ConfigError("policy_invalid", "policy claims must map claim names to lists of strings");
    const claims: Record<string, string[]> = Object.create(null);
    for (const [k, v] of Object.entries(p.claims)) {
      if (UNAUTHORIZING_CLAIMS.has(k)) throw new ConfigError("policy_invalid", `policy cannot authorize on ${k}`);
      claims[k] = strList(v, `policy claims[${k}]`);
    }
    out.claims = claims;
  }
  if (out.default_scope) {
    const allowed = new Set(out.scopes ?? []);
    if (out.default_scope.split(" ").some((sc) => sc && !allowed.has(sc))) {
      throw new ConfigError("policy_invalid", "policy default_scope must be within scopes");
    }
  }
  if (p.check !== undefined) {
    if (typeof p.check !== "function") throw new ConfigError("policy_invalid", "policy check must be a function");
    out.check = p.check as Policy["check"];
  }
  return out;
}

function constrainsAgents(p: Policy, tenantClaim: string | undefined): boolean {
  const ignore = new Set(["iss", "aud", tenantClaim]);
  return (
    (p.subjects !== undefined && p.subjects.length > 0) ||
    (typeof p.subject_prefix === "string" && p.subject_prefix.length > 0) ||
    (p.claims !== undefined && Object.entries(p.claims).some(([k, v]) => !ignore.has(k) && v.length > 0))
  );
}

/** Apply the profile and validate in the documented order (docs/design.md section 3). */
export function resolveRegistration(input: Registration): ResolvedRegistration {
  if (!isObj(input)) throw new ConfigError("policy_invalid", "registration must be an object");
  if (typeof input.id !== "string" || !input.id) throw new ConfigError("policy_invalid", "registration id must be a non-empty string");
  const id = input.id;
  for (const [k, v] of Object.entries(input)) {
    if (!KNOWN_REG.has(k)) throw new ConfigError("policy_invalid", `registration ${id}: unknown field ${k}`);
    if (v === null && k !== "policy") throw new ConfigError("policy_invalid", `registration ${id}: ${k} must not be null`);
  }
  const tenantIn = input.tenant as unknown;
  if (tenantIn !== undefined && !isObj(tenantIn)) throw new ConfigError("policy_invalid", "tenant must be an object");
  let r: ResolvedRegistration;
  if (input.profile === "claude_tag") {
    const org = input.tenant?.value;
    if (typeof org !== "string" || !org) {
      throw new ConfigError("tenant_required", `registration ${id}: the Claude Tag profile needs the org`);
    }
    if (
      (input.issuer !== undefined && input.issuer !== CLAUDE_TAG_ISSUER) ||
      input.jwks !== undefined ||
      input.jwks_uri !== undefined ||
      input.discovery !== undefined ||
      (input.algorithms !== undefined && !(input.algorithms.length === 1 && input.algorithms[0] === "ES256")) ||
      input.max_lifetime !== undefined ||
      input.tenant?.claim !== "tenant"
    ) {
      throw new ConfigError(
        "policy_invalid",
        `registration ${id}: the Claude Tag profile sets the issuer, keys, algorithms, lifetime and tenant claim itself`,
      );
    }
    r = {
      id,
      issuer: CLAUDE_TAG_ISSUER,
      policy: input.policy as Policy,
      jwks_uri: CLAUDE_TAG_JWKS_URI,
      tenant: { claim: "tenant", value: org },
      aud_tenants: Array.isArray(input.aud_tenants) ? [...input.aud_tenants] : input.aud_tenants,
      algorithms: ["ES256"],
      max_lifetime: 600,
      subjectPrefixRule: CLAUDE_TAG_SUBJECT_PREFIX(org),
      extraTyps: ["jwt", undefined],
    };
  } else if (input.profile !== undefined) {
    throw new ConfigError("policy_invalid", `registration ${id}: unknown profile ${String(input.profile)}`);
  } else {
    r = {
      id,
      issuer: input.issuer as string,
      policy: input.policy as Policy,
      // Copies: a caller mutating its own config objects must not change a built verifier.
      jwks: input.jwks === undefined ? undefined : structuredClone(input.jwks),
      jwks_uri: input.jwks_uri,
      discovery: input.discovery,
      tenant: input.tenant === undefined ? undefined : { ...input.tenant },
      aud_tenants: Array.isArray(input.aud_tenants) ? [...input.aud_tenants] : input.aud_tenants,
      algorithms: (Array.isArray(input.algorithms) ? [...input.algorithms] : (input.algorithms ?? ["ES256"])) as Alg[],
      max_lifetime: input.max_lifetime,
      extraTyps: [],
    };
  }
  // issuer_invalid
  try {
    checkIssuerUrl(r.issuer);
  } catch (e) {
    throw new ConfigError("issuer_invalid", `registration ${id}: ${(e as Error).message}`);
  }
  checkKeySource(id, r.jwks, r.jwks_uri, r.discovery); // keys_missing
  checkAlgorithms(id, r.algorithms); // alg_forbidden
  // policy_missing
  if (r.policy === undefined || r.policy === null) throw new ConfigError("policy_missing", `registration ${id}: a policy is required`);
  // policy_invalid
  if (r.tenant !== undefined) {
    const t = r.tenant as unknown as Record<string, unknown>;
    if (typeof t.claim !== "string" || !t.claim || typeof t.value !== "string" || !t.value) {
      throw new ConfigError("policy_invalid", `registration ${id}: a tenant pin needs a claim and a non-empty value`);
    }
  }
  if (r.aud_tenants !== undefined) {
    r.aud_tenants = strList(r.aud_tenants, `registration ${id}: aud_tenants`);
    if (r.aud_tenants.length === 0) throw new ConfigError("policy_invalid", `registration ${id}: aud_tenants must not be empty (omit it)`);
  }
  if (r.max_lifetime !== undefined && !(Number.isInteger(r.max_lifetime) && r.max_lifetime > 0)) {
    throw new ConfigError("policy_invalid", `registration ${id}: max_lifetime must be a positive integer`);
  }
  r.policy = validatedPolicy(r.policy, id);
  if (r.tenant) Object.freeze(r.tenant);
  Object.freeze(r.algorithms);
  if (r.aud_tenants) Object.freeze(r.aud_tenants);
  // policy_issuer_only
  if (!constrainsAgents(r.policy, r.tenant?.claim) && r.subjectPrefixRule === undefined) {
    throw new ConfigError(
      "policy_issuer_only",
      `registration ${id}: the policy must restrict agents (subjects, subject_prefix or claims), not only the issuer`,
    );
  }
  return r;
}

/** Exactly one usable key source (`keys_missing`). Shared by WAG and ID-JAG registrations. */
/** Exactly one usable key source; `allowLoopback` (ID-JAG development option) admits an http loopback jwks_uri. */
export function checkKeySource(id: string, jwks: unknown, jwksUri: unknown, discovery: unknown, allowLoopback = false): void {
  const sources = [jwks !== undefined, jwksUri !== undefined, discovery !== undefined].filter(Boolean).length;
  if (sources !== 1) throw new ConfigError("keys_missing", `registration ${id}: set exactly one of jwks, jwks_uri, discovery`);
  if (jwks !== undefined) {
    if (!isObj(jwks) || !Array.isArray(jwks.keys)) throw new ConfigError("keys_missing", `registration ${id}: jwks is not a JWK Set`);
    const usable = (jwks.keys as unknown[]).filter((k) => {
      try {
        jwkShape(k);
        return true;
      } catch {
        return false;
      }
    });
    if (usable.length === 0) throw new ConfigError("keys_missing", `registration ${id}: the JWK Set has no usable key`);
  }
  if (jwksUri !== undefined) {
    try {
      checkIssuerUrl(jwksUri, "jwks_uri", allowLoopback, true);
    } catch (e) {
      throw new ConfigError("keys_missing", `registration ${id}: ${(e as Error).message}`);
    }
  }
  if (discovery !== undefined && discovery !== "openid" && discovery !== "oauth") {
    throw new ConfigError("keys_missing", `registration ${id}: discovery must be "openid" or "oauth"`);
  }
}

/** A non-empty list of supported algorithms (`alg_forbidden`). */
export function checkAlgorithms(id: string, algorithms: unknown): asserts algorithms is readonly Alg[] {
  if (!Array.isArray(algorithms) || algorithms.length === 0) {
    throw new ConfigError("alg_forbidden", `registration ${id}: algorithms must be a non-empty list`);
  }
  for (const a of algorithms) {
    if (!isSupportedAlg(a)) throw new ConfigError("alg_forbidden", `registration ${id}: algorithm ${String(a)} is not allowed`);
  }
}

export function checkUnambiguous(regs: readonly ResolvedRegistration[]): void {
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
      if (!a.tenant || !b.tenant || a.tenant.claim !== b.tenant.claim || a.tenant.value === b.tenant.value) {
        throw new ConfigError(
          "issuer_ambiguous",
          `registrations ${a.id} and ${b.id} for ${a.issuer} could match the same grant; pin each to a distinct value of the same tenant claim`,
        );
      }
    }
  }
}
