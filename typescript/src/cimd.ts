/**
 * Client ID Metadata Documents (CIMD): URL client_ids and their `private_key_jwt` keys.
 *
 * Implements docs/design-cimd.md (draft-ietf-oauth-client-id-metadata-document-03). A client whose
 * `client_id` is an https URL publishes its metadata there; the authorization server fetches it
 * (with an SSRF guard), validates it, caches it and authenticates the client with its keys:
 *
 * ```ts
 * import { ClientAuthenticator, Resolver, cimdSettings } from "oauth-wag/cimd";
 *
 * const settings = cimdSettings({ issuer: "https://as.example.com", token_endpoint: "https://as.example.com/token" });
 * const resolver = new Resolver(settings);            // Node: built-in safe fetcher
 * const clients = new ClientAuthenticator(settings);
 * const metadata = await resolver.resolve(form.get("client_id"));
 * const client = await clients.authenticate(form, metadata);
 * // Only a verified credential (private_key_jwt) authenticates a client: a public client (method
 * // `none`) presenting an ID-JAG must get client_auth_required, so pass null for it.
 * const grant = await idjag.verify(assertion, { clientId: client.authenticated ? client.client_id : null, resource });
 * ```
 *
 * **Runtimes.** The built-in fetcher ({@link createSafeFetcher}) runs on Node only: it resolves the
 * host once, refuses the fetch if any address is special-use, and connects only to a checked
 * address. On Deno, Bun, Cloudflare Workers and other edge runtimes, `fetch()` cannot enforce that
 * address check, so {@link Resolver} and {@link ClientAuthenticator} require an injected `fetcher`
 * there (one that goes through an egress proxy that blocks internal addresses, for example) and
 * throw a ConfigError without one. They never fall back to the global `fetch`.
 *
 * Failures are {@link WagError} with the reason table {@link CIMD_REASONS} (`invalid_client`;
 * `client_metadata_unavailable` is HTTP 503).
 *
 * @module
 */

import { utf8, utf8Strict } from "./b64.js";
import { HOST, PATH, PCHAR, checkIssuerUrl, isObj } from "./config.js";
import { CIMD_REASONS, ConfigError, JoseError, WagError, type CimdReason } from "./errors.js";
import { PRIVATE_MEMBERS, isSupportedAlg, parseCompact, parseJsonObject, parseJwks, verifySignature, type Alg, type Jwk, type ParsedJws, type PublicKey } from "./jose.js";
import type { Fetcher, HttpResponse } from "./keys.js";
import { MemoryReplayStore, netstringDigest, type ReplayStore } from "./replay.js";
import {
  FetchRefused,
  FetchTimeout,
  FetchUnavailable,
  createSafeFetcher,
  isLoopbackName,
  isNodeRuntime,
  isSpecialUse,
  isTransientFetchError,
  parseIp,
  type SafeFetcherOptions,
} from "./safe-fetch.js";
import { MAX_CLOCK_SKEW, has, isNum, normTyp } from "./verify.js";

export { CIMD_REASONS, FetchRefused, FetchTimeout, FetchUnavailable, createSafeFetcher, isSpecialUse, isTransientFetchError };
export type { CimdReason, Fetcher, HttpResponse, SafeFetcherOptions };

export const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const AUTH_METHODS = ["private_key_jwt", "none"] as const;
export type AuthMethod = (typeof AUTH_METHODS)[number];
const ASSERTION_TYPS = ["client-authentication+jwt", "jwt"];

function refuse(reason: CimdReason, detail: string): WagError {
  return new WagError(reason, detail, {
    reasons: CIMD_REASONS,
    status: reason === "client_metadata_unavailable" ? 503 : undefined,
  });
}

// ------------------------------------------------------------------------------- settings

/** How this authorization server accepts CIMD clients (design-cimd.md section 2). JSON shape. */
export interface CimdSettingsInput {
  issuer: string;
  token_endpoint?: string | null;
  trusted_identifiers?: readonly string[];
  /** Exact host names or `*.example.com` (any subdomain, not the apex). Null/absent = any host. */
  allowed_hosts?: readonly string[] | null;
  allow_query?: boolean;
  auth_methods?: readonly AuthMethod[];
  grant_types?: readonly string[];
  response_types?: readonly string[];
  max_document_bytes?: number;
  /** Seconds, in (0, 60]; a hard deadline for the whole fetch. */
  fetch_timeout?: number;
  min_cache_ttl?: number;
  max_cache_ttl?: number;
  /** Seconds between fetch attempts for one client_id after a failure, in [0, 86400]. */
  min_fetch_interval?: number;
  /** Bound on cached documents and on remembered failures (each; oldest evicted first). */
  max_entries?: number;
  /** Read limit in bytes for a document's `jwks_uri` key set. */
  max_jwks_bytes?: number;
  clock_skew?: number;
  max_assertion_lifetime?: number;
  /** Development only: localhost/loopback hosts and http for them. */
  allow_loopback?: boolean;
}

/** Validated, frozen settings (see {@link cimdSettings}). */
export interface CimdSettings {
  readonly issuer: string;
  readonly token_endpoint: string | null;
  readonly trusted_identifiers: readonly string[];
  readonly allowed_hosts: readonly string[] | null;
  readonly allow_query: boolean;
  readonly auth_methods: readonly AuthMethod[];
  readonly grant_types: readonly string[];
  readonly response_types: readonly string[];
  readonly max_document_bytes: number;
  readonly fetch_timeout: number;
  readonly min_cache_ttl: number;
  readonly max_cache_ttl: number;
  readonly min_fetch_interval: number;
  readonly max_entries: number;
  readonly max_jwks_bytes: number;
  readonly clock_skew: number;
  readonly max_assertion_lifetime: number;
  readonly allow_loopback: boolean;
}

const DEFAULTS: Omit<CimdSettings, "issuer"> = {
  token_endpoint: null,
  trusted_identifiers: [],
  allowed_hosts: null,
  allow_query: false,
  auth_methods: AUTH_METHODS,
  grant_types: ["authorization_code", "refresh_token", JWT_BEARER],
  response_types: ["code"],
  max_document_bytes: 5120,
  fetch_timeout: 5,
  min_cache_ttl: 300,
  max_cache_ttl: 86400,
  min_fetch_interval: 10,
  max_entries: 10000,
  max_jwks_bytes: 16384,
  clock_skew: 30,
  max_assertion_lifetime: 300,
  allow_loopback: false,
};

const validated = new WeakSet<object>();
const HOST_PATTERN = new RegExp(`^(?:\\*\\.)?${HOST}$`);

/**
 * Validate settings strictly: unknown or null members are `verifier_invalid` (a null
 * `token_endpoint` or `allowed_hosts` means unset); `issuer`/`token_endpoint` problems are
 * `issuer_invalid`. Returns a frozen object.
 * @throws ConfigError
 */
export function cimdSettings(input: CimdSettingsInput | CimdSettings): CimdSettings {
  if (isObj(input) && validated.has(input)) return input as CimdSettings;
  if (!isObj(input)) throw new ConfigError("verifier_invalid", "settings must be an object");
  for (const [k, v] of Object.entries(input)) {
    if (k !== "issuer" && !has(DEFAULTS, k)) throw new ConfigError("verifier_invalid", `unknown setting ${k}`);
    if ((v === null || v === undefined) && k !== "token_endpoint" && k !== "allowed_hosts") {
      throw new ConfigError("verifier_invalid", `${k} must not be null`);
    }
  }
  if (typeof input.issuer !== "string") throw new ConfigError("issuer_invalid", "issuer is required");
  const s = { ...DEFAULTS, ...Object.fromEntries(Object.entries(input).filter(([, v]) => v !== null && v !== undefined)) } as {
    -readonly [K in keyof CimdSettings]: CimdSettings[K];
  };
  try {
    checkIssuerUrl(s.issuer, "issuer", true);
    if (s.token_endpoint !== null) checkIssuerUrl(s.token_endpoint, "token_endpoint", true);
  } catch (e) {
    throw new ConfigError("issuer_invalid", (e as Error).message);
  }
  const strings = (name: keyof CimdSettings, emptyOk: boolean): string[] => {
    const v: unknown = s[name];
    if (!Array.isArray(v) || !v.every((x) => typeof x === "string" && x.length > 0) || (!emptyOk && v.length === 0)) {
      throw new ConfigError("verifier_invalid", `${name} must be a ${emptyOk ? "" : "non-empty "}list of strings`);
    }
    return [...v];
  };
  s.trusted_identifiers = Object.freeze(strings("trusted_identifiers", true));
  if (s.allowed_hosts !== null) {
    const hosts = strings("allowed_hosts", false);
    if (!hosts.every((h) => HOST_PATTERN.test(h))) throw new ConfigError("verifier_invalid", "allowed_hosts entries must be host names or *.domain");
    s.allowed_hosts = Object.freeze(hosts.map((h) => h.toLowerCase()));
  }
  const methods = strings("auth_methods", false);
  const bad = methods.find((m) => !(AUTH_METHODS as readonly string[]).includes(m));
  if (bad !== undefined) throw new ConfigError("verifier_invalid", `auth_methods may only list private_key_jwt and none, not ${JSON.stringify(bad)}`);
  if (new Set(methods).size !== methods.length) throw new ConfigError("verifier_invalid", "auth_methods has duplicates");
  s.auth_methods = Object.freeze(methods as AuthMethod[]);
  s.grant_types = Object.freeze(strings("grant_types", false));
  s.response_types = Object.freeze(strings("response_types", false));
  for (const name of ["allow_query", "allow_loopback"] as const) {
    if (typeof s[name] !== "boolean") throw new ConfigError("verifier_invalid", `${name} must be a boolean`);
  }
  for (const name of ["max_document_bytes", "min_cache_ttl", "max_cache_ttl", "max_assertion_lifetime", "max_entries", "max_jwks_bytes"] as const) {
    if (!(Number.isInteger(s[name]) && s[name] >= 1)) throw new ConfigError("verifier_invalid", `${name} must be an integer of at least 1`);
  }
  if (s.min_cache_ttl > s.max_cache_ttl) throw new ConfigError("verifier_invalid", "min_cache_ttl must not exceed max_cache_ttl");
  if (!(Number.isInteger(s.clock_skew) && s.clock_skew >= 0 && s.clock_skew <= MAX_CLOCK_SKEW)) {
    throw new ConfigError("verifier_invalid", `clock_skew must be between 0 and ${MAX_CLOCK_SKEW}`);
  }
  if (!(typeof s.fetch_timeout === "number" && s.fetch_timeout > 0 && s.fetch_timeout <= 60)) {
    throw new ConfigError("verifier_invalid", "fetch_timeout must be a number of seconds in (0, 60]");
  }
  const mfi = s.min_fetch_interval;
  if (!(typeof mfi === "number" && Number.isFinite(mfi) && mfi >= 0 && mfi <= 86400)) {
    throw new ConfigError("verifier_invalid", "min_fetch_interval must be a number of seconds in [0, 86400]");
  }
  const out = Object.freeze(s);
  validated.add(out);
  return out;
}

// ------------------------------------------------------------------------------- client_id URLs

function isLoopback(host: string): boolean {
  if (isLoopbackName(host)) return true;
  const ip = parseIp(host);
  return ip !== null && ip.loopback;
}

/**
 * Section 3 step 5: a host whose last label is all digits or starts with `0x` must be a canonical
 * dotted-decimal IPv4 address; URL parsers read `127.1`, `2130706433`, `0x7f.1` or `0177.0.0.1`
 * as other addresses.
 */
function nonCanonicalNumericHost(host: string): boolean {
  if (host.includes(":")) return false; // IPv6 literal
  const last = host.slice(host.lastIndexOf(".") + 1);
  if (!(/^[0-9]+$/.test(last) || last.startsWith("0x"))) return false;
  const ip = parseIp(host);
  return ip === null || ip.v6;
}

/**
 * Section 3 step 5: localhost names, special-use IP literals (loopback only with allow_loopback) and
 * non-canonical numeric hosts.
 */
function hostRefused(host: string, allowLoopback: boolean): boolean {
  const h = host.toLowerCase();
  if (nonCanonicalNumericHost(h)) return true;
  if (allowLoopback && isLoopback(h)) return false;
  if (isLoopbackName(h)) return true;
  return parseIp(h) !== null && isSpecialUse(h);
}

function hostAllowed(host: string, pattern: string): boolean {
  return pattern.startsWith("*.") ? host.endsWith(pattern.slice(1)) : host === pattern;
}

const CLIENT_ID = new RegExp(`^(https?)://(${HOST})(?::([0-9]{1,5}))?(${PATH})(\\?(?:${PCHAR}|[/?])*)?$`);

const unbracket = (host: string) => {
  const h = host.toLowerCase();
  return h.startsWith("[") ? h.slice(1, -1) : h;
};

/**
 * Is `url` a Client Identifier URL this server will fetch? (design-cimd.md section 3). Checked on
 * the exact string, never normalised.
 * @throws WagError `client_id_invalid`, `client_host_not_allowed` or `client_id_confusable`.
 */
export function checkClientId(url: string, settingsIn: CimdSettingsInput | CimdSettings): void {
  const settings = cimdSettings(settingsIn);
  const invalid = "client_id_invalid";
  if (typeof url !== "string") throw refuse(invalid, "client_id must be a string");
  if (!url.startsWith("https://") && !(settings.allow_loopback && url.startsWith("http://"))) {
    throw refuse(invalid, "client_id must be an https URL");
  }
  const hash = url.indexOf("#");
  const m = CLIENT_ID.exec(hash < 0 ? url : url.slice(0, hash));
  if (m === null || (m[3] !== undefined && Number(m[3]) > 65535)) {
    throw refuse(invalid, "client_id is not a valid URL (userinfo, host or port)");
  }
  const host = unbracket(m[2]!);
  if (m[1] === "http" && !isLoopback(host)) throw refuse(invalid, "http is only allowed for loopback hosts in development");
  const path = m[4]!;
  if (path === "" || path === "/") throw refuse(invalid, "client_id must have a path other than /");
  if (path.split("/").some((seg) => {
    const d = seg.toLowerCase().replaceAll("%2e", ".");
    return d === "." || d === "..";
  })) {
    throw refuse(invalid, "client_id must not contain dot segments");
  }
  if (hash >= 0) throw refuse(invalid, "client_id must not have a fragment");
  if (m[5] !== undefined && !settings.allow_query) throw refuse(invalid, "client_id must not have a query");
  if (hostRefused(host, settings.allow_loopback)) {
    throw refuse(invalid, "client_id host is localhost, a special-use address or a non-canonical IPv4 spelling");
  }
  if (settings.allowed_hosts !== null && !settings.allowed_hosts.some((p) => hostAllowed(host, p))) {
    throw refuse("client_host_not_allowed", "this client_id host is not allowed here");
  }
  if (url === settings.issuer || url === settings.token_endpoint || settings.trusted_identifiers.includes(url)) {
    throw refuse("client_id_confusable", "client_id equals an identifier this server trusts");
  }
}

// ------------------------------------------------------------------------------- documents

/** A validated Client ID Metadata Document (design-cimd.md section 6). */
export interface ClientMetadata {
  readonly client_id: string;
  /** The method selected for this client. */
  readonly auth_method: AuthMethod;
  /** Intersections with this server's grant and response types. */
  readonly grant_types: readonly string[];
  readonly response_types: readonly string[];
  readonly redirect_uris: readonly string[];
  readonly jwks?: { keys: Jwk[] };
  readonly jwks_uri?: string;
  readonly client_name?: string;
  readonly client_uri?: string;
  readonly logo_uri?: string;
  /** The raw parsed document. */
  readonly document?: Readonly<Record<string, unknown>>;
}

const SCHEME = /^([A-Za-z][A-Za-z0-9+.-]*):/;
const HTTPS_REDIRECT = /^https:\/\/[^/?#]+(?:[/?][\s\S]*)?$/i;
const HTTP_LOOPBACK_REDIRECT = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?(?:[/?][\s\S]*)?$/i;

/** Section 6 step 8: https; http on localhost/127.0.0.1/[::1]; or a private-use scheme with a dot. */
function redirectUriOk(uri: string): boolean {
  const m = SCHEME.exec(uri);
  if (m === null || uri.includes("#")) return false;
  for (let i = 0; i < uri.length; i++) {
    const c = uri.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f) return false;
  }
  const scheme = m[1]!.toLowerCase();
  if (scheme === "https") return HTTPS_REDIRECT.test(uri);
  if (scheme === "http") return HTTP_LOOPBACK_REDIRECT.test(uri);
  return scheme.includes("."); // RFC 8252 section 7.1 private-use (reverse domain) scheme
}

function strArray(doc: Record<string, unknown>, name: string): string[] | undefined {
  if (!has(doc, name)) return undefined;
  const v = doc[name];
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) throw refuse("client_metadata_invalid", `${name} must be an array of strings`);
  return v as string[];
}

function isWellFormedString(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
}

/** The host of a URL that passed the URL grammar, lower case, without brackets. */
const URL_HOST = /^[a-z]+:\/\/(\[[^\]]*\]|[^/:?#]*)/i;

/**
 * Parse and validate a fetched document for `clientId` (design-cimd.md section 6).
 * @throws WagError `client_metadata_invalid`, `client_id_mismatch`, `client_auth_method_unsupported`
 *   or `client_grant_types_unsupported`.
 */
export function validateDocument(clientId: string, body: Uint8Array | string, settingsIn: CimdSettingsInput | CimdSettings): ClientMetadata {
  const settings = cimdSettings(settingsIn);
  const invalid = "client_metadata_invalid";
  if (typeof body !== "string" && !(body instanceof Uint8Array)) throw refuse(invalid, "the document body must be a string or bytes");
  const raw = typeof body === "string" ? utf8.encode(body) : body;
  if (raw.length > settings.max_document_bytes) throw refuse(invalid, `the document is larger than ${settings.max_document_bytes} bytes`); // 1
  let doc: Record<string, unknown>;
  try {
    if (typeof body === "string" && !isWellFormedString(body)) throw new Error("lone surrogate");
    doc = parseJsonObject(raw, "client metadata document");
  } catch {
    throw refuse(invalid, "the document is not a UTF-8 I-JSON object");
  }

  if (typeof doc.client_id !== "string" || doc.client_id !== clientId) { // 2
    throw refuse("client_id_mismatch", "the document's client_id is not the URL it was fetched from");
  }
  for (const name of ["client_secret", "client_secret_expires_at"]) { // 3
    if (has(doc, name)) throw refuse(invalid, `${name} is not allowed in a client metadata document`);
  }

  const jwks = doc.jwks; // 4
  const jwksUri = doc.jwks_uri;
  if (has(doc, "jwks") && has(doc, "jwks_uri")) throw refuse(invalid, "jwks and jwks_uri are mutually exclusive");
  if (has(doc, "jwks")) {
    if (!isObj(jwks) || !Array.isArray(jwks.keys)) throw refuse(invalid, "jwks must be a JWK Set object");
    for (const k of jwks.keys as unknown[]) {
      if (!isObj(k)) throw refuse(invalid, "jwks keys must be objects");
      if (PRIVATE_MEMBERS.some((m) => has(k, m))) throw refuse(invalid, "jwks contains private key material");
    }
  }
  if (has(doc, "jwks_uri")) {
    try {
      checkIssuerUrl(jwksUri, "jwks_uri", settings.allow_loopback, true);
    } catch {
      throw refuse(invalid, "jwks_uri must be an https URL");
    }
    const host = unbracket(URL_HOST.exec(jwksUri)?.[1] ?? "");
    if (hostRefused(host, settings.allow_loopback)) {
      throw refuse(invalid, "jwks_uri host is localhost, a special-use address or a non-canonical IPv4 spelling");
    }
    if (settings.allowed_hosts !== null && !settings.allowed_hosts.some((p) => hostAllowed(host, p))) {
      throw refuse(invalid, "jwks_uri host is not allowed here");
    }
  }

  const methods = strArray(doc, "token_endpoint_auth_methods_supported"); // 5
  const single = doc.token_endpoint_auth_method;
  if (has(doc, "token_endpoint_auth_method") && typeof single !== "string") throw refuse(invalid, "token_endpoint_auth_method must be a string");
  const singleStr = single as string | undefined;
  if ([...(methods ?? []), ...(singleStr ? [singleStr] : [])].some((m) => m.startsWith("client_secret"))) {
    throw refuse(invalid, "shared-secret authentication methods are not allowed");
  }
  if (methods !== undefined && singleStr !== undefined && !methods.includes(singleStr)) {
    throw refuse(invalid, "token_endpoint_auth_method is not in token_endpoint_auth_methods_supported");
  }
  const declared = methods ?? (singleStr !== undefined ? [singleStr] : ["none"]); // 6
  const selected = settings.auth_methods.find((m) => declared.includes(m));
  if (selected === undefined) throw refuse("client_auth_method_unsupported", "no client authentication method in common");
  if (selected === "private_key_jwt" && jwks === undefined && jwksUri === undefined) { // 7
    throw refuse(invalid, "private_key_jwt needs jwks or jwks_uri");
  }

  const redirectUris = strArray(doc, "redirect_uris"); // 8
  const grants = strArray(doc, "grant_types");
  const responses = strArray(doc, "response_types");
  for (const uri of redirectUris ?? []) {
    if (!redirectUriOk(uri)) {
      throw refuse(invalid, "redirect_uris must be https, http on a loopback host, or a private-use scheme, without fragments");
    }
  }
  const grantsOk = [...new Set((grants ?? ["authorization_code"]).filter((g) => settings.grant_types.includes(g)))];
  const responsesOk = [...new Set((responses ?? ["code"]).filter((r) => settings.response_types.includes(r)))];
  if (grantsOk.length === 0 || responsesOk.length === 0) { // 9
    throw refuse("client_grant_types_unsupported", "no grant type or response type in common");
  }
  const optStr = (name: string) => (typeof doc[name] === "string" ? (doc[name] as string) : undefined);
  const out: { -readonly [K in keyof ClientMetadata]: ClientMetadata[K] } = {
    client_id: clientId,
    auth_method: selected,
    grant_types: Object.freeze(grantsOk),
    response_types: Object.freeze(responsesOk),
    redirect_uris: Object.freeze([...(redirectUris ?? [])]),
    document: Object.freeze(doc),
  };
  if (jwks !== undefined) out.jwks = jwks as { keys: Jwk[] };
  if (jwksUri !== undefined) out.jwks_uri = jwksUri as string;
  for (const name of ["client_name", "client_uri", "logo_uri"] as const) {
    const v = optStr(name);
    if (v !== undefined) out[name] = v;
  }
  return Object.freeze(out);
}

const LOOPBACK_REDIRECT = /^http:\/\/(127\.0\.0\.1|\[::1\])(?::[0-9]+)?([/?][\s\S]*)?$/;

function withoutLoopbackPort(uri: string): string | undefined {
  const m = LOOPBACK_REDIRECT.exec(uri);
  return m === null ? undefined : `http://${m[1]}${m[2] ?? ""}`;
}

/**
 * Simple string comparison, except that `http` loopback IP redirect URIs (127.0.0.1, [::1]) ignore
 * the port (RFC 8252 section 7.3). `registered` is a ClientMetadata or its list of URIs.
 */
export function matchesRedirectUri(registered: ClientMetadata | readonly string[], uri: string): boolean {
  const list = Array.isArray(registered) ? (registered as readonly string[]) : (registered as ClientMetadata).redirect_uris;
  if (list.includes(uri)) return true;
  const loose = withoutLoopbackPort(uri);
  return loose !== undefined && list.some((r) => withoutLoopbackPort(r) === loose);
}

const TOKEN = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;
const NO_SPACE = /^[^\s"]*$/;
const QUOTED = /^"[^"]*"$/;

/** One Cache-Control directive as [lower-case name, value or undefined], or null if malformed. Linear time. */
function directive(text: string): [string, string | undefined] | null {
  const eq = text.indexOf("=");
  const name = (eq < 0 ? text : text.slice(0, eq)).trim();
  if (!TOKEN.test(name)) return null;
  if (eq < 0) return [name.toLowerCase(), undefined];
  let value = text.slice(eq + 1).trim();
  if (value.startsWith('"')) {
    if (!QUOTED.test(value) || value.length < 2) return null;
    value = value.slice(1, -1);
  } else if (!NO_SPACE.test(value)) {
    return null;
  }
  return [name.toLowerCase(), value];
}

/**
 * Seconds a valid document may be cached (design-cimd.md section 7): `no-store`, `no-cache`,
 * `private`, `max-age=0` or no `Cache-Control` give `min_cache_ttl`; `max-age=N` is clamped to the
 * bounds. `Expires` is ignored.
 */
export function cacheTtl(
  headers: Readonly<Record<string, string | readonly string[] | undefined>> | Headers | undefined,
  settingsIn: CimdSettingsInput | CimdSettings,
): number {
  const settings = cimdSettings(settingsIn);
  const values: string[] = [];
  if (headers !== undefined && typeof (headers as Headers).get === "function" && typeof (headers as Headers).forEach === "function") {
    const v = (headers as Headers).get("cache-control");
    if (v !== null) values.push(v);
  } else if (headers !== undefined) {
    for (const [k, v] of Object.entries(headers as Record<string, string | readonly string[] | undefined>)) {
      if (k.toLowerCase() !== "cache-control" || v === undefined) continue;
      if (typeof v === "string") values.push(v);
      else if (Array.isArray(v)) values.push(...v.filter((x): x is string => typeof x === "string"));
    }
  }
  const lo = settings.min_cache_ttl;
  const hi = settings.max_cache_ttl;
  let maxAge: number | undefined;
  for (const part of values.join(",").split(",")) {
    const d = directive(part);
    if (d === null) continue;
    const [name, value] = d;
    if (name === "no-store" || name === "no-cache" || name === "private") return lo;
    if (name === "max-age" && maxAge === undefined && value !== undefined && /^[0-9]+$/.test(value)) maxAge = Number(value);
  }
  if (!maxAge) return lo;
  return Math.max(lo, Math.min(hi, maxAge));
}

// ------------------------------------------------------------------------------- client authentication

/** `"oauth-wag:client-assertion:" + hex(SHA-256(n(client_id) + n(jti)))`; the same in every language. */
export async function clientAssertionReplayKey(clientId: string, jti: string): Promise<string> {
  return "oauth-wag:client-assertion:" + (await netstringDigest(clientId, jti));
}

/**
 * The token request's client-authentication inputs: decoded form parameters (`client_id`,
 * `client_assertion_type`, `client_assertion`, `client_secret`) as URLSearchParams or a record,
 * plus `authorization: true` in a record when an Authorization header was sent.
 */
export type ClientAuthForm = URLSearchParams | Readonly<Record<string, unknown>>;

function one(form: ClientAuthForm, name: string): string | null {
  let v: unknown;
  if (form instanceof URLSearchParams) {
    const all = form.getAll(name);
    v = all.length === 0 ? undefined : all.length === 1 ? all[0] : all;
  } else {
    v = has(form, name) ? form[name] : undefined;
  }
  if (v === undefined || v === null) return null;
  if (Array.isArray(v)) {
    if (v.length !== 1) throw refuse("client_assertion_invalid", `parameter ${name} must appear once`);
    v = v[0];
  }
  if (typeof v !== "string") throw refuse("client_assertion_invalid", `parameter ${name} must be a string`);
  return v;
}

export interface ClientAuthenticatorOptions {
  /** GET for `jwks_uri` (default on Node: the safe fetcher, reading at most `max_jwks_bytes`; required on other runtimes). */
  fetcher?: Fetcher;
  /** Single-use store for assertion `jti` values (in-memory by default). */
  replayStore?: ReplayStore;
  /** Current Unix time in seconds. */
  clock?: () => number;
  /** Seconds between `jwks_uri` fetch attempts for one client (refetch on an unknown kid, retries). Default 30. */
  keyRefetchInterval?: number;
  /** How many clients' `jwks_uri` key sets are cached (default: the settings' `max_entries`). */
  maxClients?: number;
}

export interface AuthenticateOptions {
  now?: number;
  /** Whether the request carried an Authorization header (also read from `form.authorization`). */
  authorization?: boolean;
}

/**
 * The outcome of client authentication (design-cimd.md section 8). `authenticated` is true only
 * for `private_key_jwt` (a credential was verified) and false for a public client (`none`). Pass
 * `client_id` to an ID-JAG verifier **only when `authenticated` is true** (otherwise pass null:
 * a public client presenting an ID-JAG is client_auth_required).
 */
export interface ClientAuthResult {
  readonly client_id: string;
  readonly authenticated: boolean;
}

function requireFetcher(fetcher: Fetcher | undefined, settings: CimdSettings, maxBytes: number, what: string): Fetcher {
  if (fetcher !== undefined) {
    if (typeof fetcher !== "function") throw new ConfigError("verifier_invalid", "fetcher must be a function");
    return fetcher;
  }
  if (!isNodeRuntime()) {
    throw new ConfigError(
      "verifier_invalid",
      `${what} needs an injected fetcher on this runtime: the built-in safe fetcher runs on Node only, and global fetch cannot refuse special-use addresses`,
    );
  }
  return createSafeFetcher({ maxBytes, timeout: settings.fetch_timeout, allowLoopback: settings.allow_loopback });
}

/**
 * Call `fetcher` under a hard deadline (the safe fetcher has its own; this bounds injected ones so a
 * hung fetch cannot hold a single-flight entry forever). Resolves to the response or rejects with
 * the fetcher's error or a {@link FetchTimeout}.
 */
async function fetchWithDeadline(fetcher: Fetcher, url: string, seconds: number): Promise<HttpResponse> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new FetchTimeout()), seconds * 1000 + 1000);
  });
  try {
    return await Promise.race([Promise.resolve().then(() => fetcher(url)), deadline]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * When a fetch that started at `now` completed: the clock's time when `now` came from the clock,
 * else `now` itself (a caller that passes `now` defines the time).
 */
function completion(clock: () => number, now: number, clocked: boolean): () => number {
  return clocked ? () => Math.max(now, clock()) : () => now;
}

const MAX_CLIENT_KEYS = 16;

/**
 * A client's key set (inline `jwks` or fetched `jwks_uri`): at most 16 keys and no two with the
 * same `kid` (design-cimd.md section 8 step 5). Unusable keys are skipped.
 * @throws Error (message only) when the set is invalid.
 */
async function clientKeySet(set: unknown): Promise<PublicKey[]> {
  if (!isObj(set) || !Array.isArray(set.keys)) throw new Error("not a JWK Set");
  const items = set.keys as unknown[];
  if (items.length > MAX_CLIENT_KEYS) throw new Error(`the key set has more than ${MAX_CLIENT_KEYS} keys`);
  const kids = new Set<string>();
  for (const k of items) {
    if (isObj(k) && typeof k.kid === "string") {
      if (kids.has(k.kid)) throw new Error("the key set has two keys with one kid");
      kids.add(k.kid);
    }
  }
  return parseJwks(set);
}

function selectKeys(keys: readonly PublicKey[], kid: string | undefined, alg: string): PublicKey[] | undefined {
  if (kid === undefined) {
    const fit = keys.filter((k) => k.fits(alg));
    return fit.length === 1 ? fit : [];
  }
  const named = keys.filter((k) => k.kid === kid);
  if (named.length === 0) return undefined;
  return named.filter((k) => k.fits(alg));
}

function foundKeys(cands: PublicKey[] | undefined, kid: string | undefined): PublicKey[] {
  if (!cands || cands.length === 0) {
    const what = kid !== undefined ? `kid ${JSON.stringify(kid.slice(0, 64))}` : "exactly one key for this alg (no kid)";
    throw refuse("client_assertion_invalid", `the client has no usable key matching ${what}`);
  }
  return cands;
}

/**
 * The cached key set of one client's `jwks_uri` (design-cimd.md section 8 step 5): cached for
 * {@link cacheTtl}; refetched (at most once per refetch interval) when stale or for an unknown kid.
 * A terminal failure drops the keys at once (client_assertion_invalid); a transient one keeps
 * serving them until `max_cache_ttl` after the last successful fetch (then keys_unavailable).
 */
class ClientKeySource {
  private keys: PublicKey[] | undefined;
  private fetchedAt = -Infinity;
  private freshUntil = -Infinity;
  private attemptedAt: number | undefined;
  private failure: WagError | undefined;
  private inflight: Promise<void> | undefined;

  constructor(
    private readonly uri: string,
    private readonly settings: CimdSettings,
    private readonly fetcher: Fetcher,
    private readonly clock: () => number,
    private readonly refetchInterval: number,
  ) {}

  async keysFor(kid: string | undefined, alg: string, now: number, clocked: boolean): Promise<PublicKey[]> {
    const refresh = () => this.refresh(now, completion(this.clock, now, clocked));
    if (this.inflight !== undefined) await this.inflight; // join a fetch in progress
    if (this.keys !== undefined && now < this.freshUntil) {
      const cands = selectKeys(this.keys, kid, alg);
      if (cands !== undefined || !this.mayAttempt(now)) return foundKeys(cands, kid);
    } else if (this.mayAttempt(now)) {
      await refresh();
      return this.usable(kid, alg, now);
    } else {
      return this.usable(kid, alg, now);
    }
    await refresh(); // a fresh set without this kid: refetch once (rate-limited)
    return this.usable(kid, alg, now);
  }

  private usable(kid: string | undefined, alg: string, now: number): PublicKey[] {
    if (this.keys !== undefined && now < this.fetchedAt + this.settings.max_cache_ttl) return foundKeys(selectKeys(this.keys, kid, alg), kid);
    this.keys = undefined;
    throw this.failure ?? refuse("keys_unavailable", "the client's jwks_uri key set is unavailable (retry later)");
  }

  private mayAttempt(now: number): boolean {
    return this.attemptedAt === undefined || now - this.attemptedAt >= this.refetchInterval;
  }

  /** One fetch at a time; concurrent callers share it. Never throws. */
  private refresh(now: number, done: () => number): Promise<void> {
    this.inflight ??= this.fetchOnce(now, done).finally(() => (this.inflight = undefined));
    return this.inflight;
  }

  private async fetchOnce(now: number, done: () => number): Promise<void> {
    this.attemptedAt = now;
    let resp: HttpResponse;
    try {
      resp = await fetchWithDeadline(this.fetcher, this.uri, this.settings.fetch_timeout);
    } catch (e) {
      const what = `fetching the client's jwks_uri failed (${(e as Error)?.name ?? "error"})`;
      return isTransientFetchError(e) ? this.transient(what, done()) : this.terminal(what, done());
    }
    try {
      if (!isObj(resp) || !Number.isInteger(resp.status)) return this.terminal("the fetcher returned no HTTP response", done());
      if (resp.status >= 500) return this.transient(`the client's jwks_uri returned HTTP ${resp.status}`, done());
      if (resp.status !== 200) return this.terminal(`the client's jwks_uri returned HTTP ${resp.status}`, done());
      const body = resp.body;
      if (typeof body !== "string" && !(body instanceof Uint8Array)) return this.terminal("the jwks_uri response has no body", done());
      const bytes = typeof body === "string" ? utf8.encode(body) : body;
      if (bytes.length > this.settings.max_jwks_bytes) {
        return this.terminal(`the jwks_uri key set is larger than ${this.settings.max_jwks_bytes} bytes`, done());
      }
      let keys: PublicKey[];
      try {
        keys = await clientKeySet(JSON.parse(utf8Strict.decode(bytes)));
      } catch (e) {
        return this.terminal(`the jwks_uri key set is invalid: ${e instanceof SyntaxError || e instanceof TypeError ? "not UTF-8 JSON" : (e as Error).message}`, done());
      }
      if (keys.length === 0) return this.terminal("the jwks_uri key set has no usable key", done());
      this.keys = keys;
      this.failure = undefined;
      this.fetchedAt = now;
      this.freshUntil = now + cacheTtl(resp.headers, this.settings);
      this.attemptedAt = done();
    } catch (e) {
      this.terminal(`settling the jwks_uri fetch failed (${(e as Error)?.name ?? "error"})`, done());
    }
  }

  private terminal(detail: string, at: number): void {
    this.keys = undefined; // so that a client can revoke a key
    this.failure = refuse("client_assertion_invalid", detail);
    this.attemptedAt = at;
  }

  private transient(detail: string, at: number): void {
    this.failure = refuse("keys_unavailable", detail);
    this.attemptedAt = at;
  }
}

/** Authenticates CIMD clients (design-cimd.md section 8). Keys from `jwks_uri` are cached. */
export class ClientAuthenticator {
  readonly settings: CimdSettings;
  private readonly fetcher: Fetcher;
  private readonly replayStore: ReplayStore;
  private readonly clock: () => number;
  private readonly interval: number;
  private readonly maxClients: number;
  private readonly sources = new Map<string, ClientKeySource>();
  private readonly inline = new WeakMap<object, Promise<PublicKey[]>>();

  /** @throws ConfigError for invalid settings, or without a fetcher outside Node. */
  constructor(settings: CimdSettingsInput | CimdSettings, opts: ClientAuthenticatorOptions = {}) {
    this.settings = cimdSettings(settings);
    this.fetcher = requireFetcher(opts.fetcher, this.settings, this.settings.max_jwks_bytes, "ClientAuthenticator");
    this.replayStore = opts.replayStore ?? new MemoryReplayStore();
    if (typeof this.replayStore?.insertIfAbsent !== "function") throw new ConfigError("verifier_invalid", "replayStore must implement insertIfAbsent");
    this.clock = opts.clock ?? (() => Date.now() / 1000);
    this.interval = opts.keyRefetchInterval ?? 30;
    this.maxClients = opts.maxClients ?? this.settings.max_entries;
    for (const [n, v] of [["keyRefetchInterval", this.interval], ["maxClients", this.maxClients]] as const) {
      if (!(Number.isInteger(v) && v >= 1)) throw new ConfigError("verifier_invalid", `${n} must be an integer of at least 1`);
    }
  }

  /**
   * Authenticate a token request's client. Resolves to `{client_id, authenticated}`:
   * `authenticated` is false for a public client (`none`), which an ID-JAG verifier must not be
   * given as an authenticated client.
   * @throws WagError (CIMD reasons).
   */
  async authenticate(form: ClientAuthForm, metadata: ClientMetadata, opts: AuthenticateOptions = {}): Promise<ClientAuthResult> {
    const clocked = opts.now === undefined;
    const now = opts.now ?? this.clock();
    const pending = this.beforeKeys(form, metadata, opts.authorization);
    if (pending === null) return Object.freeze({ client_id: metadata.client_id, authenticated: false });
    const { parsed, alg, kid } = pending;
    const keys = await this.keysFor(metadata, kid, alg, now, clocked);
    const [key, ttl] = await this.afterKeys(form, metadata, parsed, alg, keys, now);
    let inserted: boolean;
    try {
      inserted = await this.replayStore.insertIfAbsent(key, ttl);
    } catch (e) {
      throw refuse("replay_unavailable", `replay store failed (${(e as Error)?.name ?? "error"})`);
    }
    if (!inserted) throw refuse("client_assertion_replay", "this client assertion's jti was already used");
    return Object.freeze({ client_id: metadata.client_id, authenticated: true });
  }

  private async keysFor(metadata: ClientMetadata, kid: string | undefined, alg: string, now: number, clocked: boolean): Promise<PublicKey[]> {
    if (metadata.jwks_uri === undefined) {
      let p = this.inline.get(metadata);
      if (p === undefined) {
        p = clientKeySet(metadata.jwks);
        this.inline.set(metadata, p);
      }
      let keys: PublicKey[];
      try {
        keys = await p;
      } catch (e) {
        throw refuse("client_assertion_invalid", `the client's jwks is invalid: ${(e as Error).message}`);
      }
      return foundKeys(selectKeys(keys, kid, alg), kid);
    }
    return this.source(metadata.client_id, metadata.jwks_uri).keysFor(kid, alg, now, clocked);
  }

  private source(clientId: string, jwksUri: string): ClientKeySource {
    const k = `${clientId}\u0000${jwksUri}`;
    let src = this.sources.get(k);
    if (src === undefined) {
      src = new ClientKeySource(jwksUri, this.settings, this.fetcher, this.clock, this.interval);
      while (this.sources.size >= this.maxClients) this.sources.delete(this.sources.keys().next().value!);
    } else {
      this.sources.delete(k); // move to the end (LRU)
    }
    this.sources.set(k, src);
    return src;
  }

  private beforeKeys(
    form: ClientAuthForm,
    metadata: ClientMetadata,
    authorizationOpt: boolean | undefined,
  ): { parsed: ParsedJws; alg: Alg; kid: string | undefined } | null {
    const paramClient = one(form, "client_id");
    const assertionType = one(form, "client_assertion_type");
    const assertion = one(form, "client_assertion");
    const secret = one(form, "client_secret");
    const authorization = Boolean(authorizationOpt) || (!(form instanceof URLSearchParams) && Boolean(form.authorization));
    if (metadata.auth_method === "none") {
      if (assertion !== null || assertionType !== null || secret !== null || authorization) {
        throw refuse("client_auth_unexpected", "this public client must not send client authentication");
      }
      if (paramClient !== null && paramClient !== metadata.client_id) throw refuse("client_id_mismatch", "client_id is not the document's");
      return null;
    }
    if (metadata.auth_method !== "private_key_jwt") throw refuse("client_auth_method_unsupported", "unsupported client authentication method");

    const invalid = "client_assertion_invalid";
    if (assertionType !== CLIENT_ASSERTION_TYPE || !assertion) throw refuse(invalid, "a jwt-bearer client_assertion is required"); // 1
    if (secret !== null || authorization) throw refuse(invalid, "use exactly one client authentication method");
    let parsed: ParsedJws;
    try {
      parsed = parseCompact(assertion); // 2
    } catch (e) {
      if (e instanceof JoseError) throw refuse(invalid, e.detail);
      throw e;
    }
    const h = parsed.header;
    if (has(h, "typ") && !ASSERTION_TYPS.includes(normTyp(h.typ))) throw refuse(invalid, "typ must be client-authentication+jwt or JWT"); // 3
    const alg = h.alg;
    if (!isSupportedAlg(alg) || has(h, "crit")) throw refuse(invalid, "alg is not allowed, or crit is present"); // 4
    const kid = h.kid;
    if (has(h, "kid") && (typeof kid !== "string" || kid.length === 0)) throw refuse(invalid, "kid must be a non-empty string");
    return { parsed, alg, kid: kid as string | undefined }; // 5: keys
  }

  private async afterKeys(
    form: ClientAuthForm,
    metadata: ClientMetadata,
    parsed: ParsedJws,
    alg: Alg,
    keys: PublicKey[],
    now: number,
  ): Promise<[string, number]> {
    const invalid = "client_assertion_invalid";
    let ok = false;
    for (const k of keys) {
      if (await verifySignature(k, alg, parsed.signingInput, parsed.signature)) {
        ok = true;
        break;
      }
    }
    if (!ok) throw refuse(invalid, "the client assertion signature does not verify");
    const c = parsed.payload;
    const cid = metadata.client_id;
    if (c.iss !== cid || c.sub !== cid) throw refuse(invalid, "iss and sub must both be the client_id"); // 6
    const paramClient = one(form, "client_id");
    if (paramClient !== null && paramClient !== cid) throw refuse(invalid, "the client_id parameter does not match the assertion");
    // 7: the issuer as the sole value, a string or a one-element array (draft-ietf-oauth-rfc7523bis §4)
    const aud = Array.isArray(c.aud) && c.aud.length === 1 ? c.aud[0] : c.aud;
    if (typeof aud !== "string" || aud !== this.settings.issuer) {
      throw refuse(invalid, "aud must be this authorization server's issuer as its sole value");
    }
    const exp = c.exp; // 8
    const iat = has(c, "iat") ? c.iat : undefined;
    const nbf = has(c, "nbf") ? c.nbf : undefined;
    if (!isNum(exp) || (has(c, "iat") && !isNum(iat)) || (has(c, "nbf") && !isNum(nbf))) {
      throw refuse(invalid, "exp is required; exp, iat and nbf must be numbers");
    }
    const s = this.settings.clock_skew;
    const life = this.settings.max_assertion_lifetime;
    if (now >= exp + s) throw refuse(invalid, "the client assertion has expired");
    if ((nbf !== undefined && (nbf as number) > now + s) || (iat !== undefined && (iat as number) > now + s)) {
      throw refuse(invalid, "the client assertion is not valid yet");
    }
    if (iat !== undefined && (exp <= (iat as number) || exp - (iat as number) > life)) {
      throw refuse(invalid, `the client assertion lifetime exceeds ${life} seconds`);
    }
    if (iat === undefined && exp - now > life + s) throw refuse(invalid, `exp is more than ${life} seconds in the future`);
    const jti = c.jti; // 9
    if (typeof jti !== "string" || jti.length === 0) throw refuse(invalid, "jti must be a non-empty string");
    return [await clientAssertionReplayKey(cid, jti), Math.max(1, Math.ceil(exp + s - now))];
  }
}

export interface AuthenticateClientOptions extends AuthenticateOptions {
  fetcher?: Fetcher;
  /** Required: the store that makes assertions single use across calls (shared by every call). */
  replayStore: ReplayStore;
}

/**
 * One-off {@link ClientAuthenticator.authenticate} (no `jwks_uri` caching across calls).
 * `opts.replayStore` is required: a store per call would let the same assertion authenticate twice.
 * @throws ConfigError `verifier_invalid` when `opts.replayStore` is missing.
 */
export function authenticateClient(
  form: ClientAuthForm,
  metadata: ClientMetadata,
  settings: CimdSettingsInput | CimdSettings,
  opts: AuthenticateClientOptions,
): Promise<ClientAuthResult> {
  if (opts?.replayStore === undefined || opts.replayStore === null) {
    throw new ConfigError("verifier_invalid", "authenticateClient needs opts.replayStore (one store shared by every call)");
  }
  const { fetcher, replayStore, ...rest } = opts;
  return new ClientAuthenticator(settings, { fetcher, replayStore }).authenticate(form, metadata, rest);
}

// ------------------------------------------------------------------------------- resolver

interface Entry {
  metadata: ClientMetadata;
  fetchedAt: number;
  freshUntil: number;
}

interface Failure {
  /** When the failed fetch completed. */
  at: number;
  error: WagError;
  transient: boolean;
}

export interface ResolverOptions {
  /**
   * GET for documents. Default on Node: {@link createSafeFetcher} configured from the settings.
   * Required on Deno, Bun and edge runtimes. Throw {@link FetchUnavailable} (or a `TimeoutError`)
   * for transient failures: refused or reset connections, temporary DNS failures, timeouts. Any
   * other rejection, {@link FetchRefused} included, is terminal (design-cimd.md section 5).
   */
  fetcher?: Fetcher;
  /** Current Unix time in seconds. */
  clock?: () => number;
}

/**
 * Fetch, validate and cache Client ID Metadata Documents (design-cimd.md sections 3-7):
 *
 * - `client_id` is checked ({@link checkClientId}) before any fetch;
 * - a valid document is cached for {@link cacheTtl} seconds; errors and invalid documents are
 *   never cached as documents (a terminal failure also drops the cached document);
 * - a transient failure (refused/reset connection, temporary DNS failure, timeout, 5xx) while
 *   refreshing keeps serving the cached document until `max_cache_ttl` after it was fetched;
 * - after a failed fetch, the same client_id is not fetched again for `min_fetch_interval`
 *   seconds from when the failure completed: requests in between fail with the same reason (or
 *   get the stale document);
 * - concurrent resolutions of one client_id share one fetch;
 * - at most `max_entries` documents and `max_entries` failures are remembered (oldest evicted).
 */
export class Resolver {
  readonly settings: CimdSettings;
  private readonly fetcher: Fetcher;
  private readonly clock: () => number;
  private readonly cache = new Map<string, Entry>();
  private readonly failures = new Map<string, Failure>();
  private readonly inflight = new Map<string, Promise<ClientMetadata>>();

  /** @throws ConfigError for invalid settings, or without a fetcher outside Node. */
  constructor(settings: CimdSettingsInput | CimdSettings, opts: ResolverOptions = {}) {
    this.settings = cimdSettings(settings);
    this.fetcher = requireFetcher(opts.fetcher, this.settings, this.settings.max_document_bytes, "Resolver");
    this.clock = opts.clock ?? (() => Date.now() / 1000);
  }

  /** The validated metadata for `clientId`. Rejects with WagError. */
  async resolve(clientId: string, opts: { now?: number } = {}): Promise<ClientMetadata> {
    const now = opts.now ?? this.clock();
    checkClientId(clientId, this.settings);
    const entry = this.cache.get(clientId);
    if (entry !== undefined && now < entry.freshUntil) return entry.metadata;
    const failed = this.failures.get(clientId);
    if (failed !== undefined && now - failed.at < this.settings.min_fetch_interval) {
      if (failed.transient && this.usableStale(entry, now)) return entry!.metadata;
      throw failed.error;
    }
    let p = this.inflight.get(clientId);
    if (p === undefined) {
      p = this.fetchAndSettle(clientId, now, completion(this.clock, now, opts.now === undefined)).finally(() => this.inflight.delete(clientId));
      this.inflight.set(clientId, p);
    }
    return p;
  }

  /** Forget a cached document (and a remembered failure). */
  invalidate(clientId: string): void {
    this.cache.delete(clientId);
    this.failures.delete(clientId);
  }

  private usableStale(entry: Entry | undefined, now: number): boolean {
    return entry !== undefined && now < entry.fetchedAt + this.settings.max_cache_ttl;
  }

  /** Insert at the end; evict the oldest entries beyond max_entries (O(1) each, never all at once). */
  private remember<K, V>(map: Map<K, V>, key: K, value: V): void {
    map.delete(key);
    map.set(key, value);
    while (map.size > this.settings.max_entries) map.delete(map.keys().next().value as K);
  }

  private fail(clientId: string, at: number, error: WagError, transient: boolean): WagError {
    if (!transient) this.cache.delete(clientId);
    this.remember(this.failures, clientId, { at, error, transient });
    return error;
  }

  private async fetchAndSettle(clientId: string, now: number, done: () => number): Promise<ClientMetadata> {
    try {
      return await this.settle(clientId, now, done);
    } catch (e) {
      if (e instanceof WagError) throw e;
      // Anything unexpected is still a failure, so min_fetch_interval applies.
      throw this.fail(clientId, done(), refuse("client_metadata_invalid", `resolving the document failed (${(e as Error)?.name ?? "error"})`), false);
    }
  }

  private async settle(clientId: string, now: number, done: () => number): Promise<ClientMetadata> {
    let outcome: HttpResponse | undefined;
    let thrown: unknown;
    try {
      outcome = await fetchWithDeadline(this.fetcher, clientId, this.settings.fetch_timeout);
    } catch (e) {
      thrown = e;
    }
    let transient: string | undefined;
    if (outcome === undefined) {
      if (!isTransientFetchError(thrown)) {
        const why = thrown instanceof Error ? thrown.message : "unknown error";
        throw this.fail(clientId, done(), refuse("client_metadata_invalid", `the document cannot be fetched: ${why}`), false);
      }
      transient = `fetching the document failed (${(thrown as Error)?.name ?? "error"})`;
    } else if (!(isObj(outcome) && Number.isInteger(outcome.status))) {
      throw this.fail(clientId, done(), refuse("client_metadata_invalid", "the fetcher returned no HTTP response"), false);
    } else if (outcome.status >= 500) {
      transient = `the client's server returned HTTP ${outcome.status}`;
    }
    if (transient !== undefined) {
      const error = this.fail(clientId, done(), refuse("client_metadata_unavailable", transient), true);
      const entry = this.cache.get(clientId);
      if (this.usableStale(entry, now)) return entry!.metadata;
      throw error;
    }
    const resp = outcome!;
    if (resp.status !== 200) {
      throw this.fail(clientId, done(), refuse("client_metadata_invalid", `fetching the document returned HTTP ${resp.status}`), false);
    }
    let metadata: ClientMetadata;
    try {
      metadata = validateDocument(clientId, resp.body, this.settings);
    } catch (e) {
      if (e instanceof WagError) throw this.fail(clientId, done(), e, false);
      throw e;
    }
    this.failures.delete(clientId);
    this.remember(this.cache, clientId, { metadata, fetchedAt: now, freshUntil: now + cacheTtl(resp.headers, this.settings) });
    return metadata;
  }
}
