/** RFC 8414 authorization-server metadata and RFC 9728 protected-resource metadata. */

import { checkIssuerUrl } from "./config.js";

export const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
export const WAG_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:wag";
export const WAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:wag";
export const IDJAG_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag";

const append = (values: unknown, item: string): unknown[] => {
  const out = typeof values === "string" ? [values] : Array.isArray(values) ? [...values] : [];
  if (!out.includes(item)) out.push(item);
  return out;
};

/** Grant profile names accepted by {@link authorizationServerMetadata}. */
export const GRANT_PROFILES = { wag: WAG_GRANT_PROFILE, idjag: IDJAG_GRANT_PROFILE } as const;
export type GrantProfile = keyof typeof GRANT_PROFILES;

export interface AuthorizationServerMetadataOptions {
  /** Grant profiles to advertise (default `["wag"]`); at least one of "wag", "idjag". */
  profiles?: readonly GrantProfile[];
  /** Adds `client_id_metadata_document_supported: true` (CIMD). */
  cimd?: boolean;
}

/**
 * Authorization server metadata (RFC 8414) advertising WAG and/or ID-JAG support: adds jwt-bearer
 * to `grant_types_supported` and each profile's URN to `authorization_grant_profiles_supported`,
 * keeping everything in `base`. With the `wag` profile, `none` is added to
 * `token_endpoint_auth_methods_supported` (WAG requests carry no client authentication); ID-JAG
 * clients authenticate, so `idjag` adds no method. Trusted issuers are never listed.
 */
export function authorizationServerMetadata(
  issuer: string,
  tokenEndpoint: string,
  base: Record<string, unknown> = {},
  opts: AuthorizationServerMetadataOptions = {},
): Record<string, unknown> {
  checkIssuerUrl(issuer, "issuer", true);
  checkIssuerUrl(tokenEndpoint, "token_endpoint", true);
  const profiles: readonly GrantProfile[] = opts.profiles ?? ["wag"];
  if (!Array.isArray(profiles) || profiles.length === 0) throw new Error("profiles must be a non-empty list of \"wag\" and/or \"idjag\"");
  for (const p of profiles) {
    if (!Object.prototype.hasOwnProperty.call(GRANT_PROFILES, p)) throw new Error(`unknown profile ${JSON.stringify(p)}; expected "wag" or "idjag"`);
  }
  if (opts.cimd !== undefined && typeof opts.cimd !== "boolean") throw new Error("cimd must be a boolean");
  base ??= {};
  if ("issuer" in base && base.issuer !== issuer) throw new Error("base metadata has a different issuer");
  if ("token_endpoint" in base && base.token_endpoint !== tokenEndpoint) throw new Error("base metadata has a different token_endpoint");
  const doc: Record<string, unknown> = {
    ...base,
    issuer,
    token_endpoint: tokenEndpoint,
    grant_types_supported: append(base.grant_types_supported, JWT_BEARER),
  };
  let granted: unknown = base.authorization_grant_profiles_supported;
  for (const p of profiles) granted = append(granted, GRANT_PROFILES[p as GrantProfile]);
  doc.authorization_grant_profiles_supported = granted;
  // WAG token requests carry no client authentication (draft section 5).
  if (profiles.includes("wag")) doc.token_endpoint_auth_methods_supported = append(base.token_endpoint_auth_methods_supported, "none");
  if (opts.cimd) doc.client_id_metadata_document_supported = true;
  return doc;
}

export interface ProtectedResourceOptions {
  scopes_supported?: readonly string[];
  resource_name?: string;
}

/** Protected resource metadata (RFC 9728). Clients use the first authorization server. */
export function protectedResourceMetadata(
  resource: string,
  authorizationServers: readonly string[],
  opts: ProtectedResourceOptions = {},
): Record<string, unknown> {
  checkIssuerUrl(resource, "resource", true);
  if (authorizationServers.length === 0) throw new Error("at least one authorization server is required");
  for (const s of authorizationServers) checkIssuerUrl(s, "authorization server", true);
  const doc: Record<string, unknown> = {
    resource,
    authorization_servers: [...authorizationServers],
    bearer_methods_supported: ["header"],
  };
  if (opts.scopes_supported !== undefined) doc.scopes_supported = [...opts.scopes_supported];
  if (opts.resource_name !== undefined) doc.resource_name = opts.resource_name;
  return doc;
}
