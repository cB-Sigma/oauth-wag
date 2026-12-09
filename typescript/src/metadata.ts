/** RFC 8414 authorization-server metadata and RFC 9728 protected-resource metadata. */

import { checkIssuerUrl } from "./config.js";

export const JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer";
export const WAG_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:wag";
export const WAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:wag";

const append = (values: unknown, item: string): unknown[] => {
  const out = typeof values === "string" ? [values] : Array.isArray(values) ? [...values] : [];
  if (!out.includes(item)) out.push(item);
  return out;
};

/**
 * Authorization server metadata (RFC 8414) advertising WAG support: adds jwt-bearer to
 * `grant_types_supported` and the WAG profile to `authorization_grant_profiles_supported`,
 * keeping everything in `base`.
 */
export function authorizationServerMetadata(
  issuer: string,
  tokenEndpoint: string,
  base: Record<string, unknown> = {},
): Record<string, unknown> {
  checkIssuerUrl(issuer, "issuer", true);
  checkIssuerUrl(tokenEndpoint, "token_endpoint", true);
  if ("issuer" in base && base.issuer !== issuer) throw new Error("base metadata has a different issuer");
  if ("token_endpoint" in base && base.token_endpoint !== tokenEndpoint) throw new Error("base metadata has a different token_endpoint");
  return {
    ...base,
    issuer,
    token_endpoint: tokenEndpoint,
    grant_types_supported: append(base.grant_types_supported, JWT_BEARER),
    authorization_grant_profiles_supported: append(base.authorization_grant_profiles_supported, WAG_GRANT_PROFILE),
    // WAG token requests carry no client authentication (draft section 5).
    token_endpoint_auth_methods_supported: append(base.token_endpoint_auth_methods_supported, "none"),
  };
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
