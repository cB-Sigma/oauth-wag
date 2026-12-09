/** Token endpoint glue for the jwt-bearer grant, on the Fetch API (Node, Deno, Bun, edge). */

import { WagError } from "./errors.js";
import { JWT_BEARER } from "./metadata.js";
import type { VerifiedGrant, Verifier } from "./verify.js";

export const MAX_FORM_BYTES = 65536;

export interface TokenRequest {
  assertion: string;
  resource: string | null;
  scope: string | null;
}

/** A malformed token request (not a WAG verdict). */
export class TokenRequestError extends Error {
  readonly statusCode = 400;
  constructor(
    readonly error: "invalid_request" | "unsupported_grant_type",
    readonly description: string,
  ) {
    super(`${error}: ${description}`);
    this.name = "TokenRequestError";
  }
  toOAuth() {
    return { error: this.error, error_description: this.description };
  }
}

/** Extract a jwt-bearer request from form fields. Repeated parameters are rejected. */
export function parseTokenRequest(form: URLSearchParams): TokenRequest {
  const one = (name: string): string | null => {
    const all = form.getAll(name);
    if (all.length > 1) throw new TokenRequestError("invalid_request", `parameter ${name} must appear once`);
    return all.length ? all[0]! : null;
  };
  if (one("grant_type") !== JWT_BEARER) {
    throw new TokenRequestError("unsupported_grant_type", `grant_type must be ${JWT_BEARER}`);
  }
  const assertion = one("assertion");
  if (!assertion) throw new TokenRequestError("invalid_request", "the assertion parameter is required");
  return { assertion, resource: one("resource") || null, scope: one("scope") || null };
}

const JSON_HEADERS = { "content-type": "application/json", "cache-control": "no-store" };

/** An OAuth error response for a refusal or a malformed request. */
export function errorResponse(e: WagError | TokenRequestError): Response {
  const headers: Record<string, string> = { ...JSON_HEADERS };
  if (e instanceof WagError && e.retryable) headers["retry-after"] = "5";
  return new Response(JSON.stringify(e.toOAuth()), { status: e.statusCode, headers });
}

export type IssueFn = (grant: VerifiedGrant) => Record<string, unknown> | Promise<Record<string, unknown>>;

export interface TokenHandlerOptions {
  /** If set, the `resource` parameter must be one of these (else invalid_target). */
  resources?: readonly string[];
}

/**
 * A Fetch-API token endpoint: `(request) => Promise<Response>`. `issue(grant)` returns the token
 * response body (access_token, token_type, expires_in, ...).
 */
export function tokenHandler(verifier: Verifier, issue: IssueFn, opts: TokenHandlerOptions = {}) {
  return async (request: Request): Promise<Response> => {
    if (request.method !== "POST") return new Response(null, { status: 405, headers: { allow: "POST" } });
    const ctype = (request.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
    if (ctype !== "application/x-www-form-urlencoded") {
      return errorResponse(new TokenRequestError("invalid_request", "use application/x-www-form-urlencoded"));
    }
    let req: TokenRequest;
    try {
      const body = await readLimited(request, MAX_FORM_BYTES);
      req = parseTokenRequest(new URLSearchParams(body));
    } catch (e) {
      if (e instanceof TokenRequestError) return errorResponse(e);
      return errorResponse(new TokenRequestError("invalid_request", "malformed or oversized form body"));
    }
    if (opts.resources && req.resource !== null && !opts.resources.includes(req.resource)) {
      return errorResponse(new WagError("resource_not_allowed", "this resource is not served here"));
    }
    let grant: VerifiedGrant;
    try {
      grant = await verifier.verify(req.assertion, { resource: req.resource, scope: req.scope });
    } catch (e) {
      if (e instanceof WagError) return errorResponse(e);
      return new Response(JSON.stringify({ error: "server_error" }), { status: 500, headers: JSON_HEADERS });
    }
    try {
      return new Response(JSON.stringify(await issue(grant)), { status: 200, headers: JSON_HEADERS });
    } catch {
      return new Response(JSON.stringify({ error: "server_error" }), { status: 500, headers: JSON_HEADERS });
    }
  };
}

async function readLimited(request: Request, limit: number): Promise<string> {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel();
      throw new Error("too large");
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let off = 0;
  for (const c of chunks) {
    all.set(c, off);
    off += c.length;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(all);
}
