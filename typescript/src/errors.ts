/** Error types and the reason-code table shared with every oauth-wag library. */

export type Actor = "platform" | "administrator" | "server" | "client";
export type OAuthError =
  | "invalid_grant"
  | "invalid_scope"
  | "invalid_target"
  | "temporarily_unavailable"
  | "invalid_request"
  | "invalid_client"
  | "access_denied";

/** reason -> [OAuth error, actor]. Mirrors spec/vectors/verify.json "reasons". */
export const REASONS = {
  malformed: ["invalid_grant", "platform"],
  typ_invalid: ["invalid_grant", "platform"],
  alg_not_allowed: ["invalid_grant", "platform"],
  crit_unsupported: ["invalid_grant", "platform"],
  claim_missing: ["invalid_grant", "platform"],
  claim_invalid: ["invalid_grant", "platform"],
  issuer_unknown: ["invalid_grant", "administrator"],
  tenant_unknown: ["invalid_grant", "administrator"],
  issuer_ambiguous: ["invalid_grant", "administrator"],
  keys_unavailable: ["temporarily_unavailable", "server"],
  key_not_found: ["invalid_grant", "platform"],
  signature_invalid: ["invalid_grant", "platform"],
  cnf_unsupported: ["invalid_grant", "platform"],
  aud_mismatch: ["invalid_grant", "platform"],
  expired: ["invalid_grant", "platform"],
  not_yet_valid: ["invalid_grant", "platform"],
  lifetime_exceeded: ["invalid_grant", "platform"],
  aud_tenant_invalid: ["invalid_grant", "administrator"],
  agent_not_allowed: ["invalid_grant", "administrator"],
  resource_missing: ["invalid_target", "platform"],
  resource_not_allowed: ["invalid_target", "administrator"],
  scope_not_allowed: ["invalid_scope", "administrator"],
  replay: ["invalid_grant", "platform"],
  replay_unavailable: ["temporarily_unavailable", "server"],
} as const satisfies Record<string, readonly [OAuthError, Actor]>;

export type Reason = keyof typeof REASONS;

/**
 * ID-JAG (docs/design-idjag.md section 5): WAG's table with new reasons and remapped errors.
 * `scope_not_allowed` is `access_denied` when the policy intersection is empty (set per error).
 */
export const IDJAG_REASONS = {
  ...REASONS,
  agent_not_allowed: ["access_denied", "administrator"],
  resource_missing: ["invalid_grant", "platform"],
  resource_not_allowed: ["invalid_grant", "administrator"],
  scope_not_allowed: ["invalid_scope", "administrator"],
  actor_token_unsupported: ["invalid_request", "client"],
  dpop_unsupported: ["invalid_request", "client"],
  client_auth_required: ["invalid_client", "client"],
  client_mismatch: ["invalid_grant", "client"],
  client_not_allowed: ["access_denied", "administrator"],
  resource_mismatch: ["invalid_grant", "client"],
  /** Raised by applications whose user-resolution hook finds no account (design-idjag.md section 6). */
  user_unknown: ["access_denied", "administrator"],
} as const satisfies Record<string, readonly [OAuthError, Actor]>;

export type IdJagReason = keyof typeof IDJAG_REASONS;

/** CIMD (docs/design-cimd.md): client identification and authentication failures. */
export const CIMD_REASONS = {
  client_id_invalid: ["invalid_client", "client"],
  client_host_not_allowed: ["invalid_client", "administrator"],
  client_id_confusable: ["invalid_client", "client"],
  client_metadata_unavailable: ["invalid_client", "client"],
  client_metadata_invalid: ["invalid_client", "client"],
  client_id_mismatch: ["invalid_client", "client"],
  client_auth_method_unsupported: ["invalid_client", "client"],
  client_grant_types_unsupported: ["invalid_client", "client"],
  client_auth_unexpected: ["invalid_client", "client"],
  client_assertion_invalid: ["invalid_client", "client"],
  client_assertion_replay: ["invalid_client", "client"],
  replay_unavailable: ["temporarily_unavailable", "server"],
  keys_unavailable: ["temporarily_unavailable", "server"],
} as const satisfies Record<string, readonly [OAuthError, Actor]>;

export type CimdReason = keyof typeof CIMD_REASONS;

/** Every reason code a WagError can carry (WAG, ID-JAG or CIMD). */
export type AnyReason = Reason | IdJagReason | CimdReason;

export type ReasonTable = Readonly<Record<string, readonly [OAuthError, Actor]>>;

export interface WagErrorOptions {
  /** Reason table: REASONS (default, WAG), IDJAG_REASONS or CIMD_REASONS. */
  reasons?: ReasonTable;
  /** Overrides the table's OAuth error where the contract decides it per case. */
  error?: OAuthError;
  /** Overrides the HTTP status (`client_metadata_unavailable` is `invalid_client` with 503). */
  status?: number;
}

const ACTOR_TEXT: Record<Actor, string> = {
  platform: "The agent platform must fix the grant or the request",
  administrator: "An administrator of this authorization server must change its configuration",
  server: "Temporary server-side failure; retry later",
  client: "The client must fix its request",
};

/** A grant (WAG or ID-JAG) or a client (CIMD) was refused. */
export class WagError extends Error {
  readonly reason: AnyReason;
  readonly error: OAuthError;
  readonly actor: Actor;
  readonly detail: string;
  readonly description: string;
  private readonly status: number | undefined;

  constructor(reason: AnyReason, detail = "", opts: WagErrorOptions = {}) {
    super(detail ? `${reason}: ${detail}` : reason);
    this.name = "WagError";
    const table: ReasonTable = opts.reasons ?? REASONS;
    const entry = Object.prototype.hasOwnProperty.call(table, reason) ? table[reason] : undefined;
    if (entry === undefined) throw new TypeError(`unknown reason ${JSON.stringify(reason)}`);
    this.reason = reason;
    [this.error, this.actor] = entry;
    if (opts.error !== undefined) this.error = opts.error;
    this.status = opts.status;
    this.detail = detail;
    this.description = `${detail || reason}. ${ACTOR_TEXT[this.actor]}.`;
  }

  get retryable(): boolean {
    return this.error === "temporarily_unavailable" || this.status === 503;
  }

  /** HTTP status for a token-endpoint response (503 for retryable errors). */
  get statusCode(): number {
    if (this.status !== undefined) return this.status;
    return this.retryable ? 503 : 400;
  }

  toOAuth(): { error: string; error_description: string } {
    return { error: this.error, error_description: this.description };
  }
}

export type ConfigErrorCode =
  | "policy_missing"
  | "policy_issuer_only"
  | "issuer_invalid"
  | "issuer_ambiguous"
  | "keys_missing"
  | "alg_forbidden"
  | "tenant_required"
  | "policy_invalid"
  | "verifier_invalid";

/** Unsafe or inconsistent verifier configuration; thrown at construction, never per request. */
export class ConfigError extends Error {
  readonly code: ConfigErrorCode;
  constructor(code: ConfigErrorCode, detail: string) {
    super(`${code}: ${detail}`);
    this.name = "ConfigError";
    this.code = code;
  }
}

/** Invalid arguments to sign(). */
export class SignError extends Error {
  constructor(detail: string) {
    super(detail);
    this.name = "SignError";
  }
}

/** Internal: a reason-coded failure inside the verifier. */
export class JoseError extends Error {
  constructor(
    readonly reason: Reason,
    readonly detail: string,
  ) {
    super(detail);
  }
}
