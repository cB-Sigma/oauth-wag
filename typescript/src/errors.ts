/** Error types and the reason-code table shared with every oauth-wag library. */

export type Actor = "platform" | "administrator" | "server";
export type OAuthError = "invalid_grant" | "invalid_scope" | "invalid_target" | "temporarily_unavailable";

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

const ACTOR_TEXT: Record<Actor, string> = {
  platform: "The agent platform must fix the grant or the request",
  administrator: "An administrator of this authorization server must change its configuration",
  server: "Temporary server-side failure; retry later",
};

/** A Workload Authorization Grant was refused. */
export class WagError extends Error {
  readonly reason: Reason;
  readonly error: OAuthError;
  readonly actor: Actor;
  readonly detail: string;
  readonly description: string;

  constructor(reason: Reason, detail = "") {
    super(detail ? `${reason}: ${detail}` : reason);
    this.name = "WagError";
    this.reason = reason;
    [this.error, this.actor] = REASONS[reason];
    this.detail = detail;
    this.description = `${detail || reason}. ${ACTOR_TEXT[this.actor]}.`;
  }

  get retryable(): boolean {
    return this.error === "temporarily_unavailable";
  }

  /** HTTP status for a token-endpoint response (503 for retryable errors). */
  get statusCode(): number {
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
