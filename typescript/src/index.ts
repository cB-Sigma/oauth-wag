/**
 * Verify and sign Workload Authorization Grants (WAG): the OAuth jwt-bearer profile
 * (draft-carleton-workload-authz-grant) that gives each AI agent its own short-lived identity.
 *
 * @packageDocumentation
 */

export { REASONS, IDJAG_REASONS, CIMD_REASONS, WagError, ConfigError, SignError } from "./errors.js";
export type { Actor, AnyReason, CimdReason, IdJagReason, OAuthError, Reason, ConfigErrorCode, WagErrorOptions } from "./errors.js";
export { CLAUDE_TAG_ISSUER, claudeTag } from "./config.js";
export type { Policy, Registration, TenantPin } from "./config.js";
export { SigningKey, SUPPORTED_ALGS } from "./jose.js";
export type { Alg, Jwk } from "./jose.js";
export { defaultFetcher, discoveryUrl } from "./keys.js";
export type { Fetcher, HttpResponse } from "./keys.js";
export { MemoryReplayStore, RedisReplayStore, replayKey } from "./replay.js";
export type { ReplayStore, NodeRedisLike, IoRedisLike } from "./replay.js";
export { Verifier, WAG_TYP } from "./verify.js";
export type { AgentKey, VerifiedGrant, VerifierOptions, VerifierConfig, VerifyRequest } from "./verify.js";
export { sign } from "./sign.js";
export type { SignOptions } from "./sign.js";
export {
  JWT_BEARER,
  WAG_GRANT_PROFILE,
  IDJAG_GRANT_PROFILE,
  WAG_TOKEN_TYPE,
  authorizationServerMetadata,
  protectedResourceMetadata,
} from "./metadata.js";
export type { AuthorizationServerMetadataOptions, GrantProfile } from "./metadata.js";
export { parseTokenRequest, errorResponse, tokenHandler, TokenRequestError } from "./token-endpoint.js";
export type { TokenRequest, IssueFn, TokenHandlerOptions } from "./token-endpoint.js";
