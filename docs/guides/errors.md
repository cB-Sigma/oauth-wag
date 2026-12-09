# Errors and troubleshooting

Each refusal has an OAuth `error`, a stable `reason` and the `actor` who must
act. Retryable failures (`temporarily_unavailable`) are answered with HTTP 503
and `Retry-After`; the others with 400.

| reason | error | who acts | typical cause |
|---|---|---|---|
| `malformed` | invalid_grant | platform | not a compact JWS, bad base64url, invalid or duplicate JSON |
| `typ_invalid` | invalid_grant | platform | `typ` is not `oauth-wag+jwt` (an ID token, say) |
| `alg_not_allowed` | invalid_grant | platform | `none`, HMAC, or an algorithm the registration does not allow |
| `crit_unsupported` | invalid_grant | platform | a `crit` header |
| `claim_missing` / `claim_invalid` | invalid_grant | platform | required claim absent or wrong type, `exp <= iat` |
| `issuer_unknown` | invalid_grant | administrator | the platform is not registered here |
| `tenant_unknown` | invalid_grant | administrator | shared issuer, but not your tenant |
| `key_not_found` | invalid_grant | platform | unknown `kid`, or no key fits the `alg` |
| `signature_invalid` | invalid_grant | platform | tampered or signed with another key |
| `cnf_unsupported` | invalid_grant | platform | proof of possession is not specified yet |
| `aud_mismatch` | invalid_grant | platform | grant addressed to another authorization server |
| `expired` / `not_yet_valid` / `lifetime_exceeded` | invalid_grant | platform | clocks, or a grant that lives too long |
| `aud_tenant_invalid` | invalid_grant | administrator | `aud_tenant` missing, unknown, or not configured |
| `agent_not_allowed` | invalid_grant | administrator | the policy does not cover this agent |
| `resource_missing` | invalid_target | platform | no `resource` parameter where one is required |
| `resource_not_allowed` | invalid_target | administrator | resource not in the policy |
| `scope_not_allowed` | invalid_scope | administrator | scope not in the policy |
| `replay` | invalid_grant | platform | the same `jti` was used before |
| `keys_unavailable` | temporarily_unavailable | server | the platform's keys could not be fetched |
| `replay_unavailable` | temporarily_unavailable | server | the replay store is down |

Configuration problems are raised when the verifier is built (`ConfigError`
with a code such as `policy_issuer_only` or `issuer_ambiguous`), never per
request. See the [behaviour contract](../design.md#configuration-errors).
