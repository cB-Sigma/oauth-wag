"""Error types and the reason-code table shared with every oauth-wag library."""

from __future__ import annotations

from typing import Any, Literal

Actor = Literal["platform", "administrator", "server"]

#: reason -> (OAuth error, actor). Mirrors spec/vectors/verify.json "reasons".
REASONS: dict[str, tuple[str, Actor]] = {
    "malformed": ("invalid_grant", "platform"),
    "typ_invalid": ("invalid_grant", "platform"),
    "alg_not_allowed": ("invalid_grant", "platform"),
    "crit_unsupported": ("invalid_grant", "platform"),
    "claim_missing": ("invalid_grant", "platform"),
    "claim_invalid": ("invalid_grant", "platform"),
    "issuer_unknown": ("invalid_grant", "administrator"),
    "tenant_unknown": ("invalid_grant", "administrator"),
    "issuer_ambiguous": ("invalid_grant", "administrator"),
    "keys_unavailable": ("temporarily_unavailable", "server"),
    "key_not_found": ("invalid_grant", "platform"),
    "signature_invalid": ("invalid_grant", "platform"),
    "cnf_unsupported": ("invalid_grant", "platform"),
    "aud_mismatch": ("invalid_grant", "platform"),
    "expired": ("invalid_grant", "platform"),
    "not_yet_valid": ("invalid_grant", "platform"),
    "lifetime_exceeded": ("invalid_grant", "platform"),
    "aud_tenant_invalid": ("invalid_grant", "administrator"),
    "agent_not_allowed": ("invalid_grant", "administrator"),
    "resource_missing": ("invalid_target", "platform"),
    "resource_not_allowed": ("invalid_target", "administrator"),
    "scope_not_allowed": ("invalid_scope", "administrator"),
    "replay": ("invalid_grant", "platform"),
    "replay_unavailable": ("temporarily_unavailable", "server"),
}

_ACTOR_TEXT = {
    "platform": "The agent platform must fix the grant or the request",
    "administrator": "An administrator of this authorization server must change its configuration",
    "server": "Temporary server-side failure; retry later",
}


class WagError(Exception):
    """A Workload Authorization Grant was refused.

    Attributes:
        reason: stable reason code (see docs/design.md), e.g. ``"expired"``.
        error: OAuth error code: ``invalid_grant``, ``invalid_scope``,
            ``invalid_target`` or ``temporarily_unavailable``.
        actor: who must act: ``platform``, ``administrator`` or ``server``.
        description: human-readable detail, safe to return as ``error_description``.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        if reason not in REASONS:
            raise ValueError(f"unknown reason {reason!r}")
        self.reason = reason
        self.error, self.actor = REASONS[reason]
        self.detail = detail
        self.description = f"{detail or reason}. {_ACTOR_TEXT[self.actor]}."
        super().__init__(f"{reason}: {detail}" if detail else reason)

    @property
    def retryable(self) -> bool:
        return self.error == "temporarily_unavailable"

    @property
    def status_code(self) -> int:
        """HTTP status for a token-endpoint response (503 for retryable errors)."""
        return 503 if self.retryable else 400

    def to_oauth(self) -> dict[str, Any]:
        """RFC 6749 section 5.2 error body."""
        return {"error": self.error, "error_description": self.description}


class ConfigError(ValueError):
    """The verifier configuration is unsafe or inconsistent.

    Raised when a :class:`~oauth_wag.Verifier` is constructed, never per request.
    ``code`` is one of: policy_missing, policy_issuer_only, issuer_invalid,
    issuer_ambiguous, keys_missing, alg_forbidden, tenant_required.
    """

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        super().__init__(f"{code}: {detail}")


class SignError(ValueError):
    """Invalid arguments to :func:`~oauth_wag.sign` (vectors: ``invalid_argument``)."""
