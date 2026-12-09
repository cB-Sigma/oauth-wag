"""Error types and the reason-code table shared with every oauth-wag library."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

Actor = Literal["platform", "administrator", "server", "client"]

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

#: ID-JAG (docs/design-idjag.md section 5): WAG's table with new reasons and remapped errors.
#: ``scope_not_allowed`` is ``access_denied`` when the policy intersection is empty (passed per error).
IDJAG_REASONS: dict[str, tuple[str, Actor]] = {
    **REASONS,
    "agent_not_allowed": ("access_denied", "administrator"),
    "resource_missing": ("invalid_grant", "platform"),
    "resource_not_allowed": ("invalid_grant", "administrator"),
    "scope_not_allowed": ("invalid_scope", "administrator"),
    "actor_token_unsupported": ("invalid_request", "client"),
    "dpop_unsupported": ("invalid_request", "client"),
    "client_auth_required": ("invalid_client", "client"),
    "client_mismatch": ("invalid_grant", "client"),
    "client_not_allowed": ("access_denied", "administrator"),
    "resource_mismatch": ("invalid_grant", "client"),
    # Raised by applications whose resolve_user hook finds no account (design-idjag.md section 6).
    "user_unknown": ("access_denied", "administrator"),
}

#: CIMD (docs/design-cimd.md): client identification and authentication failures.
CIMD_REASONS: dict[str, tuple[str, Actor]] = {
    "client_id_invalid": ("invalid_client", "client"),
    "client_host_not_allowed": ("invalid_client", "administrator"),
    "client_id_confusable": ("invalid_client", "client"),
    "client_metadata_unavailable": ("invalid_client", "client"),
    "client_metadata_invalid": ("invalid_client", "client"),
    "client_id_mismatch": ("invalid_client", "client"),
    "client_auth_method_unsupported": ("invalid_client", "client"),
    "client_grant_types_unsupported": ("invalid_client", "client"),
    "client_auth_unexpected": ("invalid_client", "client"),
    "client_assertion_invalid": ("invalid_client", "client"),
    "client_assertion_replay": ("invalid_client", "client"),
    "replay_unavailable": ("temporarily_unavailable", "server"),
    "keys_unavailable": ("temporarily_unavailable", "server"),
}

_ACTOR_TEXT = {
    "platform": "The agent platform must fix the grant or the request",
    "administrator": "An administrator of this authorization server must change its configuration",
    "server": "Temporary server-side failure; retry later",
    "client": "The client must fix its request",
}


class WagError(Exception):
    """A grant (WAG or ID-JAG) or a client (CIMD) was refused.

    Attributes:
        reason: stable reason code (see docs/design.md), e.g. ``"expired"``.
        error: OAuth error code: ``invalid_grant``, ``invalid_scope``,
            ``invalid_target``, ``temporarily_unavailable`` and, for ID-JAG and
            CIMD, ``invalid_request``, ``invalid_client`` or ``access_denied``.
        actor: who must act: ``platform``, ``administrator``, ``server`` or ``client``.
        description: human-readable detail, safe to return as ``error_description``.

    ``reasons`` selects the reason table (:data:`REASONS` for WAG,
    :data:`IDJAG_REASONS`, :data:`CIMD_REASONS`); ``error`` overrides the table's
    OAuth error where the contract decides it per case; ``status`` overrides the
    HTTP status (``client_metadata_unavailable`` is ``invalid_client`` with 503).
    """

    def __init__(
        self,
        reason: str,
        detail: str = "",
        *,
        reasons: Mapping[str, tuple[str, Actor]] = REASONS,
        error: str | None = None,
        status: int | None = None,
    ) -> None:
        if reason not in reasons:
            raise ValueError(f"unknown reason {reason!r}")
        self.reason = reason
        self.error, self.actor = reasons[reason]
        if error is not None:
            self.error = error
        self._status = status
        self.detail = detail
        self.description = f"{detail or reason}. {_ACTOR_TEXT[self.actor]}."
        super().__init__(f"{reason}: {detail}" if detail else reason)

    @property
    def retryable(self) -> bool:
        return self.error == "temporarily_unavailable" or self._status == 503

    @property
    def status_code(self) -> int:
        """HTTP status for a token-endpoint response (503 for retryable errors)."""
        if self._status is not None:
            return self._status
        return 503 if self.retryable else 400

    def to_oauth(self) -> dict[str, Any]:
        """RFC 6749 section 5.2 error body."""
        return {"error": self.error, "error_description": self.description}


class ConfigError(ValueError):
    """The verifier configuration is unsafe or inconsistent.

    Raised when a :class:`~oauth_wag.Verifier` is constructed, never per request.
    ``code`` is one of: policy_missing, policy_issuer_only, issuer_invalid,
    issuer_ambiguous, keys_missing, alg_forbidden, tenant_required, policy_invalid,
    verifier_invalid (also used for invalid CIMD settings).
    """

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        super().__init__(f"{code}: {detail}")


class SignError(ValueError):
    """Invalid arguments to :func:`~oauth_wag.sign` (vectors: ``invalid_argument``)."""
