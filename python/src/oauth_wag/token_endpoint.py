"""Framework-neutral token endpoint glue for the jwt-bearer grant."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ._errors import WagError
from ._metadata import JWT_BEARER


@dataclass(frozen=True)
class TokenRequest:
    """The WAG-relevant parameters of an OAuth token request."""

    assertion: str
    resource: str | None
    scope: str | None


class TokenRequestError(Exception):
    """A malformed token request (not a WAG verdict): unsupported_grant_type / invalid_request."""

    def __init__(self, error: str, description: str) -> None:
        self.error = error
        self.description = description
        super().__init__(f"{error}: {description}")

    status_code = 400

    def to_oauth(self) -> dict[str, Any]:
        return {"error": self.error, "error_description": self.description}


def parse_token_request(form: Mapping[str, Any]) -> TokenRequest:
    """Extract a jwt-bearer request from decoded form fields.

    ``form`` may map names to strings or to lists of strings (as ``parse_qs`` returns).
    Repeated parameters are rejected (RFC 6749 section 3.2).
    """

    def one(name: str) -> str | None:
        v = form.get(name)
        if v is None:
            return None
        if isinstance(v, (list, tuple)):
            if len(v) != 1:
                raise TokenRequestError("invalid_request", f"parameter {name} must appear once")
            v = v[0]
        if not isinstance(v, str):
            raise TokenRequestError("invalid_request", f"parameter {name} must be a string")
        return v

    grant_type = one("grant_type")
    if grant_type != JWT_BEARER:
        raise TokenRequestError("unsupported_grant_type", f"grant_type must be {JWT_BEARER}")
    assertion = one("assertion")
    if not assertion:
        raise TokenRequestError("invalid_request", "the assertion parameter is required")
    return TokenRequest(assertion=assertion, resource=one("resource") or None, scope=one("scope") or None)


def error_response(exc: WagError | TokenRequestError) -> tuple[int, dict[str, str], dict[str, Any]]:
    """(status, headers, JSON body) for an OAuth error response."""
    headers = {"Cache-Control": "no-store", "Content-Type": "application/json"}
    if isinstance(exc, WagError) and exc.retryable:
        headers["Retry-After"] = "5"
    return exc.status_code, headers, exc.to_oauth()
