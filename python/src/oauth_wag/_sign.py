"""Issuing Workload Authorization Grants (the Workload Identity Provider side)."""

from __future__ import annotations

import math
import secrets
import time
from collections.abc import Mapping, Sequence
from typing import Any

from ._config import check_issuer_url
from ._errors import SignError
from ._jose import SigningKey, b64u_encode, encode_compact

RESERVED_CLAIMS = frozenset({"iss", "sub", "aud", "iat", "exp", "nbf", "jti", "cnf"})
MAX_TTL = 3600
MAX_NICKNAME = 64


def sign(
    key: SigningKey,
    *,
    issuer: str,
    subject: str,
    audience: str | Sequence[str],
    ttl: int = 60,
    now: int | None = None,
    jti: str | None = None,
    scope: str | None = None,
    nickname: str | None = None,
    claims: Mapping[str, Any] | None = None,
) -> str:
    """Sign a Workload Authorization Grant (``typ: oauth-wag+jwt``).

    Args:
        key: the issuer's signing key (its ``kid`` is put in the header).
        issuer: the Workload Identity Provider's issuer identifier (https).
        subject: the agent identifier: opaque, unique, never reassigned.
        audience: the authorization server's issuer identifier. A one-element list is
            kept as a list (some acceptors expect that form).
        ttl: lifetime in seconds, 1..3600. Keep it short; the default is 60.
        now: issue time (Unix seconds); defaults to the current time.
        jti: unique grant id; 128 random bits by default.
        scope: space-separated scopes to request.
        nickname: display name (at most 64 characters; never used for authorization).
        claims: further claims (e.g. a tenant claim). Registered claims and ``cnf``
            cannot be set here.

    Raises:
        SignError: invalid arguments.
    """
    try:
        check_issuer_url(issuer)
    except ValueError as exc:
        raise SignError(str(exc)) from None
    if not isinstance(subject, str) or not subject:
        raise SignError("subject must be a non-empty string")
    aud: str | list[str]
    if isinstance(audience, str):
        aud = audience
    else:
        aud = list(audience)
        if len(aud) != 1 or not isinstance(aud[0], str):
            raise SignError("audience must be a single value")
    if not aud or (isinstance(aud, list) and not aud[0]):
        raise SignError("audience must be non-empty")
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 0 < ttl <= MAX_TTL:
        raise SignError(f"ttl must be between 1 and {MAX_TTL} seconds")
    if nickname is not None and (not isinstance(nickname, str) or len(nickname) > MAX_NICKNAME):
        raise SignError(f"nickname must be a string of at most {MAX_NICKNAME} characters")
    if scope is not None and not isinstance(scope, str):
        raise SignError("scope must be a string")
    if jti is not None and (not isinstance(jti, str) or not jti):
        raise SignError("jti must be a non-empty string")
    if now is not None and (isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now)):
        raise SignError("now must be a finite number")
    extra = dict(claims or {})
    bad = RESERVED_CLAIMS.intersection(extra)
    if bad:
        raise SignError(f"claims cannot set {sorted(bad)}")
    if "scope" in extra or "nickname" in extra:
        raise SignError("pass scope and nickname as arguments")
    iat = int(time.time()) if now is None else int(now)
    payload: dict[str, Any] = {
        "iss": issuer,
        "sub": subject,
        "aud": aud,
        "iat": iat,
        "exp": iat + ttl,
        "jti": jti if jti is not None else b64u_encode(secrets.token_bytes(16)),
    }
    if scope is not None:
        payload["scope"] = scope
    if nickname is not None:
        payload["nickname"] = nickname
    payload.update(extra)
    header: dict[str, Any] = {"typ": "oauth-wag+jwt", "alg": key.alg}
    if key.kid is not None:
        header["kid"] = key.kid
    try:
        return encode_compact(header, payload, key)
    except (TypeError, ValueError) as exc:
        raise SignError(f"claims are not JSON-serialisable: {exc}") from None
