"""Minimal JWT access tokens (RFC 9068) for servers that accept WAGs and protect themselves.

An authorization server that accepts a Workload Authorization Grant issues an
access token with its own machinery. Servers without one (for example a single
MCP server acting as its own authorization server) can use this module.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ._config import check_issuer_url
from ._jose import JoseError, SigningKey, b64u_encode, encode_compact, parse_compact, parse_jwks, verify_signature
from ._verify import VerifiedGrant

AT_TYP = "at+jwt"


@dataclass(frozen=True)
class AccessTokenInfo:
    """A verified access token issued by :class:`AccessTokenIssuer`."""

    token: str
    subject: str
    client_id: str
    scopes: list[str]
    expires_at: int
    resource: str
    claims: Mapping[str, Any]


class AccessTokenIssuer:
    """Issues and verifies short-lived RFC 9068 JWT access tokens for verified grants.

    Args:
        issuer: this authorization server's issuer identifier.
        key: signing key; publish :meth:`jwks` if others verify the tokens.
        ttl: access-token lifetime in seconds (default 300). No refresh tokens are issued:
            the agent presents a fresh grant instead.
    """

    def __init__(self, issuer: str, key: SigningKey, *, ttl: int = 300, clock: Callable[[], float] = time.time) -> None:
        check_issuer_url(issuer, allow_loopback_http=True)
        if not 0 < ttl <= 86400:
            raise ValueError("ttl must be between 1 and 86400 seconds")
        self.issuer = issuer
        self._key = key
        self._public = parse_jwks({"keys": [key.public_jwk()]})[0]
        self.ttl = ttl
        self._clock = clock

    def jwks(self) -> dict[str, Any]:
        return {"keys": [self._key.public_jwk()]}

    def issue(self, grant: VerifiedGrant, *, now: float | None = None) -> dict[str, Any]:
        """Mint an access token for ``grant`` and return the token response body.

        The token's audience is the grant's ``resource`` (or this issuer if the request
        named none); ``sub`` is the agent subject and ``wag`` carries the issuer and
        tenant that scope it.
        """
        iat = int(self._clock() if now is None else now)
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": grant.agent.subject,
            "aud": grant.resource or self.issuer,
            "client_id": f"wag:{grant.registration}",
            "iat": iat,
            "exp": iat + self.ttl,
            "jti": b64u_encode(secrets.token_bytes(16)),
            "wag": {"iss": grant.agent.issuer, "tenant": grant.agent.tenant},
        }
        if grant.scope:
            claims["scope"] = grant.scope
        header: dict[str, Any] = {"typ": AT_TYP, "alg": self._key.alg}
        if self._key.kid:
            header["kid"] = self._key.kid
        body: dict[str, Any] = {
            "access_token": encode_compact(header, claims, self._key),
            "token_type": "Bearer",
            "expires_in": self.ttl,
        }
        if grant.scope:
            body["scope"] = grant.scope
        return body

    def verify(self, token: str, *, resource: str, now: float | None = None) -> AccessTokenInfo | None:
        """Verify a token this issuer minted for ``resource``. None if it is not valid."""
        t = self._clock() if now is None else now
        try:
            p = parse_compact(token)
        except JoseError:
            return None
        h, c = p.header, p.payload
        if h.get("typ") != AT_TYP or h.get("alg") != self._key.alg or "crit" in h:
            return None
        if not verify_signature(self._public, self._key.alg, p.signing_input, p.signature):
            return None
        exp = c.get("exp")
        if c.get("iss") != self.issuer or c.get("aud") != resource:
            return None
        if not isinstance(exp, int) or isinstance(exp, bool) or t >= exp:
            return None
        sub, cid, scope = c.get("sub"), c.get("client_id"), c.get("scope", "")
        if not isinstance(sub, str) or not isinstance(cid, str) or not isinstance(scope, str):
            return None
        return AccessTokenInfo(token, sub, cid, scope.split(), exp, resource, dict(c))
