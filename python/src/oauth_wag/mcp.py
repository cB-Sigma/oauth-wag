"""Helpers for MCP servers built with the official MCP Python SDK.

The MCP server acts as its own authorization server for workloads: agents
exchange a Workload Authorization Grant at ``/token`` for a short-lived access
token audience-restricted to the MCP server (MCP ext-auth workload identity
federation), and :class:`WagTokenVerifier` checks those tokens on each request.

Requires ``pip install oauth-wag[mcp]``.
"""

from __future__ import annotations

from collections.abc import Sequence

from mcp.server.auth.provider import AccessToken
from starlette.routing import Route

from ._verify import Verifier
from .access_tokens import AccessTokenIssuer
from .starlette import (
    authorization_server_metadata_route,
    jwks_route,
    protected_resource_metadata_route,
    token_route,
)


class WagTokenVerifier:
    """An MCP SDK ``TokenVerifier`` for access tokens minted by :class:`AccessTokenIssuer`."""

    def __init__(self, tokens: AccessTokenIssuer, resource: str) -> None:
        self.tokens = tokens
        self.resource = resource

    async def verify_token(self, token: str) -> AccessToken | None:
        info = self.tokens.verify(token, resource=self.resource)
        if info is None:
            return None
        return AccessToken(
            token=token,
            client_id=info.client_id,
            scopes=info.scopes,
            expires_at=info.expires_at,
            resource=info.resource,
            subject=info.subject,
            claims=dict(info.claims),
        )


def wag_auth_routes(
    verifier: Verifier,
    tokens: AccessTokenIssuer,
    resource: str,
    *,
    token_path: str = "/token",
    scopes_supported: Sequence[str] | None = None,
    include_resource_metadata: bool = True,
) -> list[Route]:
    """Routes to mount next to the MCP endpoint.

    * ``POST {token_path}``: jwt-bearer token endpoint (``require_resource`` should be on,
      as the MCP extension requires ``resource``);
    * RFC 8414 metadata advertising ``urn:ietf:params:oauth:grant-profile:wag``;
    * RFC 9728 protected resource metadata (skip it if the SDK already serves one);
    * ``/jwks.json`` with the access-token signing key.
    """
    if verifier.issuer != tokens.issuer:
        raise ValueError("the verifier and the access-token issuer must use the same issuer")
    base = verifier.issuer.rstrip("/")
    routes = [
        token_route(verifier, tokens.issue, path=token_path),
        authorization_server_metadata_route(verifier.issuer, base + token_path, base={"jwks_uri": base + "/jwks.json"}),
        jwks_route(tokens.jwks()),
    ]
    if include_resource_metadata:
        routes.append(protected_resource_metadata_route(resource, [verifier.issuer], scopes_supported=scopes_supported))
    return routes
