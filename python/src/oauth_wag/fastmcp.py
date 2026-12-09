"""FastMCP integration: accept Workload Authorization Grants in a FastMCP server.

    from fastmcp import FastMCP
    from oauth_wag import Verifier, Registration, Policy, SigningKey
    from oauth_wag.access_tokens import AccessTokenIssuer
    from oauth_wag.fastmcp import WagAuthProvider

    base = "https://mcp.example.com"
    verifier = Verifier(issuer=base, require_resource=True, registrations=[...])
    auth = WagAuthProvider(verifier=verifier, tokens=AccessTokenIssuer(base, SigningKey.generate()),
                           base_url=base)
    mcp = FastMCP("tickets", auth=auth)

Requires ``pip install oauth-wag[fastmcp]``.
"""

from __future__ import annotations

from typing import Any

from fastmcp.server.auth.auth import AccessToken, AuthProvider
from starlette.routing import Route

from ._verify import Verifier
from .access_tokens import AccessTokenIssuer
from .mcp import wag_auth_routes


class WagAuthProvider(AuthProvider):
    """A FastMCP ``AuthProvider`` that is its own authorization server for workloads.

    Serves the jwt-bearer token endpoint, RFC 8414 and RFC 9728 metadata and a JWKS,
    and verifies the access tokens it minted (audience = the MCP endpoint URL).
    """

    def __init__(
        self,
        *,
        verifier: Verifier,
        tokens: AccessTokenIssuer,
        base_url: str,
        required_scopes: list[str] | None = None,
        token_path: str = "/token",
        **kwargs: Any,
    ) -> None:
        super().__init__(base_url=base_url, required_scopes=required_scopes, **kwargs)
        if verifier.issuer != tokens.issuer:
            raise ValueError("the verifier and the access-token issuer must use the same issuer")
        if not verifier.require_resource:
            raise ValueError("MCP requires the resource parameter: build the Verifier with require_resource=True")
        self.verifier = verifier
        self.tokens = tokens
        self.token_path = token_path

    def _resource(self) -> str:
        url = self._resource_url or self._get_resource_url(self._mcp_path)
        if url is None:
            raise ValueError("base_url is required")
        return str(url)

    async def verify_token(self, token: str) -> AccessToken | None:
        info = self.tokens.verify(token, resource=self._resource())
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

    def get_routes(self, mcp_path: str | None = None) -> list[Route]:
        self.set_mcp_path(mcp_path)
        return wag_auth_routes(
            self.verifier,
            self.tokens,
            self._resource(),
            token_path=self.token_path,
            scopes_supported=self.required_scopes or None,
        )
