"""Starlette routes: the WAG token endpoint and the metadata documents.

Requires ``pip install oauth-wag[starlette]``.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any
from urllib.parse import parse_qs, urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from ._errors import WagError
from ._metadata import authorization_server_metadata, protected_resource_metadata
from ._verify import VerifiedGrant, Verifier
from .token_endpoint import TokenRequestError, error_response, parse_token_request

MAX_FORM_BYTES = 65536

IssueFn = Callable[[VerifiedGrant], "Mapping[str, Any] | Awaitable[Mapping[str, Any]]"]


def well_known_path(prefix: str, url: str) -> str:
    """RFC 8414 / RFC 9728 location: the well-known segment goes before the URL's path."""
    path = urlsplit(url).path.rstrip("/")
    return f"/.well-known/{prefix}{path}"


def _json(body: Mapping[str, Any], status: int = 200, headers: Mapping[str, str] | None = None) -> JSONResponse:
    h = {"Cache-Control": "no-store"}
    h.update(headers or {})
    h.pop("Content-Type", None)
    return JSONResponse(dict(body), status_code=status, headers=h)


def token_route(verifier: Verifier, issue: IssueFn, *, path: str = "/token") -> Route:
    """POST endpoint accepting ``grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer``.

    ``issue(grant)`` returns the token response body (``access_token``,
    ``token_type``, ``expires_in``, ...); it may be async. Refusals become OAuth
    error responses (400, or 503 with Retry-After when keys or the replay store are
    unavailable).
    """

    async def endpoint(request: Request) -> Response:
        ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if ctype != "application/x-www-form-urlencoded":
            return _json(
                {"error": "invalid_request", "error_description": "use application/x-www-form-urlencoded"}, 400
            )
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_FORM_BYTES:
                return _json({"error": "invalid_request", "error_description": "request too large"}, 413)
        try:
            form = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=32)
            req = parse_token_request(form)
            grant = await verifier.averify(req.assertion, resource=req.resource, scope=req.scope)
        except (WagError, TokenRequestError) as exc:
            status, headers, err = error_response(exc)
            return _json(err, status, headers)
        except (UnicodeDecodeError, ValueError):
            return _json({"error": "invalid_request", "error_description": "malformed form body"}, 400)
        result = issue(grant)
        if inspect.isawaitable(result):
            result = await result
        return _json(result)

    return Route(path, endpoint, methods=["POST"])


def authorization_server_metadata_route(
    issuer: str, token_endpoint: str, base: Mapping[str, Any] | None = None
) -> Route:
    """GET ``/.well-known/oauth-authorization-server[/issuer-path]``."""
    doc = authorization_server_metadata(issuer, token_endpoint, base)

    async def endpoint(request: Request) -> Response:
        return JSONResponse(doc)

    return Route(well_known_path("oauth-authorization-server", issuer), endpoint, methods=["GET"])


def protected_resource_metadata_route(
    resource: str,
    authorization_servers: Sequence[str],
    *,
    scopes_supported: Sequence[str] | None = None,
    resource_name: str | None = None,
) -> Route:
    """GET ``/.well-known/oauth-protected-resource[/resource-path]`` (RFC 9728)."""
    doc = protected_resource_metadata(
        resource, authorization_servers, scopes_supported=scopes_supported, resource_name=resource_name
    )

    async def endpoint(request: Request) -> Response:
        return JSONResponse(doc)

    return Route(well_known_path("oauth-protected-resource", resource), endpoint, methods=["GET"])


def jwks_route(jwks: Mapping[str, Any], *, path: str = "/jwks.json") -> Route:
    async def endpoint(request: Request) -> Response:
        return JSONResponse(dict(jwks))

    return Route(path, endpoint, methods=["GET"])
