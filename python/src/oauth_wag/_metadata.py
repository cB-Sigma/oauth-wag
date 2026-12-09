"""RFC 8414 authorization-server metadata and RFC 9728 protected-resource metadata."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from ._config import check_issuer_url

JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
WAG_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:wag"
WAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:wag"
IDJAG_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag"
#: Profile names accepted by :func:`authorization_server_metadata`.
GRANT_PROFILES = {"wag": WAG_GRANT_PROFILE, "idjag": IDJAG_GRANT_PROFILE}


def _append(values: Any, item: str) -> list[Any]:
    if isinstance(values, str):
        out: list[Any] = [values]
    elif isinstance(values, (list, tuple)):
        out = list(values)
    else:
        out = []
    if item not in out:
        out.append(item)
    return out


def authorization_server_metadata(
    issuer: str,
    token_endpoint: str,
    base: Mapping[str, Any] | None = None,
    *,
    profiles: Sequence[str] = ("wag",),
    cimd: bool = False,
) -> dict[str, Any]:
    """Authorization server metadata (RFC 8414) advertising WAG and/or ID-JAG support.

    Adds ``urn:ietf:params:oauth:grant-type:jwt-bearer`` to ``grant_types_supported``
    and each profile's URN (``"wag"``, ``"idjag"``) to
    ``authorization_grant_profiles_supported``, keeping everything in ``base``. With
    the ``wag`` profile, ``none`` is added to ``token_endpoint_auth_methods_supported``
    (WAG requests carry no client authentication); ID-JAG clients authenticate, so
    ``idjag`` adds no method. ``cimd=True`` adds
    ``client_id_metadata_document_supported: true``. Trusted issuers are never listed.
    """
    check_issuer_url(issuer, allow_loopback_http=True)
    check_issuer_url(token_endpoint, "token_endpoint", allow_loopback_http=True)
    if isinstance(profiles, str) or not profiles:
        raise ValueError("profiles must be a non-empty list of 'wag' and/or 'idjag'")
    unknown = [p for p in profiles if p not in GRANT_PROFILES]
    if unknown:
        raise ValueError(f"unknown profile {unknown[0]!r}; expected 'wag' or 'idjag'")
    if not isinstance(cimd, bool):
        raise ValueError("cimd must be a boolean")
    doc = dict(base or {})
    if "issuer" in doc and doc["issuer"] != issuer:
        raise ValueError("base metadata has a different issuer")
    if "token_endpoint" in doc and doc["token_endpoint"] != token_endpoint:
        raise ValueError("base metadata has a different token_endpoint")
    doc["issuer"] = issuer
    doc["token_endpoint"] = token_endpoint
    doc["grant_types_supported"] = _append(doc.get("grant_types_supported"), JWT_BEARER)
    for p in profiles:
        doc["authorization_grant_profiles_supported"] = _append(
            doc.get("authorization_grant_profiles_supported"), GRANT_PROFILES[p]
        )
    if "wag" in profiles:
        # WAG token requests carry no client authentication (draft section 5).
        doc["token_endpoint_auth_methods_supported"] = _append(doc.get("token_endpoint_auth_methods_supported"), "none")
    if cimd:
        doc["client_id_metadata_document_supported"] = True
    return doc


def protected_resource_metadata(
    resource: str,
    authorization_servers: Sequence[str],
    *,
    scopes_supported: Sequence[str] | None = None,
    resource_name: str | None = None,
) -> dict[str, Any]:
    """Protected resource metadata (RFC 9728). Clients use the first authorization server."""
    check_issuer_url(resource, "resource", allow_loopback_http=True)
    servers = list(authorization_servers)
    if not servers:
        raise ValueError("at least one authorization server is required")
    for s in servers:
        check_issuer_url(s, "authorization server", allow_loopback_http=True)
    doc: dict[str, Any] = {
        "resource": resource,
        "authorization_servers": servers,
        "bearer_methods_supported": ["header"],
    }
    if scopes_supported is not None:
        doc["scopes_supported"] = list(scopes_supported)
    if resource_name is not None:
        doc["resource_name"] = resource_name
    return doc
