"""Verify and sign Workload Authorization Grants (WAG).

A Workload Authorization Grant (draft-carleton-workload-authz-grant) is an
RFC 7523 JWT authorization grant that an AI-agent platform's Workload Identity
Provider signs for one agent; the agent presents it at your token endpoint with
``grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer``.

Quick start (authorization server side)::

    from oauth_wag import Verifier, Registration, Policy

    verifier = Verifier(
        issuer="https://auth.example.com",
        registrations=[
            Registration(
                id="acme-agents",
                issuer="https://agents.acme.example",
                discovery="openid",
                policy=Policy(subject_prefix="agent/", scopes=["tickets:read"],
                              default_scope="tickets:read"),
            )
        ],
    )
    grant = verifier.verify(assertion, resource="https://mcp.example.com/mcp")
    grant.agent   # AgentKey(issuer, tenant, subject): key agent records on this
    grant.scope   # the scope to put in your access token

ID-JAG (enterprise IdP grants for a person) lives in :mod:`oauth_wag.idjag`; Client
ID Metadata Documents (URL client_ids, ``private_key_jwt``) in :mod:`oauth_wag.cimd`.
"""

from ._config import CLAUDE_TAG_ISSUER, Policy, Registration, TenantPin
from ._errors import CIMD_REASONS, IDJAG_REASONS, REASONS, ConfigError, SignError, WagError
from ._jose import SUPPORTED_ALGS, SigningKey
from ._keys import HttpResponse, default_async_fetcher, default_fetcher
from ._metadata import (
    IDJAG_GRANT_PROFILE,
    JWT_BEARER,
    WAG_GRANT_PROFILE,
    WAG_TOKEN_TYPE,
    authorization_server_metadata,
    protected_resource_metadata,
)
from ._sign import sign
from ._verify import WAG_TYP, AgentKey, VerifiedGrant, Verifier
from .replay import (
    AsyncRedisReplayStore,
    AsyncReplayStore,
    MemoryReplayStore,
    RedisReplayStore,
    ReplayStore,
)
from .token_endpoint import TokenRequest, TokenRequestError, error_response, parse_token_request

__version__ = "0.2.0"

__all__ = [
    "CIMD_REASONS",
    "CLAUDE_TAG_ISSUER",
    "IDJAG_GRANT_PROFILE",
    "IDJAG_REASONS",
    "JWT_BEARER",
    "REASONS",
    "SUPPORTED_ALGS",
    "WAG_GRANT_PROFILE",
    "WAG_TOKEN_TYPE",
    "WAG_TYP",
    "AgentKey",
    "AsyncRedisReplayStore",
    "AsyncReplayStore",
    "ConfigError",
    "HttpResponse",
    "MemoryReplayStore",
    "Policy",
    "RedisReplayStore",
    "Registration",
    "ReplayStore",
    "SignError",
    "SigningKey",
    "TenantPin",
    "TokenRequest",
    "TokenRequestError",
    "VerifiedGrant",
    "Verifier",
    "WagError",
    "__version__",
    "authorization_server_metadata",
    "default_async_fetcher",
    "default_fetcher",
    "error_response",
    "parse_token_request",
    "protected_resource_metadata",
    "sign",
]
