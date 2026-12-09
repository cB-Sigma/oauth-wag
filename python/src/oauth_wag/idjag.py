"""Identity Assertion JWT Authorization Grants (ID-JAG) at a resource authorization server.

Implements docs/design-idjag.md (draft-ietf-oauth-identity-assertion-authz-grant-06,
as profiled by MCP Enterprise-Managed Authorization). An enterprise IdP signs an
ID-JAG saying "this client may act for this person at that authorization server";
the client presents it at the token endpoint with client authentication::

    from oauth_wag.idjag import IdJagVerifier

    verifier = IdJagVerifier.from_config(
        {"issuer": "https://as.example.com", "resources": ["https://mcp.example.com/mcp"]},
        [{"id": "corp", "issuer": "https://idp.example.com", "discovery": "oauth", "policy": {}}],
    )
    grant = verifier.verify(assertion, client_id=authenticated_client_id, resource=resource)
    grant.user        # UserKey(issuer, tenant, subject): key people on this
    grant.resources   # audience-restrict the access token to these

The parser, key sources, clock rules, replay key and error model are WAG's
(:mod:`oauth_wag`); failures are :class:`~oauth_wag.WagError` with the reason table
:data:`~oauth_wag.IDJAG_REASONS`. ``check`` verifies without spending the ``jti``;
``consume`` spends it; ``verify`` does both.

Development only: the verifier setting ``allow_loopback`` (off by default, D-I7)
admits mock IdPs at ``http://localhost``, ``http://127.0.0.1`` or ``http://[::1]``
(issuer, ``jwks_uri`` and discovery) and lets the default fetchers GET them over
http. Every other URL still needs https. Never enable it in production.
"""

from __future__ import annotations

import math
import secrets
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from ._config import (
    TenantPin,
    check_algorithms,
    check_issuer_url,
    check_key_source,
    check_unambiguous_pins,
    str_list,
)
from ._errors import IDJAG_REASONS, ConfigError, SignError, WagError
from ._jose import (
    SUPPORTED_ALGS,
    JoseError,
    ParsedJws,
    SigningKey,
    b64u_encode,
    encode_compact,
    parse_compact,
    verify_signature,
)
from ._keys import (
    AsyncFetcher,
    Fetcher,
    KeySource,
    default_async_fetcher,
    default_fetcher,
    loopback_async_fetcher,
    loopback_fetcher,
)
from ._metadata import IDJAG_GRANT_PROFILE
from ._sign import MAX_TTL
from ._verify import (
    WAG_TYP,
    _is_num,
    _norm_typ,
    _req,
    _req_num,
    _req_str,
    _split,
    ainsert_replay,
    check_aud_tenant,
    check_common_settings,
    check_subject_policy,
    check_times,
    default_replay_store,
    insert_replay,
    integral_settings,
    match_registration,
)
from .replay import AsyncReplayStore, ReplayStore, replay_key

__all__ = [
    "IDJAG_GRANT_PROFILE",
    "IDJAG_TYP",
    "IdJagGrant",
    "IdJagPolicy",
    "IdJagRegistration",
    "IdJagVerifier",
    "UserKey",
    "dispatch",
    "idjag_replay_key",
    "sign_idjag",
]

IDJAG_TYP = "oauth-id-jag+jwt"
TENANT_CLAIM = "tenant"
DEFAULT_ALGORITHMS = ("RS256", "ES256")
DEFAULT_TTL = 300


def _refuse(reason: str, detail: str, error: str | None = None) -> WagError:
    return WagError(reason, detail, reasons=IDJAG_REASONS, error=error)


# --------------------------------------------------------------------------- configuration


@dataclass(frozen=True)
class IdJagPolicy:
    """Which people and clients of a registration get which scopes.

    Unlike WAG, an empty policy is valid: the IdP decided, the client is
    authenticated and the person is named (design-idjag.md D-I4).

    Args:
        clients: allowed ``client_id`` values (exact); None = any authenticated client.
        subjects / subject_prefix / claims: restrict which users, as in WAG. ``claims``
            may name ``email`` only with ``trust_email``, ``aud_sub`` only with
            ``trust_aud_sub``, and never ``email_verified``; no list may be empty.
        scopes: allowed scopes (non-empty); granted scopes are intersected with it. None = no restriction.
        default_scope: granted when the grant has no ``scope`` claim (within ``scopes``).
    """

    clients: Sequence[str] | None = None
    subjects: Sequence[str] | None = None
    subject_prefix: str | None = None
    claims: Mapping[str, Sequence[str]] | None = None
    scopes: Sequence[str] | None = None
    default_scope: str | None = None

    @classmethod
    def from_dict(cls, d: Any) -> IdJagPolicy:
        known = {"clients", "subjects", "subject_prefix", "claims", "scopes", "default_scope"}
        if not isinstance(d, Mapping):
            raise ConfigError("policy_invalid", "policy must be an object")
        if set(d) - known:
            raise ConfigError("policy_invalid", f"unknown policy fields {sorted(set(d) - known)}")
        if any(v is None for v in d.values()):
            raise ConfigError("policy_invalid", "policy fields must not be null")
        return cls(**{k: d[k] for k in known if k in d})

    def validated(self) -> IdJagPolicy:
        """A copy with lists normalised to tuples. Raises ConfigError("policy_invalid")."""
        out: dict[str, Any] = {}
        for name in ("clients", "subjects", "scopes"):
            v = getattr(self, name)
            out[name] = None if v is None else str_list(v, f"policy {name}")
        for name in ("clients", "subjects", "scopes"):
            if out[name] is not None and not out[name]:
                raise ConfigError("policy_invalid", f"policy {name} must not be empty (omit it instead)")
        for name in ("subject_prefix", "default_scope"):
            v = getattr(self, name)
            if v is not None and not isinstance(v, str):
                raise ConfigError("policy_invalid", f"policy {name} must be a string")
            out[name] = v
        claims: dict[str, tuple[str, ...]] | None = None
        if self.claims is not None:
            if not isinstance(self.claims, Mapping):
                raise ConfigError("policy_invalid", "policy claims must map claim names to lists of strings")
            claims = {}
            for k, v in self.claims.items():
                if not isinstance(k, str):
                    raise ConfigError("policy_invalid", "policy claim names must be strings")
                if k == "email_verified":
                    raise ConfigError("policy_invalid", "policy claims cannot name email_verified (a boolean)")
                claims[k] = str_list(v, f"policy claims[{k!r}]")
                if not claims[k]:
                    raise ConfigError("policy_invalid", f"policy claims[{k!r}] must not be empty")
        out["claims"] = claims
        if self.default_scope and out["scopes"] is not None:
            allowed = set(out["scopes"])
            if any(sc not in allowed for sc in _split(self.default_scope)):
                raise ConfigError("policy_invalid", "policy default_scope must be within scopes")
        return IdJagPolicy(**out)


@dataclass(frozen=True)
class IdJagRegistration:
    """A trusted enterprise IdP (or one tenant of a multi-tenant IdP).

    Exactly one key source: ``jwks``, ``jwks_uri`` or ``discovery`` (``"oauth"``, the
    draft's SHOULD, or ``"openid"``). A ``multi_tenant`` registration pins one
    ``tenant`` (the grant's ``tenant`` claim must equal it). ``email`` and ``aud_sub``
    are returned only with ``trust_email`` / ``trust_aud_sub``.
    """

    id: str
    issuer: str
    policy: IdJagPolicy | None
    jwks: Mapping[str, Any] | None = None
    jwks_uri: str | None = None
    discovery: Literal["openid", "oauth"] | None = None
    algorithms: Sequence[str] = DEFAULT_ALGORITHMS
    tenant: str | None = None
    multi_tenant: bool = False
    aud_tenants: Sequence[str] | None = None
    max_lifetime: int | None = None
    trust_email: bool = False
    trust_aud_sub: bool = False
    _validated: bool = field(default=False, init=False, repr=False, compare=False)
    _validated_loopback: bool = field(default=False, init=False, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Any, *, allow_loopback: bool = False) -> IdJagRegistration:
        """Build from the JSON form used by the test vectors and config files.

        ``allow_loopback``: see :meth:`normalized`.
        """
        if not isinstance(d, Mapping):
            raise ConfigError("policy_invalid", "registration must be an object")
        allowed = {
            "id",
            "issuer",
            "policy",
            "jwks",
            "jwks_uri",
            "discovery",
            "algorithms",
            "tenant",
            "multi_tenant",
            "aud_tenants",
            "max_lifetime",
            "trust_email",
            "trust_aud_sub",
        }
        d = dict(d)
        if set(d) - allowed:
            raise ConfigError("policy_invalid", f"unknown registration fields {sorted(set(d) - allowed)}")
        if any(v is None for k, v in d.items() if k != "policy"):
            raise ConfigError("policy_invalid", "registration fields must not be null")
        if not isinstance(d.get("id"), str) or not d["id"]:
            raise ConfigError("policy_invalid", "registration id must be a non-empty string")
        policy = d.pop("policy", None)
        for k in ("algorithms", "aud_tenants"):
            if isinstance(d.get(k), list):
                d[k] = tuple(d[k])
        d.setdefault("issuer", "")
        reg = cls(policy=IdJagPolicy.from_dict(policy) if policy is not None else None, **d)
        return reg.normalized(allow_loopback=allow_loopback)

    @property
    def tenant_pin(self) -> TenantPin | None:
        """The ``tenant`` claim pin of a multi-tenant registration."""
        return TenantPin(TENANT_CLAIM, self.tenant) if self.multi_tenant and self.tenant else None

    def normalized(self, *, allow_loopback: bool = False) -> IdJagRegistration:
        """Validate in the documented order. Raises :class:`ConfigError`.

        ``allow_loopback`` (**development only**, the verifier's ``allow_loopback``)
        also admits an ``http://localhost``, ``http://127.0.0.1`` or ``http://[::1]``
        issuer and ``jwks_uri``.
        """
        if self._validated and (allow_loopback or not self._validated_loopback):
            return self
        rid = self.id
        if self.multi_tenant is True and (not isinstance(self.tenant, str) or not self.tenant):
            raise ConfigError("tenant_required", f"registration {rid}: a multi_tenant registration needs a tenant")
        try:
            check_issuer_url(self.issuer, allow_loopback_http=allow_loopback)
        except ValueError as exc:
            raise ConfigError("issuer_invalid", f"registration {rid}: {exc}") from None
        check_key_source(rid, self.jwks, self.jwks_uri, self.discovery, allow_loopback=allow_loopback)
        check_algorithms(rid, self.algorithms)
        if self.policy is None:
            raise ConfigError("policy_missing", f"registration {rid}: a policy is required (it may be empty)")
        if not isinstance(self.policy, IdJagPolicy):
            raise ConfigError("policy_invalid", f"registration {rid}: policy must be an IdJagPolicy")
        for name in ("multi_tenant", "trust_email", "trust_aud_sub"):
            if not isinstance(getattr(self, name), bool):
                raise ConfigError("policy_invalid", f"registration {rid}: {name} must be a boolean")
        if self.tenant is not None and not self.multi_tenant:
            raise ConfigError("policy_invalid", f"registration {rid}: tenant is only for multi_tenant registrations")
        put = object.__setattr__
        if self.aud_tenants is not None:
            put(self, "aud_tenants", str_list(self.aud_tenants, f"registration {rid}: aud_tenants"))
            if not self.aud_tenants:
                raise ConfigError("policy_invalid", f"registration {rid}: aud_tenants must not be empty (omit it)")
        integral_settings(self, ("max_lifetime",))
        if self.max_lifetime is not None and (
            isinstance(self.max_lifetime, bool) or not isinstance(self.max_lifetime, int) or self.max_lifetime <= 0
        ):
            raise ConfigError("policy_invalid", f"registration {rid}: max_lifetime must be a positive integer")
        policy = self.policy.validated()
        for claim, trusted, flag in (
            ("email", self.trust_email, "trust_email"),
            ("aud_sub", self.trust_aud_sub, "trust_aud_sub"),
        ):
            if policy.claims is not None and claim in policy.claims and not trusted:
                raise ConfigError("policy_invalid", f"registration {rid}: policy claims name {claim} without {flag}")
        put(self, "policy", policy)
        put(self, "algorithms", tuple(self.algorithms))
        put(self, "_validated_loopback", allow_loopback)
        put(self, "_validated", True)
        return self


# --------------------------------------------------------------------------- results


@dataclass(frozen=True)
class UserKey:
    """The stable key for the person: issuer + tenant + subject (never ``subject`` alone)."""

    issuer: str
    tenant: str | None
    subject: str


@dataclass(frozen=True)
class IdJagGrant:
    """An ID-JAG that passed every check.

    ``resources`` is the granted audience: restrict the access token to it (or pick a
    default when empty). ``email``/``email_verified`` and ``aud_sub`` are set only when
    the registration trusts them; map people by email only when ``email_verified``.
    """

    user: UserKey
    client_id: str
    scope: str
    resources: tuple[str, ...]
    registration: str
    claims: Mapping[str, Any]
    jti: str
    exp: float
    email: str | None = None
    email_verified: bool | None = None
    aud_sub: str | None = None

    @property
    def scopes(self) -> list[str]:
        return self.scope.split() if self.scope else []


def idjag_replay_key(grant: IdJagGrant) -> str:
    """The replay-store key of a grant: WAG's key over (iss, "tenant" or absent, tenant, jti)."""
    tenant = grant.user.tenant
    return replay_key(grant.user.issuer, TENANT_CLAIM if tenant is not None else None, tenant, grant.jti)


@dataclass
class _Pending:
    parsed: ParsedJws
    reg: IdJagRegistration
    alg: str
    kid: str | None
    source: KeySource


# --------------------------------------------------------------------------- verifier


@dataclass(frozen=True)
class IdJagVerifier:
    """Verifies ID-JAGs presented at a resource authorization server's token endpoint.

    Args:
        issuer: this authorization server's issuer identifier: the only accepted ``aud``.
        resources: resource identifiers this server governs (exact strings, non-empty).
        registrations: trusted IdPs (:class:`IdJagRegistration` or their JSON form).
        replay_store: single-use ``jti`` store (in-memory by default: one process only).
        require_resource: refuse grants without a ``resource`` claim.
        single_use: accept each ``jti`` once (default on, D-I3).
        clock_skew, max_lifetime, key_cache_ttl, key_refetch_interval: as the WAG Verifier.
        allow_loopback: **development only** (D-I7, off by default). Registration
            issuers and their ``jwks_uri`` / discovery-derived key URLs may then also
            be ``http://localhost``, ``http://127.0.0.1`` or ``http://[::1]`` (local
            test IdPs), and the default fetchers GET those over http, without a proxy.
            Any other http URL is still refused. Never enable it in production.
        fetcher / async_fetcher / clock: injectable transport and time.

    Raises:
        ConfigError: if the configuration is unsafe (see docs/design-idjag.md section 3).
    """

    issuer: str
    resources: Sequence[str]
    registrations: Iterable[IdJagRegistration | Mapping[str, Any]]
    replay_store: ReplayStore | AsyncReplayStore | None = None
    require_resource: bool = False
    single_use: bool = True
    clock_skew: int = 30
    max_lifetime: int = 300
    key_cache_ttl: int = 300
    key_refetch_interval: int = 30
    allow_loopback: bool = False
    fetcher: Fetcher = default_fetcher
    async_fetcher: AsyncFetcher = default_async_fetcher
    clock: Callable[[], float] = time.time
    _regs: tuple[IdJagRegistration, ...] = field(init=False, repr=False)
    _sources: dict[str, KeySource] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        integral_settings(self, ("clock_skew", "max_lifetime", "key_cache_ttl", "key_refetch_interval"))
        try:
            check_issuer_url(self.issuer, allow_loopback_http=True)
        except ValueError as exc:
            raise ConfigError("issuer_invalid", str(exc)) from None
        res = self.resources
        if (
            isinstance(res, (str, bytes))
            or not isinstance(res, (list, tuple))
            or not res
            or not all(isinstance(r, str) and r for r in res)
        ):
            raise ConfigError("verifier_invalid", "resources must be a non-empty list of resource identifiers")
        if not isinstance(self.single_use, bool):
            raise ConfigError("verifier_invalid", "single_use must be a boolean")
        if not isinstance(self.allow_loopback, bool):
            raise ConfigError("verifier_invalid", "allow_loopback must be a boolean")
        check_common_settings(self)
        lb = self.allow_loopback
        regs = tuple(
            r.normalized(allow_loopback=lb)
            if isinstance(r, IdJagRegistration)
            else IdJagRegistration.from_dict(r, allow_loopback=lb)
            for r in self.registrations
        )
        check_unambiguous_pins([(r.id, r.issuer, r.tenant_pin) for r in regs])
        put = object.__setattr__
        put(self, "resources", tuple(res))
        put(self, "registrations", regs)
        put(self, "_regs", regs)
        put(
            self,
            "_sources",
            {r.id: KeySource(r, self.key_cache_ttl, self.key_refetch_interval, allow_loopback=lb) for r in regs},
        )
        if lb:  # the default fetchers refuse http; swap in the loopback-only variants
            if self.fetcher is default_fetcher:
                put(self, "fetcher", loopback_fetcher)
            if self.async_fetcher is default_async_fetcher:
                put(self, "async_fetcher", loopback_async_fetcher)
        put(self, "replay_store", default_replay_store(self.replay_store))

    @classmethod
    def from_config(
        cls, verifier: Mapping[str, Any], registrations: Iterable[Mapping[str, Any]], **kwargs: Any
    ) -> IdJagVerifier:
        """Build from the JSON shape used by the test vectors (and config files)."""
        v = dict(verifier)
        known = {
            "issuer",
            "resources",
            "require_resource",
            "single_use",
            "clock_skew",
            "max_lifetime",
            "key_cache_ttl",
            "key_refetch_interval",
            "allow_loopback",
        }
        if set(v) - known:
            raise ConfigError("verifier_invalid", f"unknown verifier fields {sorted(set(v) - known)}")
        if any(x is None for x in v.values()):
            raise ConfigError("verifier_invalid", "verifier fields must not be null")
        if not isinstance(v.get("issuer"), str):
            raise ConfigError("issuer_invalid", "verifier issuer is required")
        v.setdefault("resources", None)
        return cls(registrations=list(registrations), **v, **kwargs)

    # ------------------------------------------------------------------ public API

    def check(
        self,
        assertion: str,
        *,
        client_id: str | None,
        resource: str | None = None,
        scope: str | None = None,
        actor_token: bool = False,
        dpop: bool = False,
        now: float | None = None,
    ) -> IdJagGrant:
        """Run every check except spending the ``jti`` (steps 0-18). Raises :class:`WagError`.

        ``client_id`` is the client the token endpoint authenticated (None when the
        request had no client authentication). Call :meth:`consume` once the request
        is otherwise accepted.
        """
        t = self.clock() if now is None else now
        try:
            pending = self._before_keys(assertion, client_id, actor_token, dpop)
            keys = pending.source.keys_for(pending.kid, pending.alg, t, self.fetcher)
            return self._after_keys(pending, keys, client_id, resource, scope, t)
        except JoseError as exc:
            raise _refuse(exc.reason, exc.detail) from None

    async def acheck(
        self,
        assertion: str,
        *,
        client_id: str | None,
        resource: str | None = None,
        scope: str | None = None,
        actor_token: bool = False,
        dpop: bool = False,
        now: float | None = None,
    ) -> IdJagGrant:
        """Async :meth:`check`: fetches keys without blocking."""
        t = self.clock() if now is None else now
        try:
            pending = self._before_keys(assertion, client_id, actor_token, dpop)
            keys = await pending.source.akeys_for(pending.kid, pending.alg, t, self.async_fetcher)
            return self._after_keys(pending, keys, client_id, resource, scope, t)
        except JoseError as exc:
            raise _refuse(exc.reason, exc.detail) from None

    def consume(self, grant: IdJagGrant, *, now: float | None = None) -> None:
        """Step 19: spend the grant's ``jti`` (no-op without ``single_use``).

        Re-checks the time first (``now >= exp + clock_skew`` is ``expired``), so slow
        work between :meth:`check` and this call cannot accept an expired grant.

        Raises :class:`WagError` ``expired``, ``replay`` or ``replay_unavailable``;
        TypeError if the store is async-only (use :meth:`aconsume`).
        """
        t = self.clock() if now is None else now
        self._check_unexpired(grant, t)
        if not self.single_use:
            return
        if not isinstance(self.replay_store, ReplayStore):
            raise TypeError("the replay store is async-only; use aconsume()")
        key, ttl = self._replay(grant, t)
        try:
            insert_replay(self.replay_store, key, ttl, "replay")
        except JoseError as exc:
            raise _refuse(exc.reason, exc.detail) from None

    async def aconsume(self, grant: IdJagGrant, *, now: float | None = None) -> None:
        """Async :meth:`consume`."""
        t = self.clock() if now is None else now
        self._check_unexpired(grant, t)
        if not self.single_use:
            return
        key, ttl = self._replay(grant, t)
        try:
            await ainsert_replay(self.replay_store, key, ttl, "replay")
        except JoseError as exc:
            raise _refuse(exc.reason, exc.detail) from None

    def verify(
        self,
        assertion: str,
        *,
        client_id: str | None,
        resource: str | None = None,
        scope: str | None = None,
        actor_token: bool = False,
        dpop: bool = False,
        now: float | None = None,
    ) -> IdJagGrant:
        """:meth:`check` then :meth:`consume`. Raises :class:`WagError` on refusal."""
        if self.single_use and not isinstance(self.replay_store, ReplayStore):
            raise TypeError("the replay store is async-only; use averify()")
        t = self.clock() if now is None else now
        grant = self.check(
            assertion, client_id=client_id, resource=resource, scope=scope, actor_token=actor_token, dpop=dpop, now=t
        )
        self.consume(grant, now=t)
        return grant

    async def averify(
        self,
        assertion: str,
        *,
        client_id: str | None,
        resource: str | None = None,
        scope: str | None = None,
        actor_token: bool = False,
        dpop: bool = False,
        now: float | None = None,
    ) -> IdJagGrant:
        """Async :meth:`verify`."""
        t = self.clock() if now is None else now
        grant = await self.acheck(
            assertion, client_id=client_id, resource=resource, scope=scope, actor_token=actor_token, dpop=dpop, now=t
        )
        await self.aconsume(grant, now=t)
        return grant

    # ------------------------------------------------------------------ steps

    def _check_unexpired(self, grant: IdJagGrant, now: float) -> None:
        if now >= grant.exp + self.clock_skew:
            raise _refuse("expired", "the grant has expired")

    def _replay(self, grant: IdJagGrant, now: float) -> tuple[str, int]:
        return idjag_replay_key(grant), max(1, math.ceil(grant.exp + self.clock_skew - now))

    def _before_keys(self, assertion: str, client_id: str | None, actor_token: bool, dpop: bool) -> _Pending:
        # 0 request checks, before the assertion is read (D-I1)
        if actor_token:
            raise _refuse("actor_token_unsupported", "the actor_token parameter is not supported")
        if dpop:
            raise _refuse("dpop_unsupported", "DPoP is not supported for this grant yet")
        if not isinstance(client_id, str) or not client_id:
            raise _refuse("client_auth_required", "client authentication is required for this grant")

        parsed = parse_compact(assertion)  # 1
        h, c = parsed.header, parsed.payload
        if "typ" not in h or _norm_typ(h["typ"]) != IDJAG_TYP:  # 2
            raise JoseError("typ_invalid", f"typ must be {IDJAG_TYP!r}")
        alg = h.get("alg")
        if not isinstance(alg, str) or alg not in SUPPORTED_ALGS:  # 3
            raise JoseError("alg_not_allowed", "alg is missing, none, HMAC or unsupported")
        if "crit" in h:  # 4
            raise JoseError("crit_unsupported", "crit header parameters are not supported")
        if "iss" not in c:  # 5
            raise JoseError("claim_missing", "iss is required")
        iss = c["iss"]
        if not isinstance(iss, str) or not iss:
            raise JoseError("claim_invalid", "iss must be a non-empty string")
        # 6: a single-tenant registration matches only when the tenant claim is absent
        reg = match_registration([(r, r.issuer, r.tenant_pin) for r in self._regs], iss, c, TENANT_CLAIM)
        if alg not in reg.algorithms:  # 7
            raise JoseError("alg_not_allowed", f"alg {alg} is not allowed for this issuer")
        kid = h.get("kid")
        if "kid" in h and (not isinstance(kid, str) or not kid):
            raise JoseError("key_not_found", "kid must be a non-empty string")
        return _Pending(parsed, reg, alg, kid, self._sources[reg.id])

    def _after_keys(
        self,
        p: _Pending,
        keys: list[Any],
        client_id: str | None,
        resource: str | None,
        scope: str | None,
        now: float,
    ) -> IdJagGrant:
        if not any(verify_signature(k, p.alg, p.parsed.signing_input, p.parsed.signature) for k in keys):
            raise JoseError("signature_invalid", "signature does not verify")  # 9
        c = p.parsed.payload
        reg = p.reg
        pol = reg.policy
        assert pol is not None and client_id is not None

        # 10 claim types
        sub = _req_str(c, "sub")
        aud = _req(c, "aud")
        if isinstance(aud, str):
            auds = [aud]
        elif isinstance(aud, list) and aud and all(isinstance(a, str) for a in aud):
            auds = aud
        else:
            raise JoseError("claim_invalid", "aud must be a string or a non-empty array of strings")
        grant_client = _req_str(c, "client_id")
        exp = _req_num(c, "exp")
        iat = _req_num(c, "iat")
        jti = _req_str(c, "jti")
        if exp <= iat:
            raise JoseError("claim_invalid", "exp must be later than iat")
        nbf = c.get("nbf")
        if "nbf" in c and not _is_num(nbf):
            raise JoseError("claim_invalid", "nbf must be a number")
        if "scope" in c and not isinstance(c["scope"], str):
            raise JoseError("claim_invalid", "scope must be a string")
        grant_resources = _resources_claim(c)
        for name in ("tenant", "aud_tenant", "aud_sub", "email"):
            if name in c and not isinstance(c[name], str):
                raise JoseError("claim_invalid", f"{name} must be a string")
        if "email_verified" in c and not isinstance(c["email_verified"], bool):
            raise JoseError("claim_invalid", "email_verified must be a boolean")
        for name, typ, what in (
            ("act", dict, "an object"),
            ("authorization_details", list, "an array"),
            ("sub_id", dict, "an object"),
        ):
            if name in c and not isinstance(c[name], typ):
                raise JoseError("claim_invalid", f"{name} must be {what}")

        if "cnf" in c:  # 11
            raise JoseError("cnf_unsupported", "cnf (sender-constrained grants) is not supported")
        if len(auds) != 1 or auds[0] != self.issuer:  # 12
            raise JoseError("aud_mismatch", "aud must be exactly this authorization server's issuer")
        max_life = reg.max_lifetime if reg.max_lifetime is not None else self.max_lifetime  # 13
        check_times(exp, iat, nbf, now, self.clock_skew, max_life)
        check_aud_tenant(c, reg.aud_tenants)  # 14

        if grant_client != client_id:  # 15
            raise _refuse("client_mismatch", "the grant was issued to another client")
        if pol.clients is not None and client_id not in pol.clients:  # 16
            raise _refuse("client_not_allowed", "this client is not allowed for this identity provider")
        check_subject_policy(sub, c, pol.subjects, pol.subject_prefix, pol.claims, "user")

        for r in grant_resources:  # 17
            if r not in self.resources:
                raise JoseError("resource_not_allowed", "the grant names a resource this server does not govern")
        if not grant_resources and self.require_resource:
            raise JoseError("resource_missing", "the grant has no resource claim")
        if resource:
            if resource not in (grant_resources or self.resources):
                raise _refuse("resource_mismatch", "the requested resource is not covered by the grant")
            granted_resources: tuple[str, ...] = (resource,)
        else:
            granted_resources = tuple(grant_resources)

        granted = _grant_scope(scope, c.get("scope"), pol.scopes, pol.default_scope)  # 18

        tenant = reg.tenant if reg.multi_tenant else None
        return IdJagGrant(
            user=UserKey(iss_value(c), tenant, sub),
            client_id=client_id,
            scope=granted,
            resources=granted_resources,
            registration=reg.id,
            claims=dict(c),
            jti=jti,
            exp=float(exp),
            email=c.get("email") if reg.trust_email else None,
            email_verified=bool(c.get("email_verified", False)) if reg.trust_email else None,
            aud_sub=c.get("aud_sub") if reg.trust_aud_sub else None,
        )


def iss_value(c: Mapping[str, Any]) -> str:
    return str(c["iss"])


def _resources_claim(c: Mapping[str, Any]) -> list[str]:
    if "resource" not in c:
        return []
    r = c["resource"]
    if isinstance(r, str) and r:
        return [r]
    if isinstance(r, list) and r and all(isinstance(x, str) and x for x in r) and len(set(r)) == len(r):
        return list(r)
    raise JoseError("claim_invalid", "resource must be a non-empty string or an array of unique non-empty strings")


def _grant_scope(
    request_scope: str | None, grant_scope: str | None, allowed: Sequence[str] | None, default: str | None
) -> str:
    """Step 18: as WAG step 17, with ``allowed`` None meaning no restriction."""
    req = _split(request_scope)
    asserted = _split(grant_scope)
    if req:
        # Unlike WAG: without a scope claim the IdP authorized nothing beyond default_scope.
        authorized = set(asserted or _split(default))
        if any(s not in authorized for s in req):
            raise _refuse("scope_not_allowed", "requested scope exceeds the grant's scope")
        allowed_set = None if allowed is None else set(allowed)
        if allowed_set is not None and any(s not in allowed_set for s in req):
            raise _refuse("scope_not_allowed", "a requested scope is not allowed here")
        return " ".join(req)
    if asserted:
        allowed_set = None if allowed is None else set(allowed)
        granted = [s for s in asserted if allowed_set is None or s in allowed_set]
        if not granted:
            raise _refuse("scope_not_allowed", "none of the grant's scopes is allowed here", error="access_denied")
        return " ".join(granted)
    return " ".join(_split(default))


# --------------------------------------------------------------------------- dispatch


def dispatch(assertion: str) -> Literal["wag", "idjag", "none"]:
    """Which verifier handles a jwt-bearer assertion, decided only on ``typ``.

    ``"idjag"`` for ``oauth-id-jag+jwt``; ``"wag"`` for ``oauth-wag+jwt``, ``JWT`` or
    absent (the WAG verifier then decides whether the Claude Tag profile allows the
    latter two); ``"none"`` for any other type or a malformed assertion: refuse it
    (passing it to the WAG verifier yields its ``malformed``/``typ_invalid`` error).
    """
    try:
        header = parse_compact(assertion).header
    except JoseError:
        return "none"
    if "typ" not in header:
        return "wag"
    typ = _norm_typ(header["typ"])
    if typ == IDJAG_TYP:
        return "idjag"
    if typ in (WAG_TYP, "jwt"):
        return "wag"
    return "none"


# --------------------------------------------------------------------------- signer

_NAMED_CLAIMS = frozenset(
    {
        "iss",
        "sub",
        "aud",
        "client_id",
        "iat",
        "exp",
        "nbf",
        "jti",
        "cnf",
        "scope",
        "resource",
        "tenant",
        "aud_tenant",
        "email",
    }
)


def sign_idjag(
    key: SigningKey,
    *,
    issuer: str,
    subject: str,
    audience: str | Sequence[str],
    client_id: str,
    now: int | None = None,
    ttl: int = DEFAULT_TTL,
    jti: str | None = None,
    scope: str | None = None,
    resource: str | Sequence[str] | None = None,
    tenant: str | None = None,
    aud_tenant: str | None = None,
    email: str | None = None,
    claims: Mapping[str, Any] | None = None,
) -> str:
    """Sign an ID-JAG (``typ: oauth-id-jag+jwt``), for tests and mock IdPs.

    Payload order: ``iss, sub, aud, client_id, jti, iat, exp`` then ``scope``,
    ``resource``, ``tenant``, ``aud_tenant``, ``email`` and ``claims``.

    Raises:
        SignError: ttl outside 1..3600, non-https issuer, empty subject or client_id,
            or ``claims`` overriding a named claim or containing ``cnf``.
    """
    try:
        check_issuer_url(issuer)
    except ValueError as exc:
        raise SignError(str(exc)) from None
    if not isinstance(subject, str) or not subject:
        raise SignError("subject must be a non-empty string")
    if not isinstance(client_id, str) or not client_id:
        raise SignError("client_id must be a non-empty string")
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
    if jti is not None and (not isinstance(jti, str) or not jti):
        raise SignError("jti must be a non-empty string")
    if now is not None and (isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now)):
        raise SignError("now must be a finite number")
    for name, v in (("scope", scope), ("tenant", tenant), ("aud_tenant", aud_tenant), ("email", email)):
        if v is not None and not isinstance(v, str):
            raise SignError(f"{name} must be a string")
    res: str | list[str] | None = None
    if resource is not None:
        if isinstance(resource, str):
            res = resource
        else:
            res = list(resource)
        if not res or (
            isinstance(res, list) and (not all(isinstance(r, str) and r for r in res) or len(set(res)) != len(res))
        ):
            raise SignError("resource must be a non-empty string or a list of unique non-empty strings")
    extra = dict(claims or {})
    bad = _NAMED_CLAIMS.intersection(extra)
    if bad:
        raise SignError(f"claims cannot set {sorted(bad)} (pass named claims as arguments)")
    iat = int(time.time()) if now is None else int(now)
    payload: dict[str, Any] = {
        "iss": issuer,
        "sub": subject,
        "aud": aud,
        "client_id": client_id,
        "jti": jti if jti is not None else b64u_encode(secrets.token_bytes(16)),
        "iat": iat,
        "exp": iat + ttl,
    }
    optional: dict[str, Any] = {"scope": scope, "resource": res, "tenant": tenant, "aud_tenant": aud_tenant}
    optional["email"] = email
    payload.update({k: v for k, v in optional.items() if v is not None})
    payload.update(extra)
    header: dict[str, Any] = {"typ": IDJAG_TYP, "alg": key.alg}
    if key.kid is not None:
        header["kid"] = key.kid
    try:
        return encode_compact(header, payload, key)
    except (TypeError, ValueError) as exc:
        raise SignError(f"claims are not JSON-serialisable: {exc}") from None
