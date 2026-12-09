"""The Workload Authorization Grant verifier. Implements docs/design.md section 4."""

from __future__ import annotations

import math
import re
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, TypeVar

from ._config import Registration, TenantPin, check_issuer_url, check_unambiguous
from ._errors import ConfigError, WagError
from ._jose import SUPPORTED_ALGS, JoseError, ParsedJws, parse_compact, verify_signature
from ._keys import AsyncFetcher, Fetcher, KeySource, default_async_fetcher, default_fetcher
from .replay import AsyncReplayStore, MemoryReplayStore, ReplayStore, replay_key

WAG_TYP = "oauth-wag+jwt"
_AGENT_ID = re.compile(r"[A-Za-z0-9_-]+")
MAX_CLOCK_SKEW = 60


@dataclass(frozen=True)
class AgentKey:
    """The identity to key agent records on: never ``subject`` alone."""

    issuer: str
    tenant: str | None
    subject: str


@dataclass(frozen=True)
class VerifiedGrant:
    """A Workload Authorization Grant that passed every check."""

    agent: AgentKey
    scope: str
    claims: Mapping[str, Any]
    registration: str
    jti: str
    expires_at: float
    resource: str | None
    nickname: str | None = None

    @property
    def scopes(self) -> list[str]:
        return self.scope.split() if self.scope else []


@dataclass
class _Pending:
    parsed: ParsedJws
    reg: Registration
    alg: str
    kid: str | None
    source: KeySource


@dataclass(frozen=True)
class Verifier:
    """Verifies Workload Authorization Grants presented at a token endpoint.

    Args:
        issuer: this authorization server's issuer identifier (the accepted ``aud``).
        registrations: trusted Workload Identity Providers, each with a policy.
        replay_store: single-use ``jti`` store. Defaults to an in-memory store, which
            is only correct for a single process; use Redis for more.
        token_endpoint: if set, also accepted as ``aud``.
        clock_skew: seconds of tolerance for exp/nbf/iat (max 60).
        max_lifetime: maximum ``exp - iat`` in seconds (a registration may override).
        require_resource: refuse requests without ``resource`` (``invalid_target``).
        key_cache_ttl / key_refetch_interval: key caching (seconds).
        fetcher / async_fetcher: HTTP GET functions (for tests or custom transports).
        clock: returns the current Unix time.

    Raises:
        ConfigError: if the configuration is unsafe (see docs/design.md).
    """

    issuer: str
    registrations: Iterable[Registration]
    replay_store: ReplayStore | AsyncReplayStore | None = None
    token_endpoint: str | None = None
    clock_skew: int = 30
    max_lifetime: int = 300
    require_resource: bool = False
    key_cache_ttl: int = 300
    key_refetch_interval: int = 30
    fetcher: Fetcher = default_fetcher
    async_fetcher: AsyncFetcher = default_async_fetcher
    clock: Callable[[], float] = time.time
    _regs: tuple[Registration, ...] = field(init=False, repr=False)
    _sources: dict[str, KeySource] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        integral_settings(self, ("clock_skew", "max_lifetime", "key_cache_ttl", "key_refetch_interval"))
        try:
            check_issuer_url(self.issuer, allow_loopback_http=True)
            if self.token_endpoint is not None:
                check_issuer_url(self.token_endpoint, "token_endpoint", allow_loopback_http=True)
        except ValueError as exc:
            raise ConfigError("issuer_invalid", str(exc)) from None
        check_common_settings(self)
        regs = tuple(r.normalized() for r in self.registrations)
        check_unambiguous(regs)
        put = object.__setattr__
        put(self, "registrations", regs)
        put(self, "_regs", regs)
        put(self, "_sources", {r.id: KeySource(r, self.key_cache_ttl, self.key_refetch_interval) for r in regs})
        put(self, "replay_store", default_replay_store(self.replay_store))

    @classmethod
    def from_config(
        cls, verifier: Mapping[str, Any], registrations: Iterable[Mapping[str, Any]], **kwargs: Any
    ) -> Verifier:
        """Build from the JSON shape used by the test vectors (and config files)."""
        v = dict(verifier)
        known = {
            "issuer",
            "token_endpoint",
            "clock_skew",
            "max_lifetime",
            "require_resource",
            "key_cache_ttl",
            "key_refetch_interval",
        }
        if set(v) - known:
            raise ConfigError("verifier_invalid", f"unknown verifier fields {sorted(set(v) - known)}")
        if any(v[k] is None for k in v if k != "token_endpoint"):
            raise ConfigError("verifier_invalid", "verifier fields must not be null")
        if not isinstance(v.get("issuer"), str):
            raise ConfigError("issuer_invalid", "verifier issuer is required")
        return cls(
            issuer=v["issuer"],
            token_endpoint=v.get("token_endpoint"),
            clock_skew=v.get("clock_skew", 30),
            max_lifetime=v.get("max_lifetime", 300),
            require_resource=v.get("require_resource", False),
            key_cache_ttl=v.get("key_cache_ttl", 300),
            key_refetch_interval=v.get("key_refetch_interval", 30),
            registrations=[Registration.from_dict(r) for r in registrations],
            **kwargs,
        )

    # ------------------------------------------------------------------ public API

    def verify(
        self, assertion: str, *, resource: str | None = None, scope: str | None = None, now: float | None = None
    ) -> VerifiedGrant:
        """Verify a grant from a token request. Raises :class:`WagError` on refusal.

        Exceptions raised by a policy ``check`` callback propagate unchanged.
        Raises TypeError if the replay store is async-only (use :meth:`averify`).
        """
        if not isinstance(self.replay_store, ReplayStore):
            raise TypeError("the replay store is async-only; use averify()")
        t = self.clock() if now is None else now
        try:
            pending = self._before_keys(assertion)
            keys = pending.source.keys_for(pending.kid, pending.alg, t, self.fetcher)
            grant, rkey, ttl = self._after_keys(pending, keys, resource, scope, t)
        except JoseError as exc:
            raise WagError(exc.reason, exc.detail) from None
        try:
            insert_replay(self.replay_store, rkey, ttl, "replay")
        except JoseError as exc:
            raise WagError(exc.reason, exc.detail) from None
        return grant

    async def averify(
        self, assertion: str, *, resource: str | None = None, scope: str | None = None, now: float | None = None
    ) -> VerifiedGrant:
        """Async :meth:`verify`: fetches keys and uses the replay store without blocking."""
        t = self.clock() if now is None else now
        try:
            pending = self._before_keys(assertion)
            keys = await pending.source.akeys_for(pending.kid, pending.alg, t, self.async_fetcher)
            grant, rkey, ttl = self._after_keys(pending, keys, resource, scope, t)
        except JoseError as exc:
            raise WagError(exc.reason, exc.detail) from None
        try:
            await ainsert_replay(self.replay_store, rkey, ttl, "replay")
        except JoseError as exc:
            raise WagError(exc.reason, exc.detail) from None
        return grant

    # ------------------------------------------------------------------ steps 1-7

    def _before_keys(self, assertion: str) -> _Pending:
        parsed = parse_compact(assertion)  # 1 malformed
        h, c = parsed.header, parsed.payload

        typ = _norm_typ(h["typ"]) if "typ" in h else None  # 2 typ
        typ_ok_default = typ == WAG_TYP
        alg = h.get("alg")
        # "jwt" or absent is decided after matching (only the Claude Tag profile allows it).
        if not typ_ok_default and typ not in ("jwt", None):
            raise JoseError("typ_invalid", f"typ must be {WAG_TYP!r}")

        if not isinstance(alg, str) or alg not in SUPPORTED_ALGS:  # 3 alg
            raise JoseError("alg_not_allowed", "alg is missing, none, HMAC or unsupported")
        if "crit" in h:  # 4 crit
            raise JoseError("crit_unsupported", "crit header parameters are not supported")

        if "iss" not in c:  # 5 iss
            raise JoseError("claim_missing", "iss is required")
        iss = c["iss"]
        if not isinstance(iss, str) or not iss:
            raise JoseError("claim_invalid", "iss must be a non-empty string")

        reg = self._match(iss, c)  # 6 registration
        if not typ_ok_default and typ not in reg.extra_typs:  # 6b
            raise JoseError("typ_invalid", f"typ must be {WAG_TYP!r}")
        if alg not in reg.algorithms:  # 7
            raise JoseError("alg_not_allowed", f"alg {alg} is not allowed for this issuer")

        kid = h.get("kid")
        if "kid" in h and (not isinstance(kid, str) or not kid):
            raise JoseError("key_not_found", "kid must be a non-empty string")
        return _Pending(parsed, reg, alg, kid, self._sources[reg.id])

    def _match(self, iss: str, claims: Mapping[str, Any]) -> Registration:
        return match_registration([(r, r.issuer, r.tenant) for r in self._regs], iss, claims)

    # ------------------------------------------------------------------ steps 8-17

    def _after_keys(
        self, p: _Pending, keys: list[Any], resource: str | None, scope: str | None, now: float
    ) -> tuple[VerifiedGrant, str, int]:
        if not any(verify_signature(k, p.alg, p.parsed.signing_input, p.parsed.signature) for k in keys):
            raise JoseError("signature_invalid", "signature does not verify")  # 9
        c = p.parsed.payload
        reg = p.reg

        # 10 required claims
        sub = _req_str(c, "sub")
        aud = _req(c, "aud")
        if isinstance(aud, str):
            auds = [aud]
        elif isinstance(aud, list) and aud and all(isinstance(a, str) for a in aud):
            auds = aud
        else:
            raise JoseError("claim_invalid", "aud must be a string or a non-empty array of strings")
        exp = _req_num(c, "exp")
        iat = _req_num(c, "iat")
        jti = _req_str(c, "jti")
        if exp <= iat:
            raise JoseError("claim_invalid", "exp must be later than iat")
        nbf = None
        if "nbf" in c:
            nbf = c["nbf"]
            if not _is_num(nbf):
                raise JoseError("claim_invalid", "nbf must be a number")
        if "scope" in c and not isinstance(c["scope"], str):
            raise JoseError("claim_invalid", "scope must be a string")
        if "nickname" in c and not isinstance(c["nickname"], str):
            raise JoseError("claim_invalid", "nickname must be a string")

        if "cnf" in c:  # 11
            raise JoseError("cnf_unsupported", "cnf (proof of possession) is not supported")

        accepted = {self.issuer} | ({self.token_endpoint} if self.token_endpoint else set())  # 12
        if len(auds) != 1 or auds[0] not in accepted:
            raise JoseError("aud_mismatch", "aud must be exactly this authorization server's issuer")

        s = self.clock_skew  # 13
        max_life = reg.max_lifetime if reg.max_lifetime is not None else self.max_lifetime
        check_times(exp, iat, nbf, now, s, max_life)

        check_aud_tenant(c, reg.aud_tenants)  # 14

        pol = reg.policy  # 15
        assert pol is not None
        tenant = reg.tenant.value if reg.tenant else None
        if reg.subject_prefix_rule is not None and not (
            sub.startswith(reg.subject_prefix_rule) and _AGENT_ID.fullmatch(sub[len(reg.subject_prefix_rule) :])
        ):
            raise JoseError("agent_not_allowed", "sub does not belong to the pinned organization")
        check_subject_policy(sub, c, pol.subjects, pol.subject_prefix, pol.claims, "agent")

        if resource is None or resource == "":  # 16
            if self.require_resource:
                raise JoseError("resource_missing", "the resource parameter is required")
            resource = None
        elif pol.resources is not None and resource not in pol.resources:
            raise JoseError("resource_not_allowed", "this resource is not allowed")

        granted = _grant_scope(scope, c.get("scope"), pol.scopes, pol.default_scope)  # 17

        nickname = c.get("nickname") if isinstance(c.get("nickname"), str) else None
        grant = VerifiedGrant(
            agent=AgentKey(iss_of(c), tenant, sub),
            scope=granted,
            claims=dict(c),
            registration=reg.id,
            jti=jti,
            expires_at=float(exp),
            resource=resource,
            nickname=nickname,
        )
        if pol.check is not None and not pol.check(grant):
            raise JoseError("agent_not_allowed", "this agent is not allowed")
        ttl = max(1, math.ceil(exp + s - now))
        claim = reg.tenant.claim if reg.tenant else None
        return grant, replay_key(reg.issuer, claim, tenant, jti), ttl


# ---------------------------------------------------------------------- helpers
# Shared with the ID-JAG verifier (oauth_wag.idjag) and CIMD client authentication.

_R = TypeVar("_R")


def integral_settings(obj: Any, names: Iterable[str]) -> None:
    """Turn integral floats (30.0 is the JSON number 30) into ints on a frozen settings object."""
    for name in names:
        v = getattr(obj, name)
        if isinstance(v, float) and v.is_integer() and abs(v) < 9e15:
            object.__setattr__(obj, name, int(v))


def check_common_settings(obj: Any) -> None:
    """clock_skew, require_resource, max_lifetime, key_cache_ttl, key_refetch_interval (verifier_invalid)."""
    if (
        isinstance(obj.clock_skew, bool)
        or not isinstance(obj.clock_skew, int)
        or not 0 <= obj.clock_skew <= MAX_CLOCK_SKEW
    ):
        raise ConfigError("verifier_invalid", f"clock_skew must be between 0 and {MAX_CLOCK_SKEW}")
    if not isinstance(obj.require_resource, bool):
        raise ConfigError("verifier_invalid", "require_resource must be a boolean")
    if isinstance(obj.max_lifetime, bool) or not isinstance(obj.max_lifetime, int) or obj.max_lifetime <= 0:
        raise ConfigError("verifier_invalid", "max_lifetime must be positive")
    for name in ("key_cache_ttl", "key_refetch_interval"):
        v = getattr(obj, name)
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            raise ConfigError("verifier_invalid", f"{name} must be an integer of at least 1")


def default_replay_store(store: Any) -> ReplayStore | AsyncReplayStore:
    """The given store, checked, or a fresh in-memory one."""
    if store is None:
        return MemoryReplayStore()
    if not isinstance(store, (ReplayStore, AsyncReplayStore)):
        raise ConfigError("verifier_invalid", "replay_store has neither insert_if_absent nor ainsert_if_absent")
    return store


def insert_replay(store: Any, key: str, ttl: int, seen_reason: str) -> None:
    """Spend a single-use key. Raises JoseError(seen_reason) if seen, replay_unavailable on store errors."""
    try:
        if isinstance(store, ReplayStore):
            inserted = store.insert_if_absent(key, ttl)
        else:
            raise TypeError("replay store has no synchronous insert_if_absent; use the async API")
    except Exception as exc:
        raise JoseError("replay_unavailable", f"replay store failed ({type(exc).__name__})") from None
    if not inserted:
        raise JoseError(seen_reason, "this jti was already used")


async def ainsert_replay(store: Any, key: str, ttl: int, seen_reason: str) -> None:
    """Async :func:`insert_replay` (falls back to a synchronous store)."""
    try:
        if isinstance(store, AsyncReplayStore):
            inserted = await store.ainsert_if_absent(key, ttl)
        elif isinstance(store, ReplayStore):
            inserted = store.insert_if_absent(key, ttl)
        else:
            raise TypeError("invalid replay store")
    except Exception as exc:
        raise JoseError("replay_unavailable", f"replay store failed ({type(exc).__name__})") from None
    if not inserted:
        raise JoseError(seen_reason, "this jti was already used")


def match_registration(
    entries: Sequence[tuple[_R, str, TenantPin | None]],
    iss: str,
    claims: Mapping[str, Any],
    unpinned_absent: str | None = None,
) -> _R:
    """Design step 6 over ``(registration, issuer, tenant pin)`` entries.

    With ``unpinned_absent`` (ID-JAG: ``"tenant"``), an unpinned registration
    matches only when that claim is absent.
    """
    same = [(r, pin) for r, issuer, pin in entries if issuer == iss]
    if not same:
        raise JoseError("issuer_unknown", "the issuer is not registered at this authorization server")
    hits = []
    for r, pin in same:
        if pin is None:
            if unpinned_absent is None or unpinned_absent not in claims:
                hits.append(r)
        else:
            v = claims.get(pin.claim)
            if isinstance(v, str) and v == pin.value:
                hits.append(r)
    if not hits:
        raise JoseError("tenant_unknown", "the issuer is registered, but not for this tenant")
    if len(hits) > 1:
        raise JoseError("issuer_ambiguous", "the grant matches more than one registration")
    return hits[0]


def check_times(exp: float, iat: float, nbf: Any, now: float, skew: int, max_life: int) -> None:
    """Design step 13: expired, not_yet_valid, lifetime_exceeded."""
    if now >= exp + skew:
        raise JoseError("expired", "the grant has expired")
    if (nbf is not None and nbf > now + skew) or iat > now + skew:
        raise JoseError("not_yet_valid", "the grant is not valid yet (nbf/iat in the future)")
    if exp - iat > max_life:
        raise JoseError("lifetime_exceeded", f"exp - iat exceeds {max_life} seconds")


def check_aud_tenant(c: Mapping[str, Any], aud_tenants: Sequence[str] | None) -> None:
    """Design step 14."""
    aud_tenant = c.get("aud_tenant")
    if aud_tenants:
        if not isinstance(aud_tenant, str) or aud_tenant not in aud_tenants:
            raise JoseError("aud_tenant_invalid", "aud_tenant is missing or not configured for this registration")
    elif "aud_tenant" in c:
        raise JoseError("aud_tenant_invalid", "aud_tenant is present but this registration configures none")


def check_subject_policy(
    sub: str,
    c: Mapping[str, Any],
    subjects: Sequence[str] | None,
    prefix: str | None,
    claims: Mapping[str, Sequence[Any]] | None,
    who: str,
) -> None:
    """Policy ``subjects``, ``subject_prefix`` and ``claims`` (agent_not_allowed)."""
    if subjects is not None and sub not in subjects:
        raise JoseError("agent_not_allowed", f"this {who} is not allowed")
    if prefix is not None and not sub.startswith(prefix):
        raise JoseError("agent_not_allowed", f"this {who} is not allowed")
    for name, allowed in (claims or {}).items():
        if not _claim_matches(c.get(name), allowed, name in c):
            raise JoseError("agent_not_allowed", f"claim {name} does not match the policy")


def iss_of(c: Mapping[str, Any]) -> str:
    return str(c["iss"])


def _norm_typ(value: Any) -> str | None:
    if not isinstance(value, str):
        return "\x00invalid"
    v = value.lower()
    if v.startswith("application/"):
        v = v[len("application/") :]
    return v


def _is_num(v: Any) -> bool:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    try:
        return math.isfinite(float(v))
    except OverflowError:
        return False


def _req(c: Mapping[str, Any], name: str) -> Any:
    if name not in c:
        raise JoseError("claim_missing", f"{name} is required")
    return c[name]


def _req_str(c: Mapping[str, Any], name: str) -> str:
    v = _req(c, name)
    if not isinstance(v, str) or not v:
        raise JoseError("claim_invalid", f"{name} must be a non-empty string")
    return v


def _req_num(c: Mapping[str, Any], name: str) -> float:
    v = _req(c, name)
    if not _is_num(v):
        raise JoseError("claim_invalid", f"{name} must be a number")
    return float(v)


def _claim_matches(value: Any, allowed: Iterable[str], present: bool) -> bool:
    """A string claim equal to an allowed value, or an array containing one. Nothing else matches."""
    if not present:
        return False
    allowed_set = set(allowed)
    if isinstance(value, str):
        return value in allowed_set
    if isinstance(value, list):
        return any(isinstance(v, str) and v in allowed_set for v in value)
    return False


def _split(scope: str | None) -> list[str]:
    """Space-separated scope tokens, first occurrence kept, in linear time."""
    if not scope:
        return []
    return list(dict.fromkeys(s for s in scope.split(" ") if s))


def _grant_scope(request_scope: str | None, grant_scope: str | None, allowed: Any, default: str | None) -> str:
    req = _split(request_scope)
    asserted = _split(grant_scope)
    if req and asserted:
        asserted_set = set(asserted)
        extra = [s for s in req if s not in asserted_set]
        if extra:
            raise JoseError("scope_not_allowed", "requested scope exceeds the grant's scope")
    allowed_set = set(allowed or ())
    if req:
        if any(s not in allowed_set for s in req):
            raise JoseError("scope_not_allowed", "a requested scope is not allowed for this agent")
        return " ".join(req)
    if asserted:
        # The grant's own scope claim: the AS may grant the allowed subset (draft 5.1).
        granted = [s for s in asserted if s in allowed_set]
        if not granted:
            raise JoseError("scope_not_allowed", "none of the grant's scopes is allowed for this agent")
        return " ".join(granted)
    return " ".join(_split(default))
