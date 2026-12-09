"""Registrations, policies and their validation (configuration errors)."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from ._errors import ConfigError
from ._jose import SUPPORTED_ALGS, parse_jwks

if TYPE_CHECKING:
    from ._verify import VerifiedGrant

CLAUDE_TAG_ISSUER = "https://identity.anthropic.com/agents"
CLAUDE_TAG_JWKS_URI = "https://identity.anthropic.com/agents/jwks.json"
CLAUDE_TAG_SUBJECT_PREFIX = "wimse://identity.anthropic.com/org/{org}/agent/"
#: Claims that must never drive an authorization decision (draft section 10).
UNAUTHORIZING_CLAIMS = frozenset({"nickname"})


_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_HOST = rf"(?:{_LABEL}(?:\.{_LABEL})*|\[[0-9A-Fa-f:.]+\])"
_PORT = r"(?::(?P<port>[0-9]{1,5}))?"
_PCHAR = r"(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})"
_PATH = rf"(?:/{_PCHAR}*)*"
_QUERY = rf"(?:\?(?:{_PCHAR}|[/?])*)?"
#: docs/design.md section 3 "URL grammar": identical in every oauth-wag language.
_HTTPS_URL = re.compile(rf"https://{_HOST}{_PORT}{_PATH}")
_HTTPS_URL_Q = re.compile(rf"https://{_HOST}{_PORT}{_PATH}{_QUERY}")
_LOOPBACK_URL = re.compile(rf"http://(?:localhost|127\.0\.0\.1|\[::1\]){_PORT}{_PATH}")


def check_issuer_url(
    value: Any, what: str = "issuer", *, allow_loopback_http: bool = False, allow_query: bool = False
) -> None:
    """Check ``value`` against the URL grammar of docs/design.md section 3.

    A literal lower-case ``https://``, a DNS name or bracketed IPv6 host, an optional
    port up to 65535, an RFC 3986 path, no userinfo, no fragment, and a query only if
    ``allow_query``. ``allow_loopback_http`` also admits ``http://localhost``,
    ``http://127.0.0.1`` and ``http://[::1]`` (an authorization server in development,
    never a Workload Identity Provider).
    """
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a string")
    m = (_HTTPS_URL_Q if allow_query else _HTTPS_URL).fullmatch(value)
    if m is None and allow_loopback_http:
        m = _LOOPBACK_URL.fullmatch(value)
    if m is None or (m.group("port") is not None and int(m.group("port")) > 65535):
        raise ValueError(f"{what} must be an https URL without userinfo, query or fragment: {value[:80]!r}")


def str_list(value: Any, what: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple, set, frozenset)):
        raise ConfigError("policy_invalid", f"{what} must be a list of strings")
    if not all(isinstance(v, str) for v in value):
        raise ConfigError("policy_invalid", f"{what} must contain only strings")
    return tuple(value)


@dataclass(frozen=True)
class TenantPin:
    """Pins a registration to one partition of a shared issuer: ``claim`` must equal ``value``."""

    claim: str
    value: str


@dataclass(frozen=True)
class Policy:
    """Which agents of a registration get which scopes and resources.

    All constraints that are set must hold. A policy must constrain more than the
    issuer: set ``subjects``, a non-empty ``subject_prefix`` or non-empty ``claims``
    (the Claude Tag profile supplies its own subject rule).

    Args:
        subjects: exact, case-sensitive allow-list of ``sub`` values.
        subject_prefix: ``sub`` must start with this.
        claims: ``{claim: allowed values}``; an array claim matches if any element is allowed.
        scopes: scopes that may be granted (none if omitted).
        default_scope: granted when neither the request nor the grant names a scope.
        resources: if set, a requested ``resource`` must be one of these.
        check: optional extra callback ``(grant) -> bool`` run after the declarative rules.
    """

    subjects: Sequence[str] | None = None
    subject_prefix: str | None = None
    claims: Mapping[str, Sequence[Any]] | None = None
    scopes: Sequence[str] | None = None
    default_scope: str | None = None
    resources: Sequence[str] | None = None
    check: Callable[[VerifiedGrant], bool] | None = None

    def validated(self) -> Policy:
        """A copy with lists normalised to tuples. Raises ConfigError("policy_invalid")."""
        out: dict[str, Any] = {}
        for name in ("subjects", "scopes", "resources"):
            v = getattr(self, name)
            out[name] = None if v is None else str_list(v, f"policy {name}")
        if out["subjects"] is not None and not out["subjects"]:
            raise ConfigError("policy_invalid", "policy subjects must not be empty (omit it instead)")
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
                if k in UNAUTHORIZING_CLAIMS:
                    raise ConfigError("policy_invalid", f"policy cannot authorize on {k!r}")
                claims[k] = str_list(v, f"policy claims[{k!r}]")
        out["claims"] = claims
        if self.default_scope:
            allowed = set(out["scopes"] or ())
            if any(sc not in allowed for sc in self.default_scope.split(" ") if sc):
                raise ConfigError("policy_invalid", "policy default_scope must be within scopes")
        if self.check is not None and not callable(self.check):
            raise ConfigError("policy_invalid", "policy check must be callable")
        return Policy(check=self.check, **out)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Policy:
        known = {"subjects", "subject_prefix", "claims", "scopes", "default_scope", "resources"}
        if not isinstance(d, Mapping):
            raise ConfigError("policy_invalid", "policy must be an object")
        unknown = set(d) - known
        if unknown:
            raise ConfigError("policy_invalid", f"unknown policy fields {sorted(unknown)}")
        if any(v is None for v in d.values()):
            raise ConfigError("policy_invalid", "policy fields must not be null")
        return cls(**{k: d[k] for k in known if k in d})

    def constrains_agents(self, tenant_claim: str | None = None) -> bool:
        """True if the policy narrows the agents beyond the issuer (and tenant pin)."""
        ignore = {"iss", "aud", tenant_claim}
        return (
            bool(self.subjects)
            or bool(self.subject_prefix)
            or bool(self.claims and any(v for k, v in self.claims.items() if k not in ignore))
        )


@dataclass(frozen=True)
class Registration:
    """A trusted Workload Identity Provider (or one partition of a shared issuer).

    Exactly one key source: ``jwks`` (inline JWK Set), ``jwks_uri``, or
    ``discovery`` (``"openid"`` or ``"oauth"``). Keys are never taken from the grant.
    """

    id: str
    issuer: str
    policy: Policy | None
    jwks: Mapping[str, Any] | None = None
    jwks_uri: str | None = None
    discovery: Literal["openid", "oauth"] | None = None
    tenant: TenantPin | None = None
    aud_tenants: Sequence[str] | None = None
    algorithms: Sequence[str] = ("ES256",)
    max_lifetime: int | None = None
    profile: Literal["claude_tag"] | None = None
    # derived from the profile only
    subject_prefix_rule: str | None = field(default=None, init=False, repr=False)
    extra_typs: tuple[str | None, ...] = field(default=(), init=False, repr=False)
    _validated: bool = field(default=False, init=False, repr=False, compare=False)

    @classmethod
    def claude_tag(cls, org: str, policy: Policy, *, id: str = "claude-tag") -> Registration:
        """The Claude Tag compatibility profile for one Claude organization (``org_...``).

        Shared issuer ``https://identity.anthropic.com/agents``, ES256 only, the org
        pinned via the ``tenant`` claim, ``sub`` restricted to that org, grants of up
        to 10 minutes, and ``typ`` ``JWT`` or absent also accepted. See docs/design.md.
        """
        return cls(id=id, issuer="", policy=policy, profile="claude_tag", tenant=TenantPin("tenant", org)).normalized()

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Registration:
        """Build from the JSON form used by the test vectors and config files."""
        if not isinstance(d, Mapping):
            raise ConfigError("policy_invalid", "registration must be an object")
        d = dict(d)
        allowed = {
            "id",
            "issuer",
            "policy",
            "jwks",
            "jwks_uri",
            "discovery",
            "tenant",
            "aud_tenants",
            "algorithms",
            "max_lifetime",
            "profile",
        }
        unknown = set(d) - allowed
        if unknown:
            raise ConfigError("policy_invalid", f"unknown registration fields {sorted(unknown)}")
        if any(v is None for k, v in d.items() if k != "policy"):
            raise ConfigError("policy_invalid", "registration fields must not be null")
        policy = d.pop("policy", None)
        tenant = d.pop("tenant", None)
        if not isinstance(d.get("id"), str) or not d.get("id"):
            raise ConfigError("policy_invalid", "registration id must be a non-empty string")
        reg_id = d.pop("id")
        issuer = d.pop("issuer", CLAUDE_TAG_ISSUER if d.get("profile") == "claude_tag" else "")
        extra: dict[str, Any] = {
            k: (tuple(v) if k in ("algorithms", "aud_tenants") and isinstance(v, list) else v) for k, v in d.items()
        }
        if tenant is not None and not isinstance(tenant, Mapping):
            raise ConfigError("policy_invalid", "tenant must be an object {claim, value}")
        pin = None
        if tenant is not None:
            pin = TenantPin(tenant.get("claim"), tenant.get("value"))  # type: ignore[arg-type]  # checked in normalized()
        reg = cls(
            id=reg_id,
            issuer=issuer,
            policy=Policy.from_dict(policy) if policy is not None else None,
            tenant=pin,
            **extra,
        )
        return reg.normalized()

    def normalized(self) -> Registration:
        """Apply the profile and validate, in the documented order. Raises :class:`ConfigError`."""
        if self._validated:
            return self
        reg = self
        rid = reg.id
        if reg.profile == "claude_tag":
            if reg.tenant is None or not isinstance(reg.tenant.value, str) or not reg.tenant.value:
                raise ConfigError("tenant_required", f"registration {rid}: the Claude Tag profile needs the org")
            if (
                reg.issuer not in ("", CLAUDE_TAG_ISSUER)
                or reg.jwks is not None
                or reg.jwks_uri is not None
                or reg.discovery is not None
                or tuple(reg.algorithms) != ("ES256",)
                or reg.max_lifetime is not None
                or reg.tenant.claim != "tenant"
            ):
                raise ConfigError(
                    "policy_invalid",
                    f"registration {rid}: the Claude Tag profile sets the issuer, "
                    "keys, algorithms, lifetime and tenant claim itself",
                )
            from dataclasses import replace

            org = reg.tenant.value
            reg = replace(reg, issuer=CLAUDE_TAG_ISSUER, jwks_uri=CLAUDE_TAG_JWKS_URI, max_lifetime=600)
            object.__setattr__(reg, "subject_prefix_rule", CLAUDE_TAG_SUBJECT_PREFIX.format(org=org))
            object.__setattr__(reg, "extra_typs", ("jwt", None))
        elif reg.profile is not None:
            raise ConfigError("policy_invalid", f"registration {rid}: unknown profile {reg.profile!r}")
        # issuer_invalid
        try:
            check_issuer_url(reg.issuer)
        except ValueError as exc:
            raise ConfigError("issuer_invalid", f"registration {rid}: {exc}") from None
        check_key_source(rid, reg.jwks, reg.jwks_uri, reg.discovery)  # keys_missing
        check_algorithms(rid, reg.algorithms)  # alg_forbidden
        # policy_missing
        if reg.policy is None:
            raise ConfigError("policy_missing", f"registration {rid}: a policy is required")
        # policy_invalid
        if not isinstance(reg.policy, Policy):
            raise ConfigError("policy_invalid", f"registration {rid}: policy must be a Policy")
        if reg.tenant is not None and (
            not isinstance(reg.tenant.claim, str)
            or not reg.tenant.claim
            or not isinstance(reg.tenant.value, str)
            or not reg.tenant.value
        ):
            raise ConfigError("policy_invalid", f"registration {rid}: a tenant pin needs a claim and a non-empty value")
        if reg.aud_tenants is not None:
            object.__setattr__(reg, "aud_tenants", str_list(reg.aud_tenants, f"registration {rid}: aud_tenants"))
            if not reg.aud_tenants:
                raise ConfigError("policy_invalid", f"registration {rid}: aud_tenants must not be empty (omit it)")
        if isinstance(reg.max_lifetime, float) and reg.max_lifetime.is_integer() and abs(reg.max_lifetime) < 9e15:
            object.__setattr__(reg, "max_lifetime", int(reg.max_lifetime))
        if reg.max_lifetime is not None and (
            isinstance(reg.max_lifetime, bool) or not isinstance(reg.max_lifetime, int) or reg.max_lifetime <= 0
        ):
            raise ConfigError("policy_invalid", f"registration {rid}: max_lifetime must be a positive integer")
        object.__setattr__(reg, "policy", reg.policy.validated())
        object.__setattr__(reg, "algorithms", tuple(reg.algorithms))
        # policy_issuer_only
        assert reg.policy is not None
        tenant_claim = reg.tenant.claim if reg.tenant else None
        if not reg.policy.constrains_agents(tenant_claim) and reg.subject_prefix_rule is None:
            raise ConfigError(
                "policy_issuer_only",
                f"registration {rid}: the policy must restrict agents (subjects, subject_prefix or claims), "
                "not only the issuer",
            )
        object.__setattr__(reg, "_validated", True)
        return reg


def check_key_source(rid: str, jwks: Any, jwks_uri: Any, discovery: Any, *, allow_loopback: bool = False) -> None:
    """Exactly one usable key source (``keys_missing``). Shared by WAG and ID-JAG registrations.

    ``allow_loopback`` (ID-JAG development option only) also admits an http loopback ``jwks_uri``.
    """
    sources = [jwks is not None, jwks_uri is not None, discovery is not None]
    if sum(sources) != 1:
        raise ConfigError("keys_missing", f"registration {rid}: set exactly one of jwks, jwks_uri, discovery")
    if jwks is not None:
        try:
            usable = parse_jwks(jwks)
        except ValueError as exc:
            raise ConfigError("keys_missing", f"registration {rid}: {exc}") from None
        if not usable:
            raise ConfigError("keys_missing", f"registration {rid}: the JWK Set has no usable key")
    if jwks_uri is not None:
        try:
            check_issuer_url(jwks_uri, "jwks_uri", allow_query=True, allow_loopback_http=allow_loopback)
        except ValueError as exc:
            raise ConfigError("keys_missing", f"registration {rid}: {exc}") from None
    if discovery not in (None, "openid", "oauth"):
        raise ConfigError("keys_missing", f"registration {rid}: discovery must be 'openid' or 'oauth'")


def check_algorithms(rid: str, algorithms: Any) -> None:
    """A non-empty list of supported algorithms (``alg_forbidden``)."""
    if isinstance(algorithms, (str, bytes)) or not algorithms:
        raise ConfigError("alg_forbidden", f"registration {rid}: algorithms must be a non-empty list")
    for alg in algorithms:
        if alg not in SUPPORTED_ALGS:
            raise ConfigError("alg_forbidden", f"registration {rid}: algorithm {alg!r} is not allowed")


def check_unambiguous(registrations: Iterable[Registration]) -> None:
    check_unambiguous_pins([(r.id, r.issuer, r.tenant) for r in registrations])


def check_unambiguous_pins(entries: Sequence[tuple[str, str, TenantPin | None]]) -> None:
    """``issuer_ambiguous``: duplicate ids, or two ``(id, issuer, pin)`` entries one grant could match."""
    by_issuer: dict[str, list[tuple[str, TenantPin | None]]] = {}
    ids: set[str] = set()
    for rid, issuer, pin in entries:
        if rid in ids:
            raise ConfigError("issuer_ambiguous", f"duplicate registration id {rid!r}")
        ids.add(rid)
        by_issuer.setdefault(issuer, []).append((rid, pin))
    for issuer, regs in by_issuer.items():
        for i, (a_id, a) in enumerate(regs):
            for b_id, b in regs[i + 1 :]:
                if a is None or b is None or a.claim != b.claim or a.value == b.value:
                    raise ConfigError(
                        "issuer_ambiguous",
                        f"registrations {a_id!r} and {b_id!r} for {issuer} could match the same grant; "
                        "pin each to a distinct tenant claim value",
                    )
