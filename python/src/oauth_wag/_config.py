"""Registrations, policies and their validation (configuration errors)."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from ._errors import ConfigError
from ._jose import SUPPORTED_ALGS, parse_jwks

if TYPE_CHECKING:
    from ._verify import VerifiedGrant

CLAUDE_TAG_ISSUER = "https://identity.anthropic.com/agents"
CLAUDE_TAG_SUBJECT_PREFIX = "wimse://identity.anthropic.com/org/{org}/agent/"


def check_issuer_url(value: str, what: str = "issuer") -> None:
    """https URL with a host and no query or fragment (RFC 8414 section 2)."""
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a string")
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.netloc or parts.query or parts.fragment or "?" in value or "#" in value:
        raise ValueError(f"{what} must be an https URL without query or fragment: {value!r}")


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

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Policy:
        known = {"subjects", "subject_prefix", "claims", "scopes", "default_scope", "resources"}
        unknown = set(d) - known
        if unknown:
            raise ValueError(f"unknown policy fields {sorted(unknown)}")
        return cls(**{k: d[k] for k in known if k in d})

    def constrains_agents(self) -> bool:
        return (
            bool(self.subjects)
            or bool(self.subject_prefix)
            or bool(self.claims and any(v for v in self.claims.values()))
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
    # derived by the profile
    subject_prefix_rule: str | None = field(default=None, repr=False)
    extra_typs: tuple[str | None, ...] = field(default=(), repr=False)

    @classmethod
    def claude_tag(cls, org: str, policy: Policy, *, id: str = "claude-tag") -> Registration:
        """The Claude Tag compatibility profile for one Claude organization (``org_...``).

        Shared issuer ``https://identity.anthropic.com/agents``, ES256 only, the org
        pinned via the ``tenant`` claim, ``sub`` restricted to that org, grants of up
        to 10 minutes, and ``typ`` ``JWT`` or absent also accepted. See docs/design.md.
        """
        return cls(
            id=id, issuer=CLAUDE_TAG_ISSUER, policy=policy, profile="claude_tag", tenant=TenantPin("tenant", org)
        ).normalized()

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Registration:
        """Build from the JSON form used by the test vectors and config files."""
        d = dict(d)
        policy = d.pop("policy", None)
        tenant = d.pop("tenant", None)
        reg_id = d.pop("id")
        issuer = d.pop("issuer", CLAUDE_TAG_ISSUER if d.get("profile") == "claude_tag" else "")
        extra: dict[str, Any] = {k: (tuple(v) if k == "algorithms" else v) for k, v in d.items()}
        reg = cls(
            id=reg_id,
            issuer=issuer,
            policy=Policy.from_dict(policy) if policy is not None else None,
            tenant=TenantPin(tenant["claim"], tenant["value"]) if tenant else None,
            **extra,
        )
        return reg.normalized()

    def normalized(self) -> Registration:
        """Apply the profile; validate. Raises :class:`ConfigError`."""
        reg = self
        if reg.profile == "claude_tag":
            if reg.tenant is None or not reg.tenant.value:
                raise ConfigError("tenant_required", f"registration {reg.id}: the Claude Tag profile needs the org")
            from dataclasses import replace

            reg = replace(
                reg,
                issuer=CLAUDE_TAG_ISSUER,
                jwks=None,
                jwks_uri=None,
                discovery="openid",
                tenant=TenantPin("tenant", reg.tenant.value),
                algorithms=("ES256",),
                max_lifetime=600,
                subject_prefix_rule=CLAUDE_TAG_SUBJECT_PREFIX.format(org=reg.tenant.value),
                extra_typs=("jwt", None),
            )
        elif reg.profile is not None:
            raise ConfigError("issuer_invalid", f"registration {reg.id}: unknown profile {reg.profile!r}")
        try:
            check_issuer_url(reg.issuer)
        except ValueError as exc:
            raise ConfigError("issuer_invalid", f"registration {reg.id}: {exc}") from None
        sources = [reg.jwks is not None, reg.jwks_uri is not None, reg.discovery is not None]
        if sum(sources) != 1:
            raise ConfigError("keys_missing", f"registration {reg.id}: set exactly one of jwks, jwks_uri, discovery")
        if reg.jwks is not None:
            try:
                parse_jwks(reg.jwks)
            except ValueError as exc:
                raise ConfigError("keys_missing", f"registration {reg.id}: {exc}") from None
        if reg.jwks_uri is not None:
            try:
                check_issuer_url(reg.jwks_uri, "jwks_uri")
            except ValueError as exc:
                raise ConfigError("keys_missing", f"registration {reg.id}: {exc}") from None
        if reg.discovery not in (None, "openid", "oauth"):
            raise ConfigError("keys_missing", f"registration {reg.id}: discovery must be 'openid' or 'oauth'")
        if not reg.algorithms:
            raise ConfigError("alg_forbidden", f"registration {reg.id}: empty algorithm allow-list")
        for alg in reg.algorithms:
            if alg not in SUPPORTED_ALGS:
                raise ConfigError("alg_forbidden", f"registration {reg.id}: algorithm {alg!r} is not allowed")
        if reg.policy is None:
            raise ConfigError("policy_missing", f"registration {reg.id}: a policy is required")
        if not reg.policy.constrains_agents() and reg.subject_prefix_rule is None:
            raise ConfigError(
                "policy_issuer_only",
                f"registration {reg.id}: the policy must restrict agents (subjects, subject_prefix or claims), "
                "not only the issuer",
            )
        if reg.max_lifetime is not None and reg.max_lifetime <= 0:
            raise ConfigError("issuer_invalid", f"registration {reg.id}: max_lifetime must be positive")
        return reg


def check_unambiguous(registrations: Iterable[Registration]) -> None:
    by_issuer: dict[str, list[Registration]] = {}
    for r in registrations:
        by_issuer.setdefault(r.issuer, []).append(r)
    ids: set[str] = set()
    for r in registrations:
        if r.id in ids:
            raise ConfigError("issuer_ambiguous", f"duplicate registration id {r.id!r}")
        ids.add(r.id)
    for issuer, regs in by_issuer.items():
        if len(regs) < 2:
            continue
        for i, a in enumerate(regs):
            for b in regs[i + 1 :]:
                if (
                    a.tenant is None
                    or b.tenant is None
                    or a.tenant.claim != b.tenant.claim
                    or a.tenant.value == b.tenant.value
                ):
                    raise ConfigError(
                        "issuer_ambiguous",
                        f"registrations {a.id!r} and {b.id!r} for {issuer} could match the same grant; "
                        "pin each to a distinct tenant claim value",
                    )
