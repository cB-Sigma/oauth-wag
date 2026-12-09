"""Client ID Metadata Documents (CIMD): URL client_ids and their ``private_key_jwt`` keys.

Implements docs/design-cimd.md (draft-ietf-oauth-client-id-metadata-document-03).
A client whose ``client_id`` is an https URL publishes its metadata there; the
authorization server fetches it (with an SSRF guard), validates it, caches it and
authenticates the client with the document's keys::

    from oauth_wag.cimd import CimdSettings, ClientAuthenticator, Resolver

    settings = CimdSettings(issuer="https://as.example.com", token_endpoint="https://as.example.com/token")
    resolver = Resolver(settings)
    clients = ClientAuthenticator(settings)
    metadata = resolver.resolve(form["client_id"])
    client_id = clients.authenticate(form, metadata)   # then hand it to an ID-JAG verifier

Failures are :class:`~oauth_wag.WagError` with the reason table
:data:`~oauth_wag.CIMD_REASONS` (``invalid_client``; ``client_metadata_unavailable``
is HTTP 503).
"""

from __future__ import annotations

import asyncio
import http.client
import io
import ipaddress
import math
import re
import socket
import ssl
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

from ._config import _HOST, _PATH, _PCHAR, check_issuer_url
from ._errors import CIMD_REASONS, ConfigError, WagError
from ._jose import PRIVATE_MEMBERS, SUPPORTED_ALGS, JoseError, parse_compact, parse_json_object, verify_signature
from ._keys import MAX_DOCUMENT_BYTES, AsyncFetcher, Fetcher, HttpResponse, KeySource, run_with_deadline
from ._verify import MAX_CLOCK_SKEW, _is_num, _norm_typ, ainsert_replay, default_replay_store, insert_replay
from .replay import AsyncReplayStore, ReplayStore, netstring_digest

__all__ = [
    "CLIENT_ASSERTION_TYPE",
    "CimdSettings",
    "ClientAuthenticator",
    "ClientMetadata",
    "FetchRefused",
    "Resolver",
    "SafeFetcher",
    "aauthenticate_client",
    "authenticate_client",
    "cache_ttl",
    "check_client_id",
    "client_assertion_replay_key",
    "is_special_use",
    "matches_redirect_uri",
    "validate_document",
]

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
AUTH_METHODS = ("private_key_jwt", "none")
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
_ASSERTION_TYPS = ("client-authentication+jwt", "jwt")


def _refuse(reason: str, detail: str) -> WagError:
    status = 503 if reason == "client_metadata_unavailable" else None
    return WagError(reason, detail, reasons=CIMD_REASONS, status=status)


# --------------------------------------------------------------------------- settings


@dataclass(frozen=True)
class CimdSettings:
    """How this authorization server accepts CIMD clients (design-cimd.md section 2).

    Raises :class:`~oauth_wag.ConfigError` (``issuer_invalid`` for ``issuer`` and
    ``token_endpoint``, ``verifier_invalid`` otherwise) when constructed.
    """

    issuer: str
    token_endpoint: str | None = None
    trusted_identifiers: Sequence[str] = ()
    allowed_hosts: Sequence[str] | None = None
    allow_query: bool = False
    auth_methods: Sequence[str] = AUTH_METHODS
    grant_types: Sequence[str] = ("authorization_code", "refresh_token", JWT_BEARER)
    response_types: Sequence[str] = ("code",)
    max_document_bytes: int = 5120
    fetch_timeout: float = 5.0
    min_cache_ttl: int = 300
    max_cache_ttl: int = 86400
    min_fetch_interval: float = 10
    clock_skew: int = 30
    max_assertion_lifetime: int = 300
    allow_loopback: bool = False

    def __post_init__(self) -> None:
        put = object.__setattr__
        for name in ("max_document_bytes", "min_cache_ttl", "max_cache_ttl", "clock_skew", "max_assertion_lifetime"):
            v = getattr(self, name)
            if isinstance(v, float) and v.is_integer() and abs(v) < 9e15:
                put(self, name, int(v))
        try:
            check_issuer_url(self.issuer, allow_loopback_http=True)
            if self.token_endpoint is not None:
                check_issuer_url(self.token_endpoint, "token_endpoint", allow_loopback_http=True)
        except ValueError as exc:
            raise ConfigError("issuer_invalid", str(exc)) from None

        def strings(name: str, *, empty_ok: bool) -> tuple[str, ...]:
            v = getattr(self, name)
            if isinstance(v, (str, bytes)) or not isinstance(v, (list, tuple)):
                raise ConfigError("verifier_invalid", f"{name} must be a list of strings")
            if not all(isinstance(x, str) and x for x in v) or (not empty_ok and not v):
                raise ConfigError(
                    "verifier_invalid", f"{name} must be a {'' if empty_ok else 'non-empty '}list of strings"
                )
            return tuple(v)

        put(self, "trusted_identifiers", strings("trusted_identifiers", empty_ok=True))
        if self.allowed_hosts is not None:
            hosts = strings("allowed_hosts", empty_ok=False)
            host_re = re.compile(rf"(?:\*\.)?{_HOST}")
            if not all(host_re.fullmatch(h) for h in hosts):
                raise ConfigError("verifier_invalid", "allowed_hosts entries must be host names or *.domain")
            put(self, "allowed_hosts", tuple(h.lower() for h in hosts))
        methods = strings("auth_methods", empty_ok=False)
        bad = [m for m in methods if m not in AUTH_METHODS]
        if bad:
            raise ConfigError(
                "verifier_invalid", f"auth_methods may only list private_key_jwt and none, not {bad[0]!r}"
            )
        if len(set(methods)) != len(methods):
            raise ConfigError("verifier_invalid", "auth_methods has duplicates")
        put(self, "auth_methods", methods)
        put(self, "grant_types", strings("grant_types", empty_ok=False))
        put(self, "response_types", strings("response_types", empty_ok=False))
        for name in ("allow_query", "allow_loopback"):
            if not isinstance(getattr(self, name), bool):
                raise ConfigError("verifier_invalid", f"{name} must be a boolean")
        for name in ("max_document_bytes", "min_cache_ttl", "max_cache_ttl", "max_assertion_lifetime"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise ConfigError("verifier_invalid", f"{name} must be an integer of at least 1")
        mfi = self.min_fetch_interval
        if isinstance(mfi, bool) or not isinstance(mfi, (int, float)) or not (0 <= mfi <= 86400):
            raise ConfigError("verifier_invalid", "min_fetch_interval must be a number of seconds in [0, 86400]")
        if self.min_cache_ttl > self.max_cache_ttl:
            raise ConfigError("verifier_invalid", "min_cache_ttl must not exceed max_cache_ttl")
        skew = self.clock_skew
        if isinstance(skew, bool) or not isinstance(skew, int) or not 0 <= skew <= MAX_CLOCK_SKEW:
            raise ConfigError("verifier_invalid", f"clock_skew must be between 0 and {MAX_CLOCK_SKEW}")
        t = self.fetch_timeout
        if isinstance(t, bool) or not isinstance(t, (int, float)) or not (0 < t <= 60):
            raise ConfigError("verifier_invalid", "fetch_timeout must be a number of seconds in (0, 60]")

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> CimdSettings:
        """Build from the JSON shape of ``default_settings`` in spec/vectors/cimd.json.

        Unknown or ``null`` members are ``verifier_invalid`` (a ``null``
        ``token_endpoint`` or ``allowed_hosts`` means unset).
        """
        if not isinstance(d, Mapping):
            raise ConfigError("verifier_invalid", "settings must be an object")
        known = {f for f in cls.__dataclass_fields__}
        if set(d) - known:
            raise ConfigError("verifier_invalid", f"unknown settings {sorted(set(d) - known)}")
        nullable = {"token_endpoint", "allowed_hosts"}
        if any(v is None for k, v in d.items() if k not in nullable):
            raise ConfigError("verifier_invalid", "settings must not be null")
        if not isinstance(d.get("issuer"), str):
            raise ConfigError("issuer_invalid", "issuer is required")
        return cls(**{k: v for k, v in d.items() if v is not None})


# --------------------------------------------------------------------------- client_id URLs and addresses

_V4 = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
]
_V6 = [
    "::/96",  # unspecified, loopback and the deprecated IPv4-compatible ::a.b.c.d
    "::ffff:0:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
    "5f00::/16",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
]
_SPECIAL_V4 = tuple(ipaddress.IPv4Network(n) for n in _V4)
_SPECIAL_V6 = tuple(ipaddress.IPv6Network(n) for n in _V6)


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped  # ::ffff:0:0/96 is checked as the embedded IPv4 address
    return ip


def is_special_use(ip: str) -> bool:
    """True if ``ip`` is in an RFC 6890 special-use range (design-cimd.md section 4).

    IPv4-mapped IPv6 addresses are checked as the embedded IPv4 address. Raises
    ValueError if ``ip`` is not an IP address.
    """
    addr = _ip(ip)
    if addr is None:
        raise ValueError(f"not an IP address: {ip[:64]!r}")
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in n for n in _SPECIAL_V4)
    return any(addr in n for n in _SPECIAL_V6)


def _is_loopback_name(host: str) -> bool:
    return host == "localhost" or host.endswith(".localhost")


def _is_loopback(host: str) -> bool:
    """localhost names and loopback IP literals (host without brackets, lower case)."""
    if _is_loopback_name(host):
        return True
    addr = _ip(host)
    return addr is not None and addr.is_loopback


def _host_refused(host: str, allow_loopback: bool) -> bool:
    """Section 3 step 5: localhost names and special-use IP literals (loopback only with allow_loopback)."""
    host = host.lower()
    if allow_loopback and _is_loopback(host):
        return False
    if _is_loopback_name(host):
        return True
    return _ip(host) is not None and is_special_use(host)


_CLIENT_ID = re.compile(
    rf"(?P<scheme>https?)://(?P<host>{_HOST})(?::(?P<port>[0-9]{{1,5}}))?(?P<path>{_PATH})"
    rf"(?P<query>\?(?:{_PCHAR}|[/?])*)?"
)
_DOT_SEGMENTS = (".", "..")


def _host_of(m: re.Match[str]) -> str:
    host = m.group("host").lower()
    return host[1:-1] if host.startswith("[") else host


def check_client_id(url: str, settings: CimdSettings) -> None:
    """Is ``url`` a Client Identifier URL this server will fetch? (design-cimd.md section 3)

    Checked on the exact string, never normalised. Raises :class:`~oauth_wag.WagError`
    ``client_id_invalid``, ``client_host_not_allowed`` or ``client_id_confusable``.
    """
    invalid = "client_id_invalid"
    if not isinstance(url, str):
        raise _refuse(invalid, "client_id must be a string")
    if not url.startswith("https://") and not (settings.allow_loopback and url.startswith("http://")):
        raise _refuse(invalid, "client_id must be an https URL")
    m = _CLIENT_ID.fullmatch(url.split("#", 1)[0])
    if m is None or (m.group("port") is not None and int(m.group("port")) > 65535):
        raise _refuse(invalid, "client_id is not a valid URL (userinfo, host or port)")
    host = _host_of(m)
    if m.group("scheme") == "http" and not _is_loopback(host):
        raise _refuse(invalid, "http is only allowed for loopback hosts in development")
    path = m.group("path")
    if path in ("", "/"):
        raise _refuse(invalid, "client_id must have a path other than /")
    if any(seg.lower().replace("%2e", ".") in _DOT_SEGMENTS for seg in path.split("/")):
        raise _refuse(invalid, "client_id must not contain dot segments")
    if "#" in url:
        raise _refuse(invalid, "client_id must not have a fragment")
    if m.group("query") is not None and not settings.allow_query:
        raise _refuse(invalid, "client_id must not have a query")
    if _host_refused(host, settings.allow_loopback):
        raise _refuse(invalid, "client_id host is localhost or a special-use address")
    if settings.allowed_hosts is not None and not any(_host_allowed(host, p) for p in settings.allowed_hosts):
        raise _refuse("client_host_not_allowed", "this client_id host is not allowed here")
    if url in (settings.issuer, settings.token_endpoint) or url in settings.trusted_identifiers:
        raise _refuse("client_id_confusable", "client_id equals an identifier this server trusts")


def _host_allowed(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return host == pattern


# --------------------------------------------------------------------------- documents


@dataclass(frozen=True)
class ClientMetadata:
    """A validated Client ID Metadata Document (design-cimd.md section 6).

    ``auth_method`` is the method selected for this client (``private_key_jwt`` or
    ``none``); ``grant_types``/``response_types`` are the intersections with this
    server's. ``document`` is the raw parsed document.
    """

    client_id: str
    auth_method: Literal["private_key_jwt", "none"]
    grant_types: tuple[str, ...] = ("authorization_code",)
    response_types: tuple[str, ...] = ("code",)
    redirect_uris: tuple[str, ...] = ()
    jwks: Mapping[str, Any] | None = None
    jwks_uri: str | None = None
    client_name: str | None = None
    client_uri: str | None = None
    logo_uri: str | None = None
    document: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> ClientMetadata:
        """From ``{client_id, auth_method, jwks | jwks_uri, ...}`` (the client_assertion vectors' shape)."""
        known = set(cls.__dataclass_fields__)
        args: dict[str, Any] = {k: (tuple(v) if isinstance(v, list) else v) for k, v in d.items() if k in known}
        return cls(**args)


_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):")
_HTTPS_REDIRECT = re.compile(r"https://[^/?#]+(?:[/?].*)?", re.IGNORECASE | re.DOTALL)
_HTTP_LOOPBACK_REDIRECT = re.compile(
    r"http://(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?(?:[/?].*)?", re.IGNORECASE | re.DOTALL
)


def _redirect_uri_ok(uri: str) -> bool:
    """Section 6 step 8: https; http on localhost/127.0.0.1/[::1]; or a private-use scheme with a dot."""
    m = _SCHEME.match(uri)
    if m is None or "#" in uri or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in uri):
        return False
    scheme = m.group(1).lower()
    if scheme == "https":
        return _HTTPS_REDIRECT.fullmatch(uri) is not None
    if scheme == "http":
        return _HTTP_LOOPBACK_REDIRECT.fullmatch(uri) is not None
    return "." in scheme  # RFC 8252 section 7.1 private-use (reverse domain) scheme


def _str_array(doc: Mapping[str, Any], name: str) -> list[str] | None:
    if name not in doc:
        return None
    v = doc[name]
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise _refuse("client_metadata_invalid", f"{name} must be an array of strings")
    return v


def validate_document(client_id: str, body: bytes | str, settings: CimdSettings) -> ClientMetadata:
    """Parse and validate a fetched document for ``client_id`` (design-cimd.md section 6).

    Raises :class:`~oauth_wag.WagError`: ``client_metadata_invalid``,
    ``client_id_mismatch``, ``client_auth_method_unsupported`` or
    ``client_grant_types_unsupported``.
    """
    invalid = "client_metadata_invalid"
    raw = body.encode("utf-8", "surrogatepass") if isinstance(body, str) else bytes(body)
    if len(raw) > settings.max_document_bytes:  # 1
        raise _refuse(invalid, f"the document is larger than {settings.max_document_bytes} bytes")
    try:
        doc = parse_json_object(raw, "client metadata document")
    except JoseError:
        raise _refuse(invalid, "the document is not a UTF-8 I-JSON object") from None

    if doc.get("client_id") != client_id or not isinstance(doc.get("client_id"), str):  # 2
        raise _refuse("client_id_mismatch", "the document's client_id is not the URL it was fetched from")

    for name in ("client_secret", "client_secret_expires_at"):  # 3
        if name in doc:
            raise _refuse(invalid, f"{name} is not allowed in a client metadata document")

    jwks, jwks_uri = doc.get("jwks"), doc.get("jwks_uri")  # 4
    if "jwks" in doc and "jwks_uri" in doc:
        raise _refuse(invalid, "jwks and jwks_uri are mutually exclusive")
    if "jwks" in doc:
        if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
            raise _refuse(invalid, "jwks must be a JWK Set object")
        for k in jwks["keys"]:
            if not isinstance(k, dict):
                raise _refuse(invalid, "jwks keys must be objects")
            if any(m in k for m in PRIVATE_MEMBERS):
                raise _refuse(invalid, "jwks contains private key material")
    if "jwks_uri" in doc:
        try:
            check_issuer_url(jwks_uri, "jwks_uri", allow_query=True, allow_loopback_http=settings.allow_loopback)
        except ValueError:
            raise _refuse(invalid, "jwks_uri must be an https URL") from None
        host = (urlsplit(str(jwks_uri)).hostname or "").lower()
        if _host_refused(host, settings.allow_loopback):
            raise _refuse(invalid, "jwks_uri host is localhost or a special-use address")
        if settings.allowed_hosts is not None and not any(_host_allowed(host, p) for p in settings.allowed_hosts):
            raise _refuse(invalid, "jwks_uri host is not allowed here")

    methods = _str_array(doc, "token_endpoint_auth_methods_supported")  # 5
    single = doc.get("token_endpoint_auth_method")
    if "token_endpoint_auth_method" in doc and not isinstance(single, str):
        raise _refuse(invalid, "token_endpoint_auth_method must be a string")
    if any(m.startswith("client_secret") for m in [*(methods or []), *([single] if single else [])]):
        raise _refuse(invalid, "shared-secret authentication methods are not allowed")
    if methods is not None and single is not None and single not in methods:
        raise _refuse(invalid, "token_endpoint_auth_method is not in token_endpoint_auth_methods_supported")

    declared = methods if methods is not None else [single] if single is not None else ["none"]  # 6
    selected = next((m for m in settings.auth_methods if m in declared), None)
    if selected is None:
        raise _refuse("client_auth_method_unsupported", "no client authentication method in common")
    if selected == "private_key_jwt" and jwks is None and jwks_uri is None:  # 7
        raise _refuse(invalid, "private_key_jwt needs jwks or jwks_uri")

    redirect_uris = _str_array(doc, "redirect_uris")  # 8
    grants = _str_array(doc, "grant_types")
    responses = _str_array(doc, "response_types")
    for uri in redirect_uris or []:
        if not _redirect_uri_ok(uri):
            raise _refuse(
                invalid,
                "redirect_uris must be https, http on a loopback host, or a private-use scheme, without fragments",
            )

    grants_ok = [g for g in (grants if grants is not None else ["authorization_code"]) if g in settings.grant_types]
    responses_ok = [r for r in (responses if responses is not None else ["code"]) if r in settings.response_types]
    if not grants_ok or not responses_ok:  # 9
        raise _refuse("client_grant_types_unsupported", "no grant type or response type in common")

    def opt_str(name: str) -> str | None:
        v = doc.get(name)
        return v if isinstance(v, str) else None

    return ClientMetadata(
        client_id=client_id,
        auth_method=selected,  # type: ignore[arg-type]  # one of AUTH_METHODS
        grant_types=tuple(dict.fromkeys(grants_ok)),
        response_types=tuple(dict.fromkeys(responses_ok)),
        redirect_uris=tuple(redirect_uris or ()),
        jwks=jwks,
        jwks_uri=jwks_uri,
        client_name=opt_str("client_name"),
        client_uri=opt_str("client_uri"),
        logo_uri=opt_str("logo_uri"),
        document=doc,
    )


_LOOPBACK_REDIRECT = re.compile(r"http://(127\.0\.0\.1|\[::1\])(?::[0-9]+)?([/?].*)?", re.DOTALL)


def _without_loopback_port(uri: str) -> str | None:
    m = _LOOPBACK_REDIRECT.fullmatch(uri)
    return None if m is None else f"http://{m.group(1)}{m.group(2) or ''}"


def matches_redirect_uri(redirect_uris: ClientMetadata | Sequence[str], uri: str) -> bool:
    """Simple string comparison, except that ``http`` loopback IP redirect URIs ignore the port.

    ``redirect_uris`` is a :class:`ClientMetadata` or its list of registered URIs.
    """
    registered = redirect_uris.redirect_uris if isinstance(redirect_uris, ClientMetadata) else redirect_uris
    if uri in registered:
        return True
    loose = _without_loopback_port(uri)
    return loose is not None and any(_without_loopback_port(r) == loose for r in registered)


_DIRECTIVE = re.compile(r'\s*([A-Za-z0-9!#$%&\'*+.^_`|~-]+)\s*(?:=\s*("[^"]*"|[^,\s]*))?\s*')


def cache_ttl(headers: Mapping[str, str], settings: CimdSettings) -> int:
    """Seconds a valid document may be cached (design-cimd.md section 7).

    ``no-store``, ``no-cache``, ``private``, ``max-age=0`` or no ``Cache-Control``:
    ``min_cache_ttl``; ``max-age=N``: N clamped to the bounds. ``Expires`` is ignored.
    """
    values = [v for k, v in headers.items() if k.lower() == "cache-control"]
    lo, hi = settings.min_cache_ttl, settings.max_cache_ttl
    max_age: int | None = None
    for directive in ",".join(values).split(","):
        m = _DIRECTIVE.fullmatch(directive)
        if m is None:
            continue
        name = m.group(1).lower()
        if name in ("no-store", "no-cache", "private"):
            return lo
        if name == "max-age" and max_age is None:
            value = (m.group(2) or "").strip('"')
            if value.isascii() and value.isdigit():
                max_age = int(value)
    if not max_age:
        return lo
    return max(lo, min(hi, max_age))


# --------------------------------------------------------------------------- client authentication


def client_assertion_replay_key(client_id: str, jti: str) -> str:
    """``"oauth-wag:client-assertion:" + hex(SHA-256(n(client_id) + n(jti)))``; same in every language."""
    return "oauth-wag:client-assertion:" + netstring_digest(client_id, jti)


def _one(form: Mapping[str, Any], name: str) -> str | None:
    v = form.get(name)
    if v is None:
        return None
    if isinstance(v, (list, tuple)):
        if len(v) != 1:
            raise _refuse("client_assertion_invalid", f"parameter {name} must appear once")
        v = v[0]
    if not isinstance(v, str):
        raise _refuse("client_assertion_invalid", f"parameter {name} must be a string")
    return v


@dataclass(frozen=True)
class _ClientKeys:
    issuer: str
    jwks: Mapping[str, Any] | None
    jwks_uri: str | None
    discovery: None = None


class ClientAuthenticator:
    """Authenticates CIMD clients (design-cimd.md section 8). Keys from ``jwks_uri`` are cached.

    Args:
        settings: this server's CIMD settings.
        fetcher / async_fetcher: GET functions for ``jwks_uri`` (default: :class:`SafeFetcher`).
        replay_store: single-use store for assertion ``jti`` values (in-memory by default).
        clock: returns the current Unix time.
        key_cache_ttl / key_refetch_interval: ``jwks_uri`` caching, as WAG key sources.
        max_clients: how many clients' ``jwks_uri`` key sets are cached.
    """

    def __init__(
        self,
        settings: CimdSettings,
        *,
        fetcher: Fetcher | None = None,
        async_fetcher: AsyncFetcher | None = None,
        replay_store: ReplayStore | AsyncReplayStore | None = None,
        clock: Callable[[], float] = time.time,
        key_cache_ttl: int = 300,
        key_refetch_interval: int = 30,
        max_clients: int = 10000,
    ) -> None:
        self.settings = settings
        self.fetcher, self.async_fetcher = _fetchers(
            fetcher,
            async_fetcher,
            SafeFetcher(
                max_bytes=MAX_DOCUMENT_BYTES, timeout=settings.fetch_timeout, allow_loopback=settings.allow_loopback
            ),
        )
        self.replay_store = default_replay_store(replay_store)
        self.clock = clock
        self._ttl, self._interval, self._max = key_cache_ttl, key_refetch_interval, max_clients
        self._sources: OrderedDict[tuple[str, str], KeySource] = OrderedDict()
        self._lock = threading.Lock()

    def authenticate(self, form: Mapping[str, Any], metadata: ClientMetadata, *, now: float | None = None) -> str:
        """Authenticate a token request's client; returns the authenticated ``client_id``.

        ``form`` holds the decoded form parameters (``client_id``, ``client_assertion_type``,
        ``client_assertion``, ``client_secret``) and ``authorization`` (true when an
        Authorization header was sent). Raises :class:`~oauth_wag.WagError`.
        """
        t = self.clock() if now is None else now
        pending = self._before_keys(form, metadata)
        if pending is None:
            return metadata.client_id
        parsed, alg, kid, source = pending
        try:
            keys = source.keys_for(kid, alg, t, self.fetcher)
        except JoseError as exc:
            raise self._key_error(exc) from None
        key, ttl = self._after_keys(form, metadata, parsed, alg, keys, t)
        try:
            insert_replay(self.replay_store, key, ttl, "client_assertion_replay")
        except JoseError as exc:
            raise _refuse(exc.reason, exc.detail) from None
        return metadata.client_id

    async def aauthenticate(
        self, form: Mapping[str, Any], metadata: ClientMetadata, *, now: float | None = None
    ) -> str:
        """Async :meth:`authenticate`."""
        t = self.clock() if now is None else now
        pending = self._before_keys(form, metadata)
        if pending is None:
            return metadata.client_id
        parsed, alg, kid, source = pending
        try:
            keys = await source.akeys_for(kid, alg, t, self.async_fetcher)
        except JoseError as exc:
            raise self._key_error(exc) from None
        key, ttl = self._after_keys(form, metadata, parsed, alg, keys, t)
        try:
            await ainsert_replay(self.replay_store, key, ttl, "client_assertion_replay")
        except JoseError as exc:
            raise _refuse(exc.reason, exc.detail) from None
        return metadata.client_id

    # ------------------------------------------------------------------ steps

    @staticmethod
    def _key_error(exc: JoseError) -> WagError:
        if exc.reason == "keys_unavailable":
            return _refuse("keys_unavailable", exc.detail)
        return _refuse("client_assertion_invalid", exc.detail)

    def _source(self, metadata: ClientMetadata) -> KeySource:
        if metadata.jwks_uri is None:
            return KeySource(_ClientKeys(metadata.client_id, metadata.jwks or {"keys": []}, None), 1, 1)
        k = (metadata.client_id, metadata.jwks_uri)
        with self._lock:
            src = self._sources.get(k)
            if src is None:
                src = KeySource(_ClientKeys(metadata.client_id, None, metadata.jwks_uri), self._ttl, self._interval)
                self._sources[k] = src
                while len(self._sources) > self._max:
                    self._sources.popitem(last=False)
            else:
                self._sources.move_to_end(k)
            return src

    def _before_keys(self, form: Mapping[str, Any], metadata: ClientMetadata) -> Any:
        param_client = _one(form, "client_id")
        assertion_type = _one(form, "client_assertion_type")
        assertion = _one(form, "client_assertion")
        secret = _one(form, "client_secret")
        authorization = bool(form.get("authorization"))
        if metadata.auth_method == "none":
            if assertion is not None or assertion_type is not None or secret is not None or authorization:
                raise _refuse("client_auth_unexpected", "this public client must not send client authentication")
            if param_client is not None and param_client != metadata.client_id:
                raise _refuse("client_id_mismatch", "client_id is not the document's")
            return None
        if metadata.auth_method != "private_key_jwt":
            raise _refuse("client_auth_method_unsupported", "unsupported client authentication method")

        invalid = "client_assertion_invalid"
        if assertion_type != CLIENT_ASSERTION_TYPE or not assertion:  # 1
            raise _refuse(invalid, "a jwt-bearer client_assertion is required")
        if secret is not None or authorization:
            raise _refuse(invalid, "use exactly one client authentication method")
        try:
            parsed = parse_compact(assertion)  # 2
        except JoseError as exc:
            raise _refuse(invalid, exc.detail) from None
        h = parsed.header
        if "typ" in h and _norm_typ(h["typ"]) not in _ASSERTION_TYPS:  # 3
            raise _refuse(invalid, "typ must be client-authentication+jwt or JWT")
        alg = h.get("alg")
        if not isinstance(alg, str) or alg not in SUPPORTED_ALGS or "crit" in h:  # 4
            raise _refuse(invalid, "alg is not allowed, or crit is present")
        kid = h.get("kid")
        if "kid" in h and (not isinstance(kid, str) or not kid):
            raise _refuse(invalid, "kid must be a non-empty string")
        return parsed, alg, kid, self._source(metadata)  # 5: keys

    def _after_keys(
        self,
        form: Mapping[str, Any],
        metadata: ClientMetadata,
        parsed: Any,
        alg: str,
        keys: list[Any],
        now: float,
    ) -> tuple[str, int]:
        invalid = "client_assertion_invalid"
        if not any(verify_signature(k, alg, parsed.signing_input, parsed.signature) for k in keys):
            raise _refuse(invalid, "the client assertion signature does not verify")
        c = parsed.payload
        cid = metadata.client_id
        if c.get("iss") != cid or c.get("sub") != cid:  # 6
            raise _refuse(invalid, "iss and sub must both be the client_id")
        param_client = _one(form, "client_id")
        if param_client is not None and param_client != cid:
            raise _refuse(invalid, "the client_id parameter does not match the assertion")
        aud = c.get("aud")  # 7
        accepted = {self.settings.issuer} | ({self.settings.token_endpoint} if self.settings.token_endpoint else set())
        if not isinstance(aud, str) or aud not in accepted:  # arrays refused (rfc7523bis)
            raise _refuse(invalid, "aud must be a single string naming this authorization server")
        exp, iat, nbf = c.get("exp"), c.get("iat"), c.get("nbf")  # 8
        if not _is_num(exp) or ("iat" in c and not _is_num(iat)) or ("nbf" in c and not _is_num(nbf)):
            raise _refuse(invalid, "exp is required; exp, iat and nbf must be numbers")
        s, life = self.settings.clock_skew, self.settings.max_assertion_lifetime
        if now >= exp + s:
            raise _refuse(invalid, "the client assertion has expired")
        if (nbf is not None and nbf > now + s) or (iat is not None and iat > now + s):
            raise _refuse(invalid, "the client assertion is not valid yet")
        if iat is not None and (exp <= iat or exp - iat > life):
            raise _refuse(invalid, f"the client assertion lifetime exceeds {life} seconds")
        if iat is None and exp - now > life + s:
            raise _refuse(invalid, f"exp is more than {life} seconds in the future")
        jti = c.get("jti")  # 9
        if not isinstance(jti, str) or not jti:
            raise _refuse(invalid, "jti must be a non-empty string")
        return client_assertion_replay_key(cid, jti), max(1, math.ceil(exp + s - now))


def authenticate_client(
    form: Mapping[str, Any],
    metadata: ClientMetadata,
    settings: CimdSettings,
    *,
    fetcher: Fetcher | None = None,
    replay_store: ReplayStore | AsyncReplayStore | None = None,
    now: float | None = None,
) -> str:
    """One-off :meth:`ClientAuthenticator.authenticate` (no ``jwks_uri`` caching across calls).

    Pass a shared ``replay_store``: without one, assertions are not single use across calls.
    """
    return ClientAuthenticator(settings, fetcher=fetcher, replay_store=replay_store).authenticate(
        form, metadata, now=now
    )


async def aauthenticate_client(
    form: Mapping[str, Any],
    metadata: ClientMetadata,
    settings: CimdSettings,
    *,
    async_fetcher: AsyncFetcher | None = None,
    replay_store: ReplayStore | AsyncReplayStore | None = None,
    now: float | None = None,
) -> str:
    """Async :func:`authenticate_client`."""
    auth = ClientAuthenticator(settings, async_fetcher=async_fetcher, replay_store=replay_store)
    return await auth.aauthenticate(form, metadata, now=now)


# --------------------------------------------------------------------------- fetching


class FetchRefused(Exception):
    """The fetch was refused for a terminal reason (special-use address, scheme, size)."""


Resolve = Callable[[str, int], Sequence[str]]


def system_resolve(host: str, port: int) -> list[str]:
    """Every address ``host`` resolves to (A and AAAA), via the system resolver."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


class _Abortable:
    """The sockets of one fetch, so the waiting side can close them when the deadline passes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._socks: list[socket.socket] = []
        self.aborted = False

    def add(self, sock: socket.socket) -> None:
        with self._lock:
            self._socks.append(sock)
            if self.aborted:
                _shutdown(sock)
        if self.aborted:
            raise TimeoutError("fetch deadline exceeded")

    def abort(self) -> None:
        """Shut down every socket: a blocked recv/send/handshake in the worker returns at once."""
        with self._lock:
            self.aborted = True
            for sock in self._socks:
                _shutdown(sock)

    def close(self) -> None:
        with self._lock:
            for sock in self._socks:
                try:
                    sock.close()
                except OSError:
                    pass
            self._socks.clear()


def _shutdown(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass  # not connected, or already closed


class _DeadlineReader(io.RawIOBase):
    """Reads from ``sock`` with the socket timeout set to the time left before every read.

    The timeout of a plain socket restarts on every recv, so a server dripping one
    byte at a time could hold a fetch open forever; this makes the deadline real.
    """

    def __init__(self, sock: socket.socket, remaining: Callable[[], float]) -> None:
        self._sock = sock
        self._remaining = remaining

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        self._sock.settimeout(self._remaining())
        return self._sock.recv_into(buffer)


class _DeadlineSocket:
    """What http.client sees as its socket: sends and reads bounded by the fetch deadline."""

    def __init__(self, sock: socket.socket, remaining: Callable[[], float]) -> None:
        self._sock = sock
        self._remaining = remaining

    def sendall(self, data: bytes) -> None:
        self._sock.settimeout(self._remaining())
        self._sock.sendall(data)

    def makefile(self, mode: str = "rb", *args: Any, **kwargs: Any) -> io.BufferedReader:
        return io.BufferedReader(_DeadlineReader(self._sock, self._remaining))

    def close(self) -> None:
        pass  # closed by the fetch's _Abortable

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class SafeFetcher:
    """GET with the SSRF guard of design-cimd.md sections 4 and 5.

    Resolves the host once, refuses the fetch if **any** address is special-use
    (loopback only with ``allow_loopback``, and a ``localhost`` name must then resolve
    only to loopback addresses), then connects only to a checked address (pinned: no
    second resolution), keeping TLS SNI and certificate verification against the host
    name. Sends ``Accept: application/json``, no cookies or credentials, follows no
    redirects (the 3xx status is returned) and reads at most ``max_bytes``.

    ``timeout`` is a hard deadline for the whole exchange: every socket operation is
    bounded by the time left, and when the deadline passes the waiting side shuts the
    socket down, whatever stage the worker thread is in, so it ends promptly. (Only
    a blocked system DNS lookup cannot be interrupted; the caller still gets its
    TimeoutError on time.)

    Raises :class:`FetchRefused` for terminal refusals (including malformed HTTP) and
    OSError/TimeoutError for network failures. ``resolve`` and ``ssl_context`` are
    injectable for tests.
    """

    def __init__(
        self,
        *,
        max_bytes: int = 5120,
        timeout: float = 5.0,
        allow_loopback: bool = False,
        resolve: Resolve = system_resolve,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.max_bytes = max_bytes
        self.timeout = timeout
        self.allow_loopback = allow_loopback
        self.resolve = resolve
        self.ssl_context = ssl_context or ssl.create_default_context()

    def __call__(self, url: str) -> HttpResponse:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host or parts.username is not None or parts.password is not None or parts.fragment:
            raise FetchRefused("not a fetchable URL")
        if parts.scheme != "https" and not (parts.scheme == "http" and self.allow_loopback and _is_loopback(host)):
            raise FetchRefused("only https URLs are fetched")
        if _is_loopback_name(host) and not self.allow_loopback:
            raise FetchRefused("localhost is never fetched")
        try:
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            raise FetchRefused("invalid port") from None
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        deadline = time.monotonic() + self.timeout
        socks = _Abortable()
        return run_with_deadline(
            lambda: self._fetch(parts.scheme, host, port, target, deadline, socks),
            self.timeout,
            "metadata fetch",
            on_timeout=socks.abort,
        )

    async def fetch_async(self, url: str) -> HttpResponse:
        """Runs the blocking fetch in a worker thread."""
        return await asyncio.to_thread(self, url)

    def _addresses(self, host: str, port: int) -> list[str]:
        literal = _ip(host)
        addrs = [host] if literal is not None else list(self.resolve(host, port))
        if not addrs:
            raise OSError(f"{host} did not resolve")
        loopback_name = _is_loopback_name(host)
        for a in addrs:
            ip = _ip(a.split("%", 1)[0])
            if ip is None:
                raise FetchRefused("the resolver returned something that is not an IP address")
            if loopback_name and not ip.is_loopback:
                raise FetchRefused("a localhost name must resolve only to loopback addresses")
            if is_special_use(str(ip)) and not (self.allow_loopback and ip.is_loopback):
                raise FetchRefused("the host resolves to a special-use address")
        return addrs

    def _fetch(
        self, scheme: str, host: str, port: int, target: str, deadline: float, socks: _Abortable
    ) -> HttpResponse:
        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0 or socks.aborted:
                raise TimeoutError("fetch deadline exceeded")
            return left

        try:
            return self._exchange(scheme, host, port, target, remaining, socks)
        except http.client.HTTPException as exc:
            if isinstance(exc, ConnectionError):  # RemoteDisconnected: a connection error
                raise
            raise FetchRefused(f"malformed HTTP response ({type(exc).__name__})") from None
        finally:
            socks.close()

    def _exchange(
        self,
        scheme: str,
        host: str,
        port: int,
        target: str,
        remaining: Callable[[], float],
        socks: _Abortable,
    ) -> HttpResponse:
        addrs = self._addresses(host, port)
        sock: socket.socket | None = None
        last: Exception | None = None
        for a in addrs:  # connect only to checked addresses
            try:
                sock = socket.create_connection((a, port), timeout=remaining())
                break
            except OSError as exc:
                last = exc
        if sock is None:
            raise last or OSError("could not connect")
        socks.add(sock)
        if scheme == "https":
            sock = self.ssl_context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
            socks.add(sock)  # the TLS socket now owns the descriptor
            sock.settimeout(remaining())
            sock.do_handshake()  # a dripping handshake is cut off by socks.abort()
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, context=self.ssl_context)
        else:
            conn = http.client.HTTPConnection(host, port)
        conn.sock = _DeadlineSocket(sock, remaining)  # pinned: http.client never resolves or connects itself
        conn.request("GET", target, headers={"Accept": "application/json", "User-Agent": "oauth-wag"})
        resp = conn.getresponse()
        headers: dict[str, str] = {}
        for k, v in resp.getheaders():
            k = k.lower()
            headers[k] = f"{headers[k]}, {v}" if k in headers else v
        if resp.status != 200:
            return HttpResponse(resp.status, b"", headers)
        length = resp.getheader("content-length")
        if length is not None and length.isdigit() and int(length) > self.max_bytes:
            raise FetchRefused(f"the document is larger than {self.max_bytes} bytes")
        chunks: list[bytes] = []
        size = 0
        while True:
            chunk = resp.read(min(65536, self.max_bytes + 1 - size))
            if not chunk:
                break
            size += len(chunk)
            if size > self.max_bytes:
                raise FetchRefused(f"the document is larger than {self.max_bytes} bytes")
            chunks.append(chunk)
        return HttpResponse(resp.status, b"".join(chunks), headers)


def _fetchers(
    fetcher: Fetcher | None, async_fetcher: AsyncFetcher | None, default: SafeFetcher
) -> tuple[Fetcher, AsyncFetcher]:
    """A given sync fetcher also serves async calls (in a thread) unless an async one is given."""
    sync = fetcher or default
    if async_fetcher is not None:
        return sync, async_fetcher
    if fetcher is None:
        return sync, default.fetch_async

    async def in_thread(url: str) -> HttpResponse:
        return await asyncio.to_thread(sync, url)

    return sync, in_thread


# --------------------------------------------------------------------------- resolver


@dataclass
class _Entry:
    metadata: ClientMetadata
    fetched_at: float
    fresh_until: float


@dataclass
class _Failure:
    """The last failed fetch of a client_id: no new fetch until ``at + min_fetch_interval``."""

    at: float
    reason: str
    detail: str
    transient: bool


def _set_done(fut: asyncio.Future[None]) -> None:
    if not fut.done():
        fut.set_result(None)


class _Flight:
    """One in-progress fetch of a client_id, shared by every concurrent resolution (sync or async)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._event = threading.Event()
        self._waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]] = []
        self._done = False
        self.metadata: ClientMetadata | None = None
        self.error: BaseException | None = None

    def finish(self, metadata: ClientMetadata | None, error: BaseException | None) -> None:
        with self._lock:
            self.metadata, self.error, self._done = metadata, error, True
            waiters, self._waiters = self._waiters, []
        self._event.set()
        for loop, fut in waiters:
            try:
                loop.call_soon_threadsafe(_set_done, fut)
            except RuntimeError:  # that event loop is closed
                pass

    def wait(self) -> ClientMetadata:
        self._event.wait()
        return self._outcome()

    async def await_(self) -> ClientMetadata:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] | None = None
        with self._lock:
            if not self._done:
                fut = loop.create_future()
                self._waiters.append((loop, fut))
        if fut is not None:
            await fut
        return self._outcome()

    def _outcome(self) -> ClientMetadata:
        if self.metadata is not None:
            return self.metadata
        err = self.error
        if isinstance(err, WagError):
            raise _refuse(err.reason, err.detail)
        raise _refuse("client_metadata_unavailable", "the shared fetch of this document did not complete")


class Resolver:
    """Fetch, validate and cache Client ID Metadata Documents (design-cimd.md sections 3-7).

    * ``client_id`` is checked (:func:`check_client_id`) before any fetch;
    * concurrent resolutions of one ``client_id`` (threads or tasks) share one fetch;
    * a valid document is cached for :func:`cache_ttl` seconds; errors and invalid
      documents are never cached (a terminal failure also drops the cached document);
    * after a failed fetch the ``client_id`` is not fetched again for
      ``min_fetch_interval`` seconds: requests in between fail with the same reason
      (or keep getting the stale document, below) without a fetch;
    * a transient failure (network error, timeout, 5xx) while refreshing keeps serving
      the cached document until ``max_cache_ttl`` after it was fetched;
    * otherwise transient failures are ``client_metadata_unavailable`` (HTTP 503) and
      everything else (malformed HTTP included) ``client_metadata_invalid`` or a
      document validation reason.

    The default fetcher is a :class:`SafeFetcher` configured from ``settings``.
    """

    def __init__(
        self,
        settings: CimdSettings,
        *,
        fetcher: Fetcher | None = None,
        async_fetcher: AsyncFetcher | None = None,
        clock: Callable[[], float] = time.time,
        max_entries: int = 10000,
    ) -> None:
        self.settings = settings
        self.fetcher, self.async_fetcher = _fetchers(
            fetcher,
            async_fetcher,
            SafeFetcher(
                max_bytes=settings.max_document_bytes,
                timeout=settings.fetch_timeout,
                allow_loopback=settings.allow_loopback,
            ),
        )
        self.clock = clock
        self.max_entries = max_entries
        self._cache: OrderedDict[str, _Entry] = OrderedDict()
        self._failures: OrderedDict[str, _Failure] = OrderedDict()
        self._flights: dict[str, _Flight] = {}
        self._lock = threading.Lock()

    def resolve(self, client_id: str, *, now: float | None = None) -> ClientMetadata:
        """The validated metadata for ``client_id``. Raises :class:`~oauth_wag.WagError`."""
        t = self.clock() if now is None else now
        found, stale, flight, leader = self._begin(client_id, t)
        if found is not None:
            return found
        assert flight is not None
        if not leader:
            return flight.wait()
        metadata: ClientMetadata | None = None
        error: BaseException | None = None
        try:
            try:
                outcome: HttpResponse | BaseException = self.fetcher(client_id)
            except Exception as exc:
                outcome = exc
            metadata = self._settle(client_id, outcome, stale, t)
            return metadata
        except BaseException as exc:
            error = exc
            raise
        finally:
            self._end(client_id, flight, metadata, error)

    async def aresolve(self, client_id: str, *, now: float | None = None) -> ClientMetadata:
        """Async :meth:`resolve`."""
        t = self.clock() if now is None else now
        found, stale, flight, leader = self._begin(client_id, t)
        if found is not None:
            return found
        assert flight is not None
        if not leader:
            return await flight.await_()
        metadata: ClientMetadata | None = None
        error: BaseException | None = None
        try:
            try:
                outcome: HttpResponse | BaseException = await self.async_fetcher(client_id)
            except Exception as exc:
                outcome = exc
            metadata = self._settle(client_id, outcome, stale, t)
            return metadata
        except BaseException as exc:
            error = exc
            raise
        finally:
            self._end(client_id, flight, metadata, error)

    def invalidate(self, client_id: str) -> None:
        """Forget a cached document (and any recorded fetch failure)."""
        with self._lock:
            self._cache.pop(client_id, None)
            self._failures.pop(client_id, None)

    def _begin(self, client_id: str, now: float) -> tuple[ClientMetadata | None, _Entry | None, _Flight | None, bool]:
        """(cached or stale-served metadata, stale entry, flight, whether this caller fetches)."""
        check_client_id(client_id, self.settings)
        with self._lock:
            entry = self._cache.get(client_id)
            if entry is not None and now < entry.fresh_until:
                return entry.metadata, entry, None, False
            failure = self._failures.get(client_id)
            if failure is not None and now < failure.at + self.settings.min_fetch_interval:
                if failure.transient and entry is not None and now < entry.fetched_at + self.settings.max_cache_ttl:
                    return entry.metadata, entry, None, False
                raise _refuse(failure.reason, failure.detail)
            flight = self._flights.get(client_id)
            if flight is not None:
                return None, entry, flight, False
            flight = self._flights[client_id] = _Flight()
            return None, entry, flight, True

    def _end(
        self, client_id: str, flight: _Flight, metadata: ClientMetadata | None, error: BaseException | None
    ) -> None:
        with self._lock:
            if self._flights.get(client_id) is flight:
                del self._flights[client_id]
        flight.finish(metadata, error)

    def _fail(self, client_id: str, now: float, reason: str, detail: str, *, transient: bool) -> None:
        with self._lock:
            if not transient:
                self._cache.pop(client_id, None)
            self._failures[client_id] = _Failure(now, reason, detail, transient)
            self._failures.move_to_end(client_id)
            while len(self._failures) > self.max_entries:
                self._failures.popitem(last=False)

    def _settle(
        self, client_id: str, outcome: HttpResponse | BaseException, stale: _Entry | None, now: float
    ) -> ClientMetadata:
        invalid = "client_metadata_invalid"
        if isinstance(outcome, FetchRefused):
            detail = f"the document cannot be fetched: {outcome}"
            self._fail(client_id, now, invalid, detail, transient=False)
            raise _refuse(invalid, detail)
        if isinstance(outcome, http.client.HTTPException) and not isinstance(outcome, ConnectionError):
            detail = f"the client's server sent a malformed HTTP response ({type(outcome).__name__})"
            self._fail(client_id, now, invalid, detail, transient=False)
            raise _refuse(invalid, detail)
        transient: str | None = None
        if isinstance(outcome, BaseException):
            transient = f"fetching the document failed ({type(outcome).__name__})"
        elif outcome.status >= 500:
            transient = f"the client's server returned HTTP {outcome.status}"
        if transient is not None:
            self._fail(client_id, now, "client_metadata_unavailable", transient, transient=True)
            if stale is not None and now < stale.fetched_at + self.settings.max_cache_ttl:
                return stale.metadata
            raise _refuse("client_metadata_unavailable", transient)
        assert isinstance(outcome, HttpResponse)
        if outcome.status != 200:
            detail = f"fetching the document returned HTTP {outcome.status}"
            self._fail(client_id, now, invalid, detail, transient=False)
            raise _refuse(invalid, detail)
        try:
            metadata = validate_document(client_id, outcome.body, self.settings)
        except WagError as exc:
            self._fail(client_id, now, exc.reason, exc.detail, transient=False)
            raise
        entry = _Entry(metadata, now, now + cache_ttl(outcome.headers, self.settings))
        with self._lock:
            self._failures.pop(client_id, None)
            self._cache[client_id] = entry
            self._cache.move_to_end(client_id)
            while len(self._cache) > self.max_entries:
                self._cache.popitem(last=False)
        return metadata
