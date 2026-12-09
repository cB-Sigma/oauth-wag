"""Key sources: inline JWK Sets, jwks_uri, and OIDC / RFC 8414 discovery, with caching."""

from __future__ import annotations

import asyncio
import json
import threading
import urllib.error
import urllib.request
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ._config import Registration, check_issuer_url
from ._jose import JoseError, PublicKey, parse_jwks

MAX_DOCUMENT_BYTES = 1 << 20
FETCH_TIMEOUT = 5.0


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes


Fetcher = Callable[[str], HttpResponse]
AsyncFetcher = Callable[[str], Awaitable[HttpResponse]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_opener = urllib.request.build_opener(_NoRedirect())


def default_fetcher(url: str) -> HttpResponse:
    """GET over https with no redirects, a 5 s timeout and a 1 MiB limit."""
    if urlsplit(url).scheme != "https":
        raise ValueError("only https URLs are fetched")
    req = urllib.request.Request(  # noqa: S310 - https only, checked above
        url, headers={"Accept": "application/json", "User-Agent": "oauth-wag"}
    )
    try:
        with _opener.open(req, timeout=FETCH_TIMEOUT) as resp:
            body = resp.read(MAX_DOCUMENT_BYTES + 1)
            status = resp.status
    except urllib.error.HTTPError as exc:
        return HttpResponse(exc.code, b"")
    if len(body) > MAX_DOCUMENT_BYTES:
        raise ValueError("document too large")
    return HttpResponse(status, body)


async def default_async_fetcher(url: str) -> HttpResponse:
    """Runs :func:`default_fetcher` in a worker thread."""
    return await asyncio.to_thread(default_fetcher, url)


def discovery_url(issuer: str, kind: str) -> str:
    if kind == "openid":
        return issuer.rstrip("/") + "/.well-known/openid-configuration"
    parts = urlsplit(issuer)
    path = parts.path.rstrip("/")
    return urlunsplit((parts.scheme, parts.netloc, "/.well-known/oauth-authorization-server" + path, "", ""))


class _Unavailable(Exception):
    pass


def _json(resp: HttpResponse, what: str) -> Any:
    if resp.status != 200:
        raise _Unavailable(f"{what} returned HTTP {resp.status}")
    if len(resp.body) > MAX_DOCUMENT_BYTES:
        raise _Unavailable(f"{what} is too large")
    try:
        return json.loads(resp.body)
    except ValueError:
        raise _Unavailable(f"{what} is not JSON") from None


class KeySource:
    """Keys for one registration, cached and refreshed according to the verifier settings."""

    def __init__(self, reg: Registration, cache_ttl: float, refetch_interval: float) -> None:
        self.reg = reg
        self.cache_ttl = cache_ttl
        self.refetch_interval = refetch_interval
        self._static = reg.jwks is not None
        self._keys: list[PublicKey] | None = parse_jwks(reg.jwks) if reg.jwks is not None else None
        self._fetched_at: float | None = None
        self._lock = threading.Lock()
        self._alock: asyncio.Lock | None = None

    # -- shared logic -------------------------------------------------------------

    def _urls(self) -> tuple[str | None, str | None]:
        if self.reg.discovery is not None:
            return discovery_url(self.reg.issuer, self.reg.discovery), None
        return None, self.reg.jwks_uri

    def _check_discovery(self, doc: Any) -> str:
        if not isinstance(doc, dict):
            raise _Unavailable("discovery document is not a JSON object")
        if doc.get("issuer") != self.reg.issuer:
            raise _Unavailable("discovery document issuer does not match the registration")
        uri = doc.get("jwks_uri")
        try:
            if not isinstance(uri, str):
                raise ValueError("jwks_uri missing")
            check_issuer_url(uri, "jwks_uri")
        except ValueError:
            raise _Unavailable("discovery document has no https jwks_uri") from None
        return str(uri)

    def _install(self, doc: Any, now: float) -> None:
        try:
            keys = parse_jwks(doc)
        except ValueError:
            raise _Unavailable("key endpoint did not return a JWK Set") from None
        self._keys = keys
        self._fetched_at = now

    def _stale(self, now: float) -> bool:
        return self._fetched_at is None or now - self._fetched_at >= self.cache_ttl

    def _may_refetch(self, now: float) -> bool:
        return self._fetched_at is None or now - self._fetched_at >= self.refetch_interval

    def _select(self, kid: str | None, alg: str) -> list[PublicKey] | None:
        """Candidate keys, or None if the kid is unknown (a refetch may help)."""
        keys = self._keys or []
        if kid is None:
            fit = [k for k in keys if k.fits(alg)]
            return fit if len(fit) == 1 else []
        named = [k for k in keys if k.kid == kid]
        if not named:
            return None
        return [k for k in named if k.fits(alg)]

    @staticmethod
    def _found(cands: list[PublicKey] | None, kid: str | None) -> list[PublicKey]:
        if not cands:
            what = f"kid {kid!r}" if kid is not None else "exactly one key for this alg (no kid)"
            raise JoseError("key_not_found", f"the registration has no usable key matching {what}")
        return cands

    # -- sync -----------------------------------------------------------------------

    def _refresh(self, fetch: Fetcher, now: float) -> None:
        disc, jwks_uri = self._urls()
        try:
            if disc is not None:
                jwks_uri = self._check_discovery(_json(fetch(disc), "discovery document"))
            assert jwks_uri is not None
            self._install(_json(fetch(jwks_uri), "JWK Set"), now)
        except _Unavailable as exc:
            raise JoseError("keys_unavailable", f"cannot load keys for {self.reg.issuer}: {exc}") from None
        except Exception as exc:  # network errors from the fetcher
            raise JoseError(
                "keys_unavailable", f"cannot load keys for {self.reg.issuer}: {type(exc).__name__}"
            ) from None

    def keys_for(self, kid: str | None, alg: str, now: float, fetch: Fetcher) -> list[PublicKey]:
        if self._static:
            return self._found(self._select(kid, alg), kid)
        with self._lock:
            if self._stale(now):
                self._refresh(fetch, now)
            cands = self._select(kid, alg)
            if cands is None and self._may_refetch(now):
                self._refresh(fetch, now)
                cands = self._select(kid, alg)
            return self._found(cands, kid)

    # -- async ----------------------------------------------------------------------

    async def _arefresh(self, fetch: AsyncFetcher, now: float) -> None:
        disc, jwks_uri = self._urls()
        try:
            if disc is not None:
                jwks_uri = self._check_discovery(_json(await fetch(disc), "discovery document"))
            assert jwks_uri is not None
            self._install(_json(await fetch(jwks_uri), "JWK Set"), now)
        except _Unavailable as exc:
            raise JoseError("keys_unavailable", f"cannot load keys for {self.reg.issuer}: {exc}") from None
        except Exception as exc:
            raise JoseError(
                "keys_unavailable", f"cannot load keys for {self.reg.issuer}: {type(exc).__name__}"
            ) from None

    async def akeys_for(self, kid: str | None, alg: str, now: float, fetch: AsyncFetcher) -> list[PublicKey]:
        if self._static:
            return self._found(self._select(kid, alg), kid)
        if self._alock is None:
            self._alock = asyncio.Lock()
        async with self._alock:
            if self._stale(now):
                await self._arefresh(fetch, now)
            cands = self._select(kid, alg)
            if cands is None and self._may_refetch(now):
                await self._arefresh(fetch, now)
                cands = self._select(kid, alg)
            return self._found(cands, kid)
