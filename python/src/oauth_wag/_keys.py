"""Key sources: inline JWK Sets, jwks_uri, and OIDC / RFC 8414 discovery, with caching."""

from __future__ import annotations

import asyncio
import json
import threading
import time
import urllib.error
import urllib.request
import weakref
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar
from urllib.parse import urlsplit, urlunsplit

from ._config import check_issuer_url
from ._jose import JoseError, PublicKey, clip, parse_jwks

MAX_DOCUMENT_BYTES = 1 << 20
FETCH_TIMEOUT = 5.0


@dataclass(frozen=True)
class HttpResponse:
    """A fetched document. ``headers`` (lower-case names) matter only for CIMD caching."""

    status: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict, compare=False)


class KeyConfig(Protocol):
    """What a :class:`KeySource` reads from a registration (WAG, ID-JAG or a CIMD client)."""

    @property
    def issuer(self) -> str: ...
    @property
    def jwks(self) -> Mapping[str, Any] | None: ...
    @property
    def jwks_uri(self) -> str | None: ...
    @property
    def discovery(self) -> str | None: ...


Fetcher = Callable[[str], HttpResponse]
AsyncFetcher = Callable[[str], Awaitable[HttpResponse]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_opener = urllib.request.build_opener(_NoRedirect())
#: Loopback development fetches (ID-JAG ``allow_loopback``) never go through a proxy.
_loopback_opener = urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({}))


def _fetch_blocking(url: str, deadline: float, opener: urllib.request.OpenerDirector = _opener) -> HttpResponse:
    req = urllib.request.Request(  # noqa: S310 - https only, checked by the caller
        url, headers={"Accept": "application/json", "Accept-Encoding": "identity", "User-Agent": "oauth-wag"}
    )
    try:
        with opener.open(req, timeout=FETCH_TIMEOUT) as resp:
            status = resp.status
            chunks: list[bytes] = []
            size = 0
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("fetch deadline exceeded")
                chunk = resp.read(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_DOCUMENT_BYTES:
                    raise ValueError("document too large")
                chunks.append(chunk)
    except urllib.error.HTTPError as exc:
        return HttpResponse(exc.code, b"")
    return HttpResponse(status, b"".join(chunks))


def default_fetcher(url: str) -> HttpResponse:
    """GET over https: no redirects, 5 s overall deadline (DNS included), 1 MiB limit."""
    if urlsplit(url).scheme != "https":
        raise ValueError("only https URLs are fetched")
    deadline = time.monotonic() + FETCH_TIMEOUT
    return run_with_deadline(lambda: _fetch_blocking(url, deadline), FETCH_TIMEOUT, "key fetch")


def loopback_fetcher(url: str) -> HttpResponse:
    """Development only (ID-JAG ``allow_loopback``): :func:`default_fetcher` that also GETs
    ``http://localhost``, ``http://127.0.0.1`` and ``http://[::1]`` URLs (no proxy).

    Every other non-https URL is still refused before any network access.
    """
    if urlsplit(url).scheme == "https":
        return default_fetcher(url)
    try:
        check_issuer_url(url, "url", allow_loopback_http=True)
    except ValueError:
        raise ValueError("only https URLs and http loopback URLs are fetched") from None
    deadline = time.monotonic() + FETCH_TIMEOUT
    return run_with_deadline(lambda: _fetch_blocking(url, deadline, _loopback_opener), FETCH_TIMEOUT, "key fetch")


_T = TypeVar("_T")


def run_with_deadline(
    work: Callable[[], _T], timeout: float, what: str, on_timeout: Callable[[], None] | None = None
) -> _T:
    """Run blocking ``work`` (DNS included) in a daemon thread; TimeoutError after ``timeout`` seconds.

    ``on_timeout`` runs (on the waiting side) when the deadline passes, before the
    TimeoutError is raised: use it to close the worker's socket so the thread ends.
    """
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["result"] = work()
        except BaseException as exc:
            box["error"] = exc

    worker = threading.Thread(target=run, name="oauth-wag-fetch", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        if on_timeout is not None:
            on_timeout()
        raise TimeoutError(f"{what} took longer than {timeout:g} s")
    if "error" in box:
        raise box["error"]
    return box["result"]  # type: ignore[no-any-return]


async def default_async_fetcher(url: str) -> HttpResponse:
    """Runs :func:`default_fetcher` in a worker thread."""
    return await asyncio.to_thread(default_fetcher, url)


async def loopback_async_fetcher(url: str) -> HttpResponse:
    """Runs :func:`loopback_fetcher` in a worker thread (development only)."""
    return await asyncio.to_thread(loopback_fetcher, url)


def discovery_url(issuer: str, kind: str) -> str:
    """OIDC: append to the issuer; RFC 8414: insert before the path. One terminating '/' is removed."""
    if kind == "openid":
        base = issuer[:-1] if issuer.endswith("/") else issuer
        return base + "/.well-known/openid-configuration"
    parts = urlsplit(issuer)
    path = parts.path[:-1] if parts.path.endswith("/") else parts.path  # RFC 8414 3.1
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
    """Keys for one registration, cached and refreshed according to the verifier settings.

    * keys are refreshed when older than ``cache_ttl``;
    * an unknown ``kid`` triggers a refresh;
    * every refresh *attempt* (successful or not) starts a ``refetch_interval`` during
      which no other attempt is made;
    * if a refresh fails or is rate-limited, the last good keys keep being used.
    """

    def __init__(
        self, reg: KeyConfig, cache_ttl: float, refetch_interval: float, *, allow_loopback: bool = False
    ) -> None:
        self.reg = reg
        self.allow_loopback = allow_loopback  # ID-JAG development option: http loopback jwks_uri
        self.cache_ttl = cache_ttl
        self.refetch_interval = refetch_interval
        self._static = reg.jwks is not None
        self._keys: list[PublicKey] | None = parse_jwks(reg.jwks) if reg.jwks is not None else None
        self._fetched_at: float | None = None  # last success
        self._attempted_at: float | None = None  # last attempt
        self._lock = threading.Lock()
        self._alocks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = weakref.WeakKeyDictionary()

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
            check_issuer_url(uri, "jwks_uri", allow_query=True, allow_loopback_http=self.allow_loopback)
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

    def _may_attempt(self, now: float) -> bool:
        return self._attempted_at is None or now - self._attempted_at >= self.refetch_interval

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
            what = f"kid {clip(kid)}" if kid is not None else "exactly one key for this alg (no kid)"
            raise JoseError("key_not_found", f"the registration has no usable key matching {what}")
        return cands

    def _unavailable(self, why: str) -> JoseError:
        return JoseError("keys_unavailable", f"cannot load keys for {self.reg.issuer}: {why}")

    # -- sync -----------------------------------------------------------------------

    def _refresh(self, fetch: Fetcher, now: float) -> None:
        self._attempted_at = now
        disc, jwks_uri = self._urls()
        try:
            if disc is not None:
                jwks_uri = self._check_discovery(_json(fetch(disc), "discovery document"))
            assert jwks_uri is not None
            self._install(_json(fetch(jwks_uri), "JWK Set"), now)
        except _Unavailable as exc:
            raise self._unavailable(str(exc)) from None
        except Exception as exc:  # network errors from the fetcher
            raise self._unavailable(type(exc).__name__) from None

    def _try_refresh(self, fetch: Fetcher, now: float) -> JoseError | None:
        try:
            self._refresh(fetch, now)
        except JoseError as exc:
            return exc
        return None

    def _fresh(self, kid: str | None, alg: str, now: float) -> list[PublicKey] | None:
        """Fast path without waiting for an in-flight refresh: fresh keys that know this kid."""
        if self._keys is None or self._stale(now):
            return None
        cands = self._select(kid, alg)
        return None if cands is None else self._found(cands, kid)

    def keys_for(self, kid: str | None, alg: str, now: float, fetch: Fetcher) -> list[PublicKey]:
        if self._static:
            return self._found(self._select(kid, alg), kid)
        fast = self._fresh(kid, alg, now)
        if fast is not None:
            return fast
        with self._lock:
            err: JoseError | None = None
            if self._stale(now) and self._may_attempt(now):
                err = self._try_refresh(fetch, now)
            if self._keys is None:
                raise err or self._unavailable("no successful fetch yet (retry later)")
            cands = self._select(kid, alg)
            if cands is None and self._may_attempt(now):
                err = self._try_refresh(fetch, now)
                if err is not None:
                    raise err
                cands = self._select(kid, alg)
            return self._found(cands, kid)

    # -- async ----------------------------------------------------------------------

    async def _arefresh(self, fetch: AsyncFetcher, now: float) -> JoseError | None:
        self._attempted_at = now
        disc, jwks_uri = self._urls()
        try:
            if disc is not None:
                jwks_uri = self._check_discovery(_json(await fetch(disc), "discovery document"))
            assert jwks_uri is not None
            self._install(_json(await fetch(jwks_uri), "JWK Set"), now)
        except _Unavailable as exc:
            return self._unavailable(str(exc))
        except Exception as exc:
            return self._unavailable(type(exc).__name__)
        return None

    def _loop_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._alocks.get(loop)
        if lock is None:
            lock = self._alocks[loop] = asyncio.Lock()
        return lock

    async def akeys_for(self, kid: str | None, alg: str, now: float, fetch: AsyncFetcher) -> list[PublicKey]:
        if self._static:
            return self._found(self._select(kid, alg), kid)
        fast = self._fresh(kid, alg, now)
        if fast is not None:
            return fast
        async with self._loop_lock():
            err: JoseError | None = None
            if self._stale(now) and self._may_attempt(now):
                err = await self._arefresh(fetch, now)
            if self._keys is None:
                raise err or self._unavailable("no successful fetch yet (retry later)")
            cands = self._select(kid, alg)
            if cands is None and self._may_attempt(now):
                err = await self._arefresh(fetch, now)
                if err is not None:
                    raise err
                cands = self._select(kid, alg)
            return self._found(cands, kid)
