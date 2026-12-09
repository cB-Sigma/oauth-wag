"""Single-use ``jti`` stores.

A store needs one atomic operation: insert a key with a time-to-live if it is
absent, and say whether it was inserted. Errors must propagate (the verifier
fails closed with ``replay_unavailable``).
"""

from __future__ import annotations

import hashlib
import heapq
import threading
import time
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class ReplayStore(Protocol):
    def insert_if_absent(self, key: str, ttl: int) -> bool:
        """Insert ``key`` for ``ttl`` seconds. True if inserted, False if already present."""


@runtime_checkable
class AsyncReplayStore(Protocol):
    async def ainsert_if_absent(self, key: str, ttl: int) -> bool:
        """Async variant of :meth:`ReplayStore.insert_if_absent`."""


def replay_key(issuer: str, tenant_claim: str | None, tenant_value: str | None, jti: str) -> str:
    """Store key for (issuer, tenant pin, jti); identical in every oauth-wag language.

    ``"oauth-wag:jti:" + hex(sha256(f(issuer) + f(tenant_claim) + f(tenant_value) + f(jti)))``
    where ``f`` is a netstring of the UTF-8 bytes (``b"<len>:<bytes>,"``) and ``b"~"`` for none.
    """
    return "oauth-wag:jti:" + netstring_digest(issuer, tenant_claim, tenant_value, jti)


def netstring_digest(*parts: str | None) -> str:
    """hex(SHA-256) over netstrings of the parts' UTF-8 bytes, ``~`` for None."""
    h = hashlib.sha256()
    for part in parts:
        if part is None:
            h.update(b"~")
        else:
            raw = part.encode("utf-8")
            h.update(b"%d:%s," % (len(raw), raw))
    return h.hexdigest()


class MemoryReplayStore:
    """In-process store. Correct only when a single process verifies grants.

    Bounded: once ``max_entries`` unexpired entries are held, new grants are refused
    (the store raises, so the verifier fails closed) rather than evicting live ones.
    """

    def __init__(self, max_entries: int = 1_000_000, clock: Any = time.monotonic) -> None:
        self._max = max_entries
        self._clock = clock
        self._expiry: dict[str, float] = {}
        self._heap: list[tuple[float, str]] = []
        self._lock = threading.Lock()

    def _purge(self, now: float) -> None:
        while self._heap and self._heap[0][0] <= now:
            exp, key = heapq.heappop(self._heap)
            if self._expiry.get(key) == exp:
                del self._expiry[key]

    def insert_if_absent(self, key: str, ttl: int) -> bool:
        now = self._clock()
        with self._lock:
            self._purge(now)
            if key in self._expiry:
                return False
            if len(self._expiry) >= self._max:
                raise RuntimeError("replay store is full")
            exp = now + max(1, int(ttl))
            self._expiry[key] = exp
            heapq.heappush(self._heap, (exp, key))
            return True

    async def ainsert_if_absent(self, key: str, ttl: int) -> bool:
        return self.insert_if_absent(key, ttl)

    def __len__(self) -> int:
        with self._lock:
            self._purge(self._clock())
            return len(self._expiry)


class RedisReplayStore:
    """Redis-backed store using ``SET key 1 NX EX ttl``. Shared by every process.

    Pass a ``redis.Redis`` client (``pip install oauth-wag[redis]``).
    """

    def __init__(self, client: Any) -> None:
        self._client = client

    def insert_if_absent(self, key: str, ttl: int) -> bool:
        return bool(self._client.set(key, b"1", nx=True, ex=max(1, int(ttl))))


class AsyncRedisReplayStore:
    """Async Redis store; pass a ``redis.asyncio.Redis`` client."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def ainsert_if_absent(self, key: str, ttl: int) -> bool:
        return bool(await self._client.set(key, b"1", nx=True, ex=max(1, int(ttl))))
