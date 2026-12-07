"""Quote cache and fraud counters: Redis in deployment, in-process for local/tests."""

from __future__ import annotations

import time
from typing import Protocol

from redis.asyncio import Redis


class Store(Protocol):
    async def get(self, key: str) -> bytes | None: ...

    async def set(self, key: str, value: bytes, ttl_s: int) -> None: ...

    async def hit(self, key: str, window_s: int) -> int: ...

    async def add_member(self, key: str, member: str, window_s: int) -> int: ...

    async def ping(self) -> bool: ...

    async def close(self) -> None: ...


class RedisStore:
    def __init__(self, url: str) -> None:
        self.r: Redis = Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=1.0)

    async def get(self, key: str) -> bytes | None:
        v = await self.r.get(key)
        return None if v is None else (v if isinstance(v, bytes) else v.encode())

    async def set(self, key: str, value: bytes, ttl_s: int) -> None:
        await self.r.set(key, value, ex=ttl_s)

    async def hit(self, key: str, window_s: int) -> int:
        async with self.r.pipeline(transaction=True) as p:
            p.incr(key)
            p.expire(key, window_s, nx=True)
            n, _ = await p.execute()
        return int(n)

    async def add_member(self, key: str, member: str, window_s: int) -> int:
        async with self.r.pipeline(transaction=True) as p:
            p.sadd(key, member)
            p.expire(key, window_s, nx=True)
            p.scard(key)
            _, _, n = await p.execute()
        return int(n)

    async def ping(self) -> bool:
        return bool(await self.r.ping())

    async def close(self) -> None:
        await self.r.aclose()


class MemoryStore:
    """Single-process stand-in with the same semantics (TTL on first write)."""

    def __init__(self) -> None:
        self._kv: dict[str, tuple[float, bytes]] = {}
        self._cnt: dict[str, tuple[float, int]] = {}
        self._sets: dict[str, tuple[float, set[str]]] = {}

    @staticmethod
    def _now() -> float:
        return time.monotonic()

    async def get(self, key: str) -> bytes | None:
        e = self._kv.get(key)
        if e is None or e[0] < self._now():
            self._kv.pop(key, None)
            return None
        return e[1]

    async def set(self, key: str, value: bytes, ttl_s: int) -> None:
        if ttl_s > 0:
            self._kv[key] = (self._now() + ttl_s, value)

    async def hit(self, key: str, window_s: int) -> int:
        exp, n = self._cnt.get(key, (0.0, 0))
        if exp < self._now():
            exp, n = self._now() + window_s, 0
        self._cnt[key] = (exp, n + 1)
        return n + 1

    async def add_member(self, key: str, member: str, window_s: int) -> int:
        exp, s = self._sets.get(key, (0.0, set()))
        if exp < self._now():
            exp, s = self._now() + window_s, set()
        s.add(member)
        self._sets[key] = (exp, s)
        return len(s)

    async def ping(self) -> bool:
        return True

    async def close(self) -> None:
        return None
