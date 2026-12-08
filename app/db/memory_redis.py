import json
import time


class InMemoryRedis:
    """Minimal async Redis stand-in for tests and local runs without Redis."""

    def __init__(self) -> None:
        self._store: dict[str, tuple[str, float | None]] = {}

    def _get_raw(self, key: str) -> str | None:
        item = self._store.get(key)
        if item is None:
            return None
        value, expires_at = item
        if expires_at is not None and expires_at < time.time():
            self._store.pop(key, None)
            return None
        return value

    async def get(self, key: str) -> str | None:
        return self._get_raw(key)

    async def set(
        self,
        key: str,
        value: object,
        ex: int | None = None,
        nx: bool = False,
    ) -> bool | None:
        if nx and self._get_raw(key) is not None:
            return None
        expires_at = time.time() + ex if ex is not None else None
        self._store[key] = (str(value), expires_at)
        return True

    async def setex(self, key: str, time_seconds: int, value: object) -> bool:
        self._store[key] = (str(value), time.time() + time_seconds)
        return True

    async def incr(self, key: str) -> int:
        current = self._get_raw(key)
        nxt = int(current or "0") + 1
        expires_at = self._store[key][1] if key in self._store else None
        self._store[key] = (str(nxt), expires_at)
        return nxt

    async def delete(self, key: str) -> int:
        existed = 1 if key in self._store else 0
        self._store.pop(key, None)
        return existed

    async def ttl(self, key: str) -> int:
        item = self._store.get(key)
        if item is None:
            return -2
        _, expires_at = item
        if expires_at is None:
            return -1
        remaining = int(expires_at - time.time())
        return remaining if remaining > 0 else -2

    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        self._store.clear()