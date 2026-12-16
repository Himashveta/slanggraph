"""GuardedCache: availability limits for any LangGraph cache backend, without changing LangGraph.

It wraps another BaseCache (InMemoryCache, SqliteCache, RedisCache, ...) and adds three things the
backends lack (shown missing by availprobe F2-F4):
  1. a size bound   : at most max_entries live entries; the least recently used one is evicted
  2. active expiry  : expired entries are removed on every write, not only when their own key is read
  3. no cached errors: a result containing an error tool message is not stored (CPDoS)

What it cannot do: it sees only (namespace, key) and the stored value, never who asked.  Per-user limits
therefore come from giving each user (or assistant + user) its OWN GuardedCache, e.g. in a graph factory.
"""
import time
from collections import OrderedDict, deque
from typing import Any, Mapping, Sequence

from langgraph.cache.base import BaseCache, FullKey, Namespace


def _has_error(value: Any) -> bool:
    """True if a node's writes contain a message with status 'error' (how ToolNode reports a failed tool)."""
    stack = [value]
    while stack:
        v = stack.pop()
        if getattr(v, "status", None) == "error":
            return True
        if isinstance(v, (list, tuple, deque, set)):
            stack.extend(v)
        elif isinstance(v, dict):
            stack.extend(v.values())
    return False


class GuardedCache(BaseCache):
    def __init__(self, inner: BaseCache, *, max_entries: int = 1000, cache_errors: bool = False):
        super().__init__(serde=inner.serde)
        self.inner, self.max_entries, self.cache_errors = inner, max_entries, cache_errors
        self.index: "OrderedDict[tuple, float | None]" = OrderedDict()   # (ns, key) -> expiry time
        self.refused = 0

    # ---- helpers
    def _sweep(self) -> None:
        now = time.time()
        dead = [k for k, exp in self.index.items() if exp is not None and exp <= now]
        while len(self.index) - len(dead) > self.max_entries:            # LRU beyond the bound
            k = next(k for k in self.index if k not in dead)
            dead.append(k)
        for ns, key in dead:
            self.index.pop((ns, key), None)
            self._delete(ns, key)

    def _delete(self, ns: tuple, key: str) -> None:
        if hasattr(self.inner, "_cache"):                                  # InMemoryCache
            self.inner._cache.get(ns, {}).pop(key, None)
        elif hasattr(self.inner, "_conn"):                                 # SqliteCache
            self.inner._conn.execute("DELETE FROM cache WHERE ns = ? AND key = ?", (",".join(ns), key))
            self.inner._conn.commit()

    # ---- BaseCache API
    def get(self, keys: Sequence[FullKey]) -> dict:
        found = self.inner.get(keys)
        for ns, key in found:
            if (tuple(ns), key) in self.index:
                self.index.move_to_end((tuple(ns), key))
        return found

    async def aget(self, keys: Sequence[FullKey]) -> dict:
        return self.get(keys)

    def set(self, pairs: Mapping[FullKey, tuple[Any, int | None]]) -> None:
        keep = {}
        for (ns, key), (value, ttl) in pairs.items():
            if not self.cache_errors and _has_error(value):
                self.refused += 1
                continue
            keep[(ns, key)] = (value, ttl)
            self.index[(tuple(ns), key)] = time.time() + ttl if ttl else None
            self.index.move_to_end((tuple(ns), key))
        if keep:
            self.inner.set(keep)
        self._sweep()

    async def aset(self, pairs: Mapping[FullKey, tuple[Any, int | None]]) -> None:
        self.set(pairs)

    def clear(self, namespaces: Sequence[Namespace] | None = None) -> None:
        self.inner.clear(namespaces)
        self.index = OrderedDict((k, v) for k, v in self.index.items()
                                 if namespaces is not None and tuple(k[0]) not in {tuple(n) for n in namespaces})

    async def aclear(self, namespaces: Sequence[Namespace] | None = None) -> None:
        self.clear(namespaces)
