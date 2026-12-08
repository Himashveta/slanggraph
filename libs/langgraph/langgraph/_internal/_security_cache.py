"""Security scoping for LangGraph's node cache (slangGraph patch)."""
from __future__ import annotations

import pickle
import warnings
from typing import Any

from langgraph.cache.base import BaseCache


def scope_cache_key(args_key: Any, principal: Any) -> bytes:
    """Mix the authority of the bound principal into a node cache key."""
    ident = (
        getattr(principal, "user_id", None),
        tuple(sorted(getattr(principal, "roles", ()) or ())),
        tuple(sorted(getattr(principal, "scopes", ()) or ())),
        getattr(principal, "delegated_by", None),
    )
    if ident == (None, (), (), None):
        ident = repr(principal)
    base = args_key.encode() if isinstance(args_key, str) else args_key
    return pickle.dumps(("principal", ident, base), protocol=5)


def policy_epoch(security: Any) -> str | None:
    """Return the Cedar policy-set digest of a slangGraph security config, if any."""
    paths = (
        ("host_executor", "authorizer", "policies", "digest"),
        ("authorizer", "policies", "digest"),
        ("policies", "digest"),
    )
    for path in paths:
        obj = security
        try:
            for attr in path:
                obj = getattr(obj, attr)
            if callable(obj):
                obj = obj()
        except AttributeError:
            continue
        if obj:
            return str(obj)
    return None


class PolicyScopedCache(BaseCache):
    """Wrap a cache so every namespace is prefixed by the policy digest."""

    def __init__(self, inner: BaseCache, epoch: str) -> None:
        try:
            super().__init__(serde=getattr(inner, "serde", None))
        except TypeError:
            super().__init__()
        self.inner = inner
        self.prefix = ("policy:" + epoch,)

    def _wrap(self, key):
        ns, k = key
        return (self.prefix + tuple(ns), k)

    def get(self, keys):
        wrapped = {self._wrap(k): k for k in keys}
        found = self.inner.get(list(wrapped))
        return {wrapped[k]: v for k, v in found.items()}

    async def aget(self, keys):
        wrapped = {self._wrap(k): k for k in keys}
        found = await self.inner.aget(list(wrapped))
        return {wrapped[k]: v for k, v in found.items()}

    def set(self, pairs):
        return self.inner.set({self._wrap(k): v for k, v in pairs.items()})

    async def aset(self, pairs):
        return await self.inner.aset({self._wrap(k): v for k, v in pairs.items()})

    def clear(self, namespaces=None):
        if namespaces is None:
            return self.inner.clear([self.prefix])
        return self.inner.clear([self.prefix + tuple(ns) for ns in namespaces])

    async def aclear(self, namespaces=None):
        if namespaces is None:
            return await self.inner.aclear([self.prefix])
        return await self.inner.aclear([self.prefix + tuple(ns) for ns in namespaces])


def scope_cache_to_policy(cache: BaseCache | None, security: Any) -> BaseCache | None:
    if cache is None or security is None:
        return cache
    epoch = policy_epoch(security)
    if epoch is None:
        warnings.warn("secured graph: no policy digest found, node cache disabled (fail closed)")
        return None
    return PolicyScopedCache(cache, epoch)
