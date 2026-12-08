"""Patch: make LangGraph's node cache respect slangGraph authorization (Flask-AVC style).

1. Key by who is asking: pregel/_algo.py mixes the bound principal (configurable["__principal__"])
   into the node cache key, so one principal's cached result is never served to another.
2. Flush on policy reload: graph/state.py compile(security=..., cache=...) scopes the cache
   namespace to the Cedar policy-set digest, so a changed policy never reuses old entries.
   If no digest can be found, caching is disabled for the secured graph (fail closed).

Idempotent; keeps *.orig backups.  Run from the repo root:
    python3 student/cache_audit/patch_cache_security.py
"""
import pathlib, shutil, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
ALGO = ROOT / "libs/langgraph/langgraph/pregel/_algo.py"
STATE = ROOT / "libs/langgraph/langgraph/graph/state.py"
HELPER = ROOT / "libs/langgraph/langgraph/_internal/_security_cache.py"
MARK = "# slangGraph-cache-security-patch"

HELPER_SRC = '''"""Security scoping for LangGraph's node cache (slangGraph patch)."""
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
'''

ALGO_OLD = "                        args_key = cache_policy.key_func(val)\n"
ALGO_NEW = (ALGO_OLD +
            f"                        {MARK}: key by the bound principal\n"
            "                        _sg_principal = configurable.get(\"__principal__\")\n"
            "                        if _sg_principal is not None:\n"
            "                            from langgraph._internal._security_cache import scope_cache_key\n"
            "                            args_key = scope_cache_key(args_key, _sg_principal)\n")

STATE_OLD = "        checkpointer = ensure_valid_checkpointer(checkpointer)\n"
STATE_NEW = (STATE_OLD +
             f"        {MARK}: scope the node cache to the Cedar policy digest\n"
             "        if security is not None and cache is not None:\n"
             "            from langgraph._internal._security_cache import scope_cache_to_policy\n"
             "            cache = scope_cache_to_policy(cache, security)\n")


def patch(path, old, new):
    text = path.read_text()
    if MARK in text:
        print(f"already patched: {path.relative_to(ROOT)}")
        return
    if text.count(old) != 1:
        sys.exit(f"pattern not found exactly once in {path} -- not patched")
    shutil.copy(path, str(path) + ".orig")
    path.write_text(text.replace(old, new))
    print(f"patched: {path.relative_to(ROOT)}")


if __name__ == "__main__":
    if not HELPER.exists():
        HELPER.write_text(HELPER_SRC)
        print(f"created: {HELPER.relative_to(ROOT)}")
    else:
        print(f"exists:  {HELPER.relative_to(ROOT)}")
    patch(ALGO, ALGO_OLD, ALGO_NEW)
    patch(STATE, STATE_OLD, STATE_NEW)
