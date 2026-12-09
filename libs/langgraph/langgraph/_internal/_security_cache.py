"""Security scoping for LangGraph's node cache (slangGraph patch v2)."""
# slangGraph-cache-security-patch v2
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import pickle
import warnings
from typing import Any

from langgraph.cache.base import BaseCache

log = logging.getLogger("slangGraph.cache")
_PROCESS_KEY = os.urandom(32)
_TAG = "sg-cache-v2"


def _key() -> bytes:
    env = os.environ.get("SLANGGRAPH_CACHE_KEY")
    if env:
        try:
            return bytes.fromhex(env)
        except ValueError:
            return env.encode()
    return _PROCESS_KEY


def _ttl_cap() -> int:
    try:
        return max(1, int(os.environ.get("SLANGGRAPH_CACHE_TTL", "300")))
    except ValueError:
        return 300


def _strict_serde():
    from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
    try:
        return JsonPlusSerializer(allowed_msgpack_modules=None)
    except TypeError:
        return JsonPlusSerializer()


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
    """Policy-scoped, HMAC-signed, strictly-decoded, TTL-capped view of another cache."""

    def __init__(self, inner: BaseCache, epoch: str) -> None:
        try:
            super().__init__(serde=getattr(inner, "serde", None))
        except TypeError:
            super().__init__()
        self.inner = inner
        self.prefix = ("policy:" + epoch,)
        self.vserde = _strict_serde()

    # --- keys
    def _wrap(self, key):
        ns, k = key
        return (self.prefix + tuple(ns), k)

    # --- values
    def _mac(self, enc: str, raw: bytes, ns_key) -> bytes:
        msg = repr(ns_key).encode() + b"\0" + enc.encode() + b"\0" + raw
        return hmac.new(_key(), msg, hashlib.sha256).digest()

    def _seal(self, wkey, value):
        enc, raw = self.vserde.dumps_typed(value)
        raw = bytes(raw)
        return {"tag": _TAG, "enc": enc, "raw": raw, "mac": self._mac(enc, raw, wkey)}

    def _open(self, wkey, sealed):
        if not isinstance(sealed, dict) or sealed.get("tag") != _TAG:
            raise ValueError("unsigned cache entry")
        enc, raw, mac = sealed.get("enc"), bytes(sealed.get("raw") or b""), bytes(sealed.get("mac") or b"")
        if not hmac.compare_digest(mac, self._mac(enc, raw, wkey)):
            raise ValueError("cache entry integrity check failed")
        return self.vserde.loads_typed((enc, raw))

    def _ttl(self, ttl):
        cap = _ttl_cap()
        return cap if ttl is None else min(ttl, cap)

    def _verified(self, wrapped, found):
        out = {}
        for wk, sealed in found.items():
            try:
                out[wrapped[wk]] = self._open(wk, sealed)
            except Exception as exc:  # fail closed: treat as a miss, Cedar runs
                log.warning("slangGraph cache: rejected entry %r: %s", wk, exc)
        return out

    def get(self, keys):
        wrapped = {self._wrap(k): k for k in keys}
        try:
            found = self.inner.get(list(wrapped))
        except Exception as exc:
            log.warning("slangGraph cache: read failed, treating as miss: %s", exc)
            return {}
        return self._verified(wrapped, found)

    async def aget(self, keys):
        wrapped = {self._wrap(k): k for k in keys}
        try:
            found = await self.inner.aget(list(wrapped))
        except Exception as exc:
            log.warning("slangGraph cache: read failed, treating as miss: %s", exc)
            return {}
        return self._verified(wrapped, found)

    def _pairs(self, pairs):
        out = {}
        for k, (value, ttl) in pairs.items():
            wk = self._wrap(k)
            out[wk] = (self._seal(wk, value), self._ttl(ttl))
        return out

    def set(self, pairs):
        return self.inner.set(self._pairs(pairs))

    async def aset(self, pairs):
        return await self.inner.aset(self._pairs(pairs))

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
