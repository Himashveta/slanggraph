"""apply_prototype: turn a clean LangGraph 1.3.3 checkout into the cache-scope prototype.

Usage:  python3 apply_prototype.py ~/langgraph-proto     (cache_scope_module.py must sit next to this script)
Every edit is an exact text replacement checked to match once, so it fails loudly on any other version.
Edits within a file run bottom-up, so each one still sees the original text above it.
"""
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).expanduser()
EDITS = [
 [
  "libs/checkpoint-sqlite/langgraph/cache/sqlite/__init__.py",
  "                placeholders = \",\".join(\"?\" for _ in namespaces)\n                self._conn.execute(\n                    f\"DELETE FROM cache WHERE (ns) IN ({placeholders})\",\n                    tuple(\",\".join(key) for key in namespaces),\n                )\n",
  "                # PROTOTYPE: also clear longer namespaces this one prefixes (scoped entries)\n                for key in namespaces:\n                    joined = \",\".join(key)\n                    self._conn.execute(\n                        \"DELETE FROM cache WHERE ns = ? OR substr(ns, 1, ?) = ?\",\n                        (joined, len(joined) + 1, joined + \",\"),\n                    )\n"
 ],
 [
  "libs/checkpoint-sqlite/langgraph/cache/sqlite/__init__.py",
  "                    (\",\".join(key[0]), key[1], expiry, encoding, raw),\n                )\n",
  "                    (\",\".join(key[0]), key[1], expiry, encoding, raw),\n                )\n            # PROTOTYPE: active expiry, so expired entries do not accumulate when never read again\n            self._conn.execute(\n                \"DELETE FROM cache WHERE expiry IS NOT NULL AND expiry <= ?\", (now.timestamp(),)\n            )\n"
 ],
 [
  "libs/checkpoint/langgraph/cache/memory/__init__.py",
  "                    if ns in self._cache:\n                        del self._cache[ns]\n",
  "                    for existing in [e for e in self._cache if tuple(e[: len(ns)]) == tuple(ns)]:\n                        del self._cache[existing]\n"
 ],
 [
  "libs/checkpoint/langgraph/cache/memory/__init__.py",
  "                self._cache.clear()\n            else:\n",
  "                self._cache.clear()\n            else:\n                # PROTOTYPE: a namespace also clears every longer namespace it prefixes\n                # (scoped entries live under (W, identifier, node, fingerprint, scope)).\n"
 ],
 [
  "libs/checkpoint/langgraph/cache/memory/__init__.py",
  "                )\n",
  "                )\n                bound = self.max_entries_per_namespace\n                while bound is not None and len(self._cache[ns]) > bound:\n                    del self._cache[ns][next(iter(self._cache[ns]))]\n            self._sweep(now.timestamp())\n"
 ],
 [
  "libs/checkpoint/langgraph/cache/memory/__init__.py",
  "                    self._cache[ns] = {}\n",
  "                    self._cache[ns] = {}\n                self._cache[ns].pop(key, None)\n"
 ],
 [
  "libs/checkpoint/langgraph/cache/memory/__init__.py",
  "                        values[(ns, key)] = self.serde.loads_typed((enc, val))\n",
  "                        values[(ns, key)] = self.serde.loads_typed((enc, val))\n                        # PROTOTYPE: recently used entries move to the end (LRU order)\n                        self._cache[ns][key] = self._cache[ns].pop(key)\n"
 ],
 [
  "libs/checkpoint/langgraph/cache/memory/__init__.py",
  "        self._lock = threading.RLock()\n",
  "        self._lock = threading.RLock()\n        self.max_entries_per_namespace = max_entries_per_namespace\n\n    def _sweep(self, now: float) -> None:\n        \"\"\"PROTOTYPE: active expiry, so expired entries do not accumulate when never read again.\"\"\"\n        for ns in list(self._cache):\n            entries = self._cache[ns]\n            for key in [k for k, (_, _, exp) in entries.items() if exp is not None and exp <= now]:\n                del entries[key]\n            if not entries:\n                del self._cache[ns]\n"
 ],
 [
  "libs/checkpoint/langgraph/cache/memory/__init__.py",
  "    def __init__(self, *, serde: SerializerProtocol | None = None):\n",
  "    def __init__(\n        self,\n        *,\n        serde: SerializerProtocol | None = None,\n        max_entries_per_namespace: int | None = None,\n    ):\n        \"\"\"PROTOTYPE: max_entries_per_namespace bounds each namespace (least recently used entry evicted).\n        With scoped namespaces this is a per-user / per-assistant quota.\"\"\"\n"
 ],
 [
  "libs/langgraph/langgraph/pregel/_algo.py",
  "        args_key = effective_cache_policy.key_func(failed_task.input)\n        cache_key = CacheKey(\n            (\n                CACHE_NS_WRITES,\n                (identifier(proc) or \"__dynamic__\"),\n                handler_node_name,\n            ),\n            xxh3_128_hexdigest(\n                args_key.encode() if isinstance(args_key, str) else args_key\n            ),\n            effective_cache_policy.ttl,\n",
  "        cache_key = _make_cache_key(\n            effective_cache_policy, (failed_task.input,), {}, proc,\n            (CACHE_NS_WRITES, (identifier(proc) or \"__dynamic__\"), handler_node_name),\n            configurable,\n"
 ],
 [
  "libs/langgraph/langgraph/pregel/_algo.py",
  "            args_key = cache_policy.key_func(packet.arg)\n            cache_key = CacheKey(\n                (\n                    CACHE_NS_WRITES,\n                    (identifier(proc) or \"__dynamic__\"),\n                    packet.node,\n                ),\n                xxh3_128_hexdigest(\n                    args_key.encode() if isinstance(args_key, str) else args_key,\n                ),\n                cache_policy.ttl,\n",
  "            cache_key = _make_cache_key(\n                cache_policy, (packet.arg,), {}, proc,\n                (CACHE_NS_WRITES, (identifier(proc) or \"__dynamic__\"), packet.node),\n                configurable,\n"
 ],
 [
  "libs/langgraph/langgraph/pregel/_algo.py",
  "            args_key = cache_policy.key_func(*call.input[0], **call.input[1])\n            cache_key: CacheKey | None = CacheKey(\n                (\n                    CACHE_NS_WRITES,\n                    (identifier(call.func) or \"__dynamic__\"),\n                ),\n                xxh3_128_hexdigest(\n                    args_key.encode() if isinstance(args_key, str) else args_key,\n                ),\n                cache_policy.ttl,\n",
  "            cache_key: CacheKey | None = _make_cache_key(\n                cache_policy, tuple(call.input[0]), dict(call.input[1]), call.func,\n                (CACHE_NS_WRITES, (identifier(call.func) or \"__dynamic__\")),\n                configurable,\n"
 ],
 [
  "libs/langgraph/langgraph/pregel/_algo.py",
  "                        args_key = cache_policy.key_func(val)\n                        cache_key = CacheKey(\n                            (\n                                CACHE_NS_WRITES,\n                                (identifier(proc) or \"__dynamic__\"),\n                                name,\n                            ),\n                            xxh3_128_hexdigest(\n                                (\n                                    args_key.encode()\n                                    if isinstance(args_key, str)\n                                    else args_key\n                                ),\n                            ),\n                            cache_policy.ttl,\n",
  "                        cache_key = _make_cache_key(\n                            cache_policy, (val,), {}, proc,\n                            (CACHE_NS_WRITES, (identifier(proc) or \"__dynamic__\"), name),\n                            configurable,\n"
 ],
 [
  "libs/langgraph/langgraph/pregel/_algo.py",
  "        pass\n\n\n",
  "        pass\n\n\ndef _make_cache_key(\n    cache_policy: CachePolicy,\n    key_args: tuple,\n    key_kwargs: dict,\n    obj: Any,\n    base_ns: tuple,\n    configurable: dict,\n) -> CacheKey:\n    \"\"\"PROTOTYPE: one place that builds every node-cache key.\n\n    Adds the node instance's fingerprint and the run's scope to the namespace, and passes the Runtime to\n    key functions that ask for it.  With cache_policy.scope=None the namespace is unchanged (old behaviour).\"\"\"\n    runtime = configurable.get(CONFIG_KEY_RUNTIME, DEFAULT_RUNTIME)\n    if wants_runtime(cache_policy.key_func):\n        args_key = cache_policy.key_func(*key_args, runtime=runtime, **key_kwargs)\n    else:\n        args_key = cache_policy.key_func(*key_args, **key_kwargs)\n    ns = base_ns\n    scope = getattr(cache_policy, \"scope\", None)\n    if scope is not None:\n        ns = (*base_ns, node_fingerprint(obj), scope(configurable, runtime))\n    return CacheKey(\n        ns,\n        xxh3_128_hexdigest(args_key.encode() if isinstance(args_key, str) else args_key),\n        cache_policy.ttl,\n    )\n\n\n"
 ],
 [
  "libs/langgraph/langgraph/pregel/_algo.py",
  "from langgraph.managed.base import ManagedValueMapping\n",
  "from langgraph.managed.base import ManagedValueMapping\nfrom langgraph._internal._cache_scope import node_fingerprint, wants_runtime\n"
 ],
 [
  "libs/langgraph/langgraph/pregel/_loop.py",
  "    return not any(c in (INTERRUPT, ERROR) for c, _ in writes)\n",
  "    # PROTOTYPE: also skip writes that carry a tool error (ToolNode turns tool exceptions into\n    # messages with status=\"error\"); caching them replays a transient failure to every caller.\n    return not any(c in (INTERRUPT, ERROR) for c, _ in writes) and not is_error_write(\n        [v for _, v in writes]\n    )\n"
 ],
 [
  "libs/langgraph/langgraph/pregel/_loop.py",
  "from langgraph._internal._config import patch_configurable\n",
  "from langgraph._internal._config import patch_configurable\nfrom langgraph._internal._cache_scope import is_error_write\n"
 ],
 [
  "libs/langgraph/langgraph/types.py",
  "    \"\"\"Time to live for the cache entry in seconds. If `None`, the entry never expires.\"\"\"\n",
  "    \"\"\"Time to live for the cache entry in seconds. If `None`, the entry never expires.\"\"\"\n\n    scope: Callable[[dict, Any], str] | None = default_scope  # type: ignore[assignment]\n    \"\"\"PROTOTYPE: who an entry was computed for. Called with (configurable, runtime); its value and the node\n    instance's fingerprint are added to the cache namespace. Defaults to assistant, authenticated user,\n    user-supplied configurable keys and runtime context. `None` restores the old, unscoped behaviour.\"\"\"\n"
 ],
 [
  "libs/langgraph/langgraph/types.py",
  "    Defaults to hashing the input with pickle.\"\"\"\n",
  "    Defaults to hashing the input with pickle, ignoring message and tool-call ids.\n    PROTOTYPE: a key_func with a `runtime` parameter also receives the run's Runtime (context, store).\"\"\"\n"
 ],
 [
  "libs/langgraph/langgraph/types.py",
  "    key_func: KeyFuncT = default_cache_key  # type: ignore[assignment]\n",
  "    key_func: KeyFuncT = id_free_cache_key  # type: ignore[assignment]\n"
 ],
 [
  "libs/langgraph/langgraph/types.py",
  "from langgraph._internal._cache import default_cache_key\n",
  "from langgraph._internal._cache import default_cache_key\nfrom langgraph._internal._cache_scope import default_scope, id_free_cache_key\n"
 ]
]
SCOPE_MODULE = (Path(__file__).resolve().parent / "cache_scope_module.py").read_text()   # the new module, kept as a readable file

for rel, before, after in EDITS:
    p = ROOT / rel
    text = p.read_text()
    assert text.count(before) == 1, f"{rel}: expected text not found exactly once (is this LangGraph 1.3.3?)"
    p.write_text(text.replace(before, after))
(ROOT / "libs/langgraph/langgraph/_internal/_cache_scope.py").write_text(SCOPE_MODULE)
print(f"applied {len(EDITS)} edits + _cache_scope.py to {ROOT}")
