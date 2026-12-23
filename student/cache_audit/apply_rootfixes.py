"""Prototype root-cause fixes for three bug classes that keyprobe2's conversation/collision tests found
(the classes of LangGraph issues #9671, #10148 and #10174):
  1. key freezing keeps container types, so {} / [] / () do not share an entry
  2. writes of a task that resumed from interrupt() are never cached
  3. an @entrypoint's key includes the thread's saved `previous` value
Usage: python3 -I apply_rootfixes.py ~/langgraph-proto   (idempotent; after apply_prototype.py and apply_rebind.py)"""
import sys
from pathlib import Path
R = Path(sys.argv[1]).expanduser() / "libs/langgraph/langgraph"
EDITS = [
("_internal/_cache.py",
'''    elif isinstance(obj, Mapping):
        # sort keys so {"a":1,"b":2} == {"b":2,"a":1}
        return tuple(sorted((k, _freeze(v, depth - 1)) for k, v in obj.items()))
    elif isinstance(obj, Sequence):
        return tuple(_freeze(x, depth - 1) for x in obj)''',
'''    elif isinstance(obj, Mapping):
        # sort keys so {"a":1,"b":2} == {"b":2,"a":1}
        # PROTOTYPE: tag the container type, so {} / [] / () (and a dict vs a list of pairs) do not collide
        return ("__mapping__", tuple(sorted((k, _freeze(v, depth - 1)) for k, v in obj.items())))
    elif isinstance(obj, Sequence):
        return ("__sequence__", type(obj).__name__, tuple(_freeze(x, depth - 1) for x in obj))'''),
("_internal/_cache.py",
'''    if isinstance(obj, Hashable) or depth <= 0:
        # already hashable, no need to freeze
        return obj''',
'''    if isinstance(obj, tuple) and depth > 0:
        # PROTOTYPE: tuples are hashable but must not equal the frozen form of a list or dict
        return ("__tuple__", tuple(_freeze(x, depth - 1) for x in obj))
    if isinstance(obj, Hashable) or depth <= 0:
        # already hashable, no need to freeze
        return obj'''),
("pregel/_loop.py",
'''    return not any(c in (INTERRUPT, ERROR) for c, _ in writes) and not is_error_write(''',
'''    # PROTOTYPE: and never writes of a task that resumed from an interrupt (they carry one thread's human
    # decision, and a hit would skip another thread's interrupt or override its Command(resume=...)).
    return not any(c in (INTERRUPT, ERROR, RESUME) for c, _ in writes) and not is_error_write('''),
("pregel/_algo.py",
'''    base_ns: tuple,
    configurable: dict,
) -> CacheKey:''',
'''    base_ns: tuple,
    configurable: dict,
    previous: Any = None,
) -> CacheKey:'''),
("pregel/_algo.py",
'''    ns = base_ns
    scope = getattr(cache_policy, "scope", None)''',
'''    if previous is not None:
        # PROTOTYPE: an @entrypoint reads the thread's saved `previous` value; key on it as well, so a turn is
        # not answered with another thread's (or an earlier turn's) result.
        import pickle
        from langgraph._internal._cache import _freeze
        try:
            extra = pickle.dumps(_freeze(previous), protocol=5)
        except Exception:
            extra = repr(previous).encode()
        args_key = (args_key.encode() if isinstance(args_key, str) else args_key) + b"\\x00previous:" + extra
    ns = base_ns
    scope = getattr(cache_policy, "scope", None)'''),
("pregel/_algo.py",
'''                            (CACHE_NS_WRITES, (identifier(proc) or "__dynamic__"), name),
                            configurable,
                        )''',
'''                            (CACHE_NS_WRITES, (identifier(proc) or "__dynamic__"), name),
                            configurable,
                            previous=checkpoint["channel_values"].get(PREVIOUS, None),
                        )'''),
]
for f, old, new in EDITS:
    p = R / f; s = p.read_text()
    if new in s:
        print(f"  {f}: already applied"); continue
    assert s.count(old) == 1, f"{f}: anchor not found: {old.splitlines()[0][:60]!r}"
    p.write_text(s.replace(old, new)); print(f"  {f}: applied")
