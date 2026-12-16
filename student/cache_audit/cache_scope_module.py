"""Prototype: bind node-cache entries to the authority and the agent they were computed for.

Used by pregel/_algo.py when building a CacheKey.  The namespace becomes
    (CACHE_NS_WRITES, identifier, node_name, node_fingerprint, scope)
so the first three elements are unchanged (clear_cache(nodes) still works, by prefix) and two are added:
  node_fingerprint : which node INSTANCE produced the entry (code, closure, partial args, bound tools)
  scope            : who it was computed for (assistant, authenticated user, run configuration, runtime context)
"""
from __future__ import annotations

import dis
import functools
import hashlib
import inspect
import pickle
from typing import Any

from langgraph._internal._cache import _freeze

# configurable keys that change on every run or are internal: never part of the scope
_NOISE = {"thread_id", "checkpoint_id", "checkpoint_ns", "checkpoint_map", "run_id", "langgraph_request_id",
          "graph_id", "langgraph_auth_permissions", "langgraph_auth_user"}


def _h(*parts: Any) -> str:
    m = hashlib.sha256()
    for p in parts:
        try:
            b = pickle.dumps(_freeze(p), protocol=5)
        except Exception:
            b = repr(p).encode()
        m.update(b); m.update(b"\x00")
    return m.hexdigest()[:16]


def default_scope(configurable: dict, runtime: Any) -> str:
    """Scope = everything per-run that could change the answer, minus per-run noise.

    Includes assistant_id and the authenticated user (LangGraph Server sets both), every other user-supplied
    configurable key (e.g. tenant, system_prompt, user_id), and the runtime context."""
    conf = {k: v for k, v in (configurable or {}).items()
            if not k.startswith("__") and k not in _NOISE}
    context = getattr(runtime, "context", None)
    return _h(sorted(conf.items(), key=lambda kv: kv[0]), context)


_IMMUTABLE = (str, bytes, int, float, bool, type(None))


def _stable(value: Any) -> Any:
    """Captured value as configuration: immutable values by content, mutable objects (lists, dicts, counters,
    clients) by type only, since their contents are state that changes between calls."""
    if isinstance(value, _IMMUTABLE):
        return value if not isinstance(value, (str, bytes)) else value[:2000]
    if isinstance(value, (tuple, frozenset)) and all(isinstance(v, _IMMUTABLE) for v in value):
        return value
    if callable(value):
        return getattr(value, "__qualname__", type(value).__qualname__)
    return type(value).__qualname__


def _code_fingerprint(fn: Any) -> list:
    out: list = []
    if isinstance(fn, functools.partial):
        return [_code_fingerprint(fn.func), repr(fn.args), repr(sorted(fn.keywords.items()))]
    fn = getattr(fn, "__func__", fn)
    code = getattr(fn, "__code__", None)
    if code is not None:
        out += [code.co_code, repr(code.co_consts)]
        # captured values identify the instance (e.g. a factory's system prompt), but a variable the
        # function itself rebinds (`nonlocal counter; counter += 1`) is state, not configuration: skip it
        rebound = {ins.argval for ins in dis.get_instructions(code) if ins.opname == "STORE_DEREF"}
        for name, cell in zip(code.co_freevars, getattr(fn, "__closure__", None) or ()):
            if name in rebound:
                continue
            try:
                out.append((name, _stable(cell.cell_contents)))
            except ValueError:
                out.append((name, "<empty>"))
    else:
        try:
            out.append(inspect.getsource(type(fn)))
        except Exception:
            out.append(type(fn).__qualname__)
    return out


_FP_MEMO: dict[int, tuple[Any, str]] = {}


def node_fingerprint(obj: Any) -> str:
    """Identify the node instance, not just its function name (computed once per node object)."""
    hit = _FP_MEMO.get(id(obj))
    if hit is not None and hit[0] is obj:
        return hit[1]
    fp = _node_fingerprint(obj)
    _FP_MEMO[id(obj)] = (obj, fp)
    return fp


def _node_fingerprint(obj: Any) -> str:
    from langgraph._internal._runnable import RunnableCallable, RunnableSeq
    from langgraph.pregel._read import PregelNode

    if isinstance(obj, PregelNode):
        obj = obj.bound
    if isinstance(obj, RunnableSeq):
        obj = obj.steps[0]
    parts: list = [type(obj).__qualname__]
    tools = getattr(obj, "tools_by_name", None)                  # ToolNode: which tools it holds
    if isinstance(tools, dict):
        for name in sorted(tools):
            t = tools[name]
            parts += [name, _code_fingerprint(getattr(t, "func", None) or getattr(t, "coroutine", None) or t)]
    if isinstance(obj, RunnableCallable):
        parts += _code_fingerprint(obj.func)
    else:
        parts += _code_fingerprint(obj)
    return _h(parts)


def _strip_message(m: Any) -> Any:
    """A message without the identifiers that change on every turn."""
    tool_calls = getattr(m, "tool_calls", None)
    return (
        type(m).__name__,
        getattr(m, "content", None),
        getattr(m, "name", None),
        tuple((tc.get("name"), _freeze(tc.get("args"))) for tc in tool_calls) if tool_calls else (),
        getattr(m, "status", None),
    )


def _strip_ids(obj: Any, depth: int = 10) -> Any:
    from langchain_core.messages import BaseMessage

    if depth <= 0:
        return obj
    if isinstance(obj, BaseMessage):
        return _strip_message(obj)
    if isinstance(obj, dict):
        return {k: _strip_ids(v, depth - 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return type(obj)(_strip_ids(v, depth - 1) for v in obj) if not hasattr(obj, "_fields") else obj
    return obj


def id_free_cache_key(*args: Any, **kwargs: Any) -> bytes:
    """Default key without message and tool-call ids: identical requests hit even with fresh ids."""
    return pickle.dumps((_freeze(_strip_ids(args)), _freeze(_strip_ids(kwargs))), protocol=5, fix_imports=False)


def wants_runtime(key_func: Any) -> bool:
    try:
        return "runtime" in inspect.signature(key_func).parameters
    except (TypeError, ValueError):
        return False


def is_error_write(value: Any) -> bool:
    """True if the writes contain a message ToolNode marked as an error."""
    stack = [value]
    while stack:
        v = stack.pop()
        if getattr(v, "status", None) == "error":
            return True
        if isinstance(v, (list, tuple, set)) or type(v).__name__ == "deque":
            stack.extend(v)
        elif isinstance(v, dict):
            stack.extend(v.values())
    return False
