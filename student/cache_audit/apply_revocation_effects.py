"""Prototype: revocation and effect replay.
  1. scope = (user part, rest); permissions (langgraph_auth_permissions) are part of the scope
  2. clear_cache(nodes, user=...) clears one user's entries only
  3. rebinding recognises a list of tool calls (create_agent's tools node)
  4. a ToolNode result is cached only if every tool in it is marked metadata={"cacheable": True}
Usage: python3 -I apply_revocation_effects.py ~/langgraph-proto   (idempotent; after the other apply_*.py)"""
import sys
from pathlib import Path
R = Path(sys.argv[1]).expanduser() / "libs/langgraph/langgraph"
TOOLS_CACHEABLE = '''

def tools_cacheable(proc: Any, writes: Any) -> bool:
    """PROTOTYPE (effect replay): a ToolNode's results are cached only for tools marked read-only.

    A cache hit skips the tool, so caching a tool with a side effect (delete, send, pay) replays its old
    confirmation without doing the work again, even when the key is exactly right. A tool opts in with
    metadata={"cacheable": True} (e.g. @tool(..., metadata=...) or tool.metadata = {...}). Nodes that are not
    ToolNodes are unaffected."""
    from langchain_core.messages import ToolMessage
    from langgraph.pregel._read import PregelNode
    from langgraph._internal._runnable import RunnableSeq

    obj = proc.bound if isinstance(proc, PregelNode) else proc
    if isinstance(obj, RunnableSeq):
        obj = obj.steps[0]
    tools = getattr(obj, "tools_by_name", None)
    if not isinstance(tools, dict):
        return True
    names: list = []
    stack = [writes]
    while stack:
        v = stack.pop()
        if isinstance(v, ToolMessage):
            names.append(v.name)
        elif isinstance(v, (list, tuple, set)) or type(v).__name__ == "deque":
            stack.extend(v)
        elif isinstance(v, dict):
            stack.extend(v.values())
        elif type(v).__name__ == "Command":
            stack.append(getattr(v, "update", None))
    return all((getattr(tools.get(n), "metadata", None) or {}).get("cacheable") is True for n in names)
'''
EDITS = [
("_internal/_cache_scope.py", '''_NOISE = {"thread_id", "checkpoint_id", "checkpoint_ns", "checkpoint_map", "run_id", "langgraph_request_id",
          "graph_id", "langgraph_auth_permissions", "langgraph_auth_user"}''',
'''_NOISE = {"thread_id", "checkpoint_id", "checkpoint_ns", "checkpoint_map", "run_id", "langgraph_request_id",
          "graph_id", "langgraph_auth_user"}
# PROTOTYPE (revocation): langgraph_auth_permissions is no longer noise. LangGraph Server puts the caller's
# permissions there, so a revoked permission changes the scope and the old entry is not reused.
_USER_KEYS = ("langgraph_auth_user_id", "user_id")


def user_of(configurable: dict) -> Any:
    return next((configurable[k] for k in _USER_KEYS if (configurable or {}).get(k) is not None), None)


def user_part(user: Any) -> str:
    """First scope element: who the entry belongs to, so one user's entries can be cleared by prefix."""
    return "user:" + (_h(str(user)) if user is not None else "anonymous")''', 1),
("_internal/_cache_scope.py", '''def default_scope(configurable: dict, runtime: Any) -> str:''',
 '''def default_scope(configurable: dict, runtime: Any) -> tuple[str, str]:''', 1),
("_internal/_cache_scope.py", '''    conf = {k: v for k, v in (configurable or {}).items()
            if not k.startswith("__") and k not in _NOISE}
    context = getattr(runtime, "context", None)
    return _h(sorted(conf.items(), key=lambda kv: kv[0]), context)''',
'''    conf = {k: v for k, v in (configurable or {}).items()
            if not k.startswith("__") and k not in _NOISE}
    if isinstance(conf.get("langgraph_auth_permissions"), (list, tuple, set)):
        conf["langgraph_auth_permissions"] = sorted(map(str, conf["langgraph_auth_permissions"]))
    context = getattr(runtime, "context", None)
    # two namespace elements: (user, everything else), so clear_cache(user=...) can clear one user's entries
    return user_part(user_of(configurable)), _h(sorted(conf.items(), key=lambda kv: kv[0]), context)''', 1),
("_internal/_cache_scope.py", '''    if isinstance(task_input, dict) and isinstance(task_input.get("tool_call"), dict):
        return [task_input["tool_call"]]''',
'''    if isinstance(task_input, dict) and isinstance(task_input.get("tool_call"), dict):
        return [task_input["tool_call"]]
    if isinstance(task_input, (list, tuple)) and task_input and all(
        isinstance(c, dict) and "name" in c and "args" in c for c in task_input
    ):                                                            # a list of tool calls (create_agent's tools node)
        return list(task_input)''', 1),
("pregel/_algo.py", '''        ns = (*base_ns, node_fingerprint(obj), scope(configurable, runtime))''',
'''        s = scope(configurable, runtime)
        ns = (*base_ns, node_fingerprint(obj), *(s if isinstance(s, tuple) else (s,)))''', 1),
("pregel/main.py", '''    def clear_cache(self, nodes: Sequence[str] | None = None) -> None:''',
 '''    def clear_cache(self, nodes: Sequence[str] | None = None, user: Any = None) -> None:''', 1),
("pregel/main.py", '''    async def aclear_cache(self, nodes: Sequence[str] | None = None) -> None:''',
 '''    async def aclear_cache(self, nodes: Sequence[str] | None = None, user: Any = None) -> None:''', 1),
("pregel/main.py", '''                namespaces.append(
                    (
                        CACHE_NS_WRITES,
                        (identifier(self.nodes[node]) or "__dynamic__"),
                        node,
                    ),
                )''',
'''                namespaces.append(
                    (
                        CACHE_NS_WRITES,
                        (identifier(self.nodes[node]) or "__dynamic__"),
                        node,
                    )
                    # PROTOTYPE: clear_cache(user=...) clears only that user's entries (revocation)
                    + (() if user is None else (node_fingerprint(self.nodes[node]), user_part(user))),
                )''', 2),
("pregel/main.py", '''from langgraph._internal._config import''',
 '''from langgraph._internal._cache_scope import node_fingerprint, user_part\nfrom langgraph._internal._config import''', 1),
("pregel/_loop.py", '''        task = self.tasks.get(task_id)
        if task is None or task.cache_key is None or not _cacheable(writes):
            return''',
'''        task = self.tasks.get(task_id)
        if task is None or task.cache_key is None or not _cacheable(writes):
            return
        if not tools_cacheable(task.proc, writes):   # PROTOTYPE: side-effecting tools are never cached
            return''', 2),
("pregel/_loop.py", '''from langgraph._internal._cache_scope import is_error_write, rebind_tool_call_ids\n''',
 '''from langgraph._internal._cache_scope import is_error_write, rebind_tool_call_ids, tools_cacheable\n''', 1),
]
for f, old, new, count in EDITS:
    p = R / f; s = p.read_text()
    if new in s:
        print(f"  {f}: already applied"); continue
    assert s.count(old) == count, f"{f}: anchor found {s.count(old)} times, expected {count}: {old.splitlines()[0][:60]!r}"
    p.write_text(s.replace(old, new)); print(f"  {f}: applied")
p = R / "_internal/_cache_scope.py"; s = p.read_text()
if "def tools_cacheable" in s: print("  tools_cacheable: already applied")
else: p.write_text(s.rstrip("\n") + "\n" + TOOLS_CACHEABLE); print("  tools_cacheable: applied")
