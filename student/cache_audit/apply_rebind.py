"""Prototype fix: rebind tool_call_id on replayed ToolMessages, and strip ids from Send'd tool calls.
Usage: python3 -I apply_rebind.py ~/langgraph-proto     (idempotent)"""
import sys
from pathlib import Path
root = Path(sys.argv[1]).expanduser() / "libs/langgraph/langgraph"
cs = root / "_internal/_cache_scope.py"; s = cs.read_text()
STRIP_OLD = '    if isinstance(obj, dict):\n        return {k: _strip_ids(v, depth - 1) for k, v in obj.items()}'
STRIP_NEW = '    if isinstance(obj, dict):\n        if "name" in obj and "args" in obj and "id" in obj:          # a bare tool call (Send\'d to a ToolNode)\n            obj = {k: v for k, v in obj.items() if k != "id"}\n        return {k: _strip_ids(v, depth - 1) for k, v in obj.items()}'
APPENDED = '\n\n\ndef _current_tool_calls(task_input: Any) -> list[dict] | None:\n    """The tool calls the node is answering now: a Send\'d single call, or the last AIMessage\'s tool_calls."""\n    from langchain_core.messages import AIMessage\n\n    if isinstance(task_input, dict) and isinstance(task_input.get("tool_call"), dict):\n        return [task_input["tool_call"]]\n    msgs = task_input.get("messages") if isinstance(task_input, dict) else task_input\n    if not isinstance(msgs, (list, tuple)):\n        return None\n    for m in reversed(msgs):\n        if isinstance(m, AIMessage) and m.tool_calls:\n            return list(m.tool_calls)\n    return None\n\n\ndef rebind_tool_call_ids(task_input: Any, writes: Any) -> Any | None:\n    """Rewrite tool_call_id on replayed ToolMessages to the ids of the calls being answered now.\n\n    The id-free key lets a request with fresh tool-call ids hit an entry written for an earlier call, so\n    the stored ToolMessages still answer the earlier ids. Pairs them in order with the current calls,\n    requiring the tool names to match. Returns the rewritten writes, the writes unchanged when there is\n    nothing to rebind, or None when they cannot be paired (the caller then treats the hit as a miss).\n    """\n    from langchain_core.messages import ToolMessage\n\n    found: list[ToolMessage] = []\n\n    def collect(v: Any, depth: int = 6) -> None:\n        if depth <= 0:\n            return\n        if isinstance(v, ToolMessage):\n            found.append(v)\n        elif isinstance(v, (list, tuple)) or type(v).__name__ == "deque":\n            for x in v:\n                collect(x, depth - 1)\n        elif isinstance(v, dict):\n            for x in v.values():\n                collect(x, depth - 1)\n        elif hasattr(v, "update") and not isinstance(v, type):        # Command(update=...)\n            collect(getattr(v, "update", None), depth - 1)\n\n    collect(writes)\n    if not found:\n        return writes\n    calls = _current_tool_calls(task_input)\n    if calls is None or len(calls) != len(found):\n        return None\n    new_ids: dict[int, str] = {}\n    for msg, call in zip(found, calls):\n        if msg.name and call.get("name") and msg.name != call["name"]:\n            return None\n        new_ids[id(msg)] = call.get("id")\n    if all(m.tool_call_id == new_ids[id(m)] for m in found):\n        return writes\n\n    def rewrite(v: Any, depth: int = 6) -> Any:\n        if depth <= 0:\n            return v\n        if isinstance(v, ToolMessage) and id(v) in new_ids:\n            # new call id; drop the stored message id so add_messages assigns a fresh one\n            return v.model_copy(update={"tool_call_id": new_ids[id(v)], "id": None})\n        if isinstance(v, tuple):\n            return tuple(rewrite(x, depth - 1) for x in v)\n        if isinstance(v, list):\n            return [rewrite(x, depth - 1) for x in v]\n        if type(v).__name__ == "deque":\n            return type(v)(rewrite(x, depth - 1) for x in v)\n        if isinstance(v, dict):\n            return {k: rewrite(x, depth - 1) for k, x in v.items()}\n        if hasattr(v, "update") and hasattr(v, "_replace"):\n            return v._replace(update=rewrite(v.update, depth - 1))\n        if type(v).__name__ == "Command":\n            import dataclasses\n            return dataclasses.replace(v, update=rewrite(v.update, depth - 1))\n        return v\n\n    return rewrite(writes)\n'
if "def rebind_tool_call_ids" in s:
    print("  _cache_scope.py: already patched")
else:
    assert s.count(STRIP_OLD) == 1, "_strip_ids text not found"
    s = s.replace(STRIP_OLD, STRIP_NEW).rstrip("\n") + APPENDED
    cs.write_text(s); print("  _cache_scope.py: patched")
lp = root / "pregel/_loop.py"; s = lp.read_text()
if "rebind_tool_call_ids" in s:
    print("  _loop.py: already patched")
else:
    for get in ("self.cache.get(tuple(cached))", "(await self.cache.aget(tuple(cached)))"):
        old = f"""            for key, values in {get}.items():
                task = cached[key]
                task.writes.extend(values)
                matched.append(task)"""
        new = f"""            for key, values in {get}.items():
                task = cached[key]
                values = rebind_tool_call_ids(task.input, values)
                if values is None:      # replayed tool results cannot answer the current calls: run the node
                    continue
                task.writes.extend(values)
                matched.append(task)"""
        assert s.count(old) == 1, get; s = s.replace(old, new)
    old = "from langgraph._internal._cache_scope import is_error_write\n"
    assert s.count(old) == 1, "import line not found"
    s = s.replace(old, "from langgraph._internal._cache_scope import is_error_write, rebind_tool_call_ids\n")
    lp.write_text(s); print("  _loop.py: patched")
