"""Prototype: fingerprint a compiled subgraph node by its own nodes, so two different subgraphs added under the
same node name do not share cache entries.  Usage: python3 -I apply_subgraph_fp.py ~/langgraph-proto (idempotent)"""
import sys
from pathlib import Path
p = Path(sys.argv[1]).expanduser() / "libs/langgraph/langgraph/_internal/_cache_scope.py"; s = p.read_text()
old = '''    parts: list = [type(obj).__qualname__]
    tools = getattr(obj, "tools_by_name", None)                  # ToolNode: which tools it holds'''
new = '''    parts: list = [type(obj).__qualname__]
    from langgraph.pregel import Pregel
    if isinstance(obj, Pregel):                                  # a compiled subgraph: identify it by its own nodes
        return _h(parts + [f"{name}={node_fingerprint(node)}" for name, node in sorted(obj.nodes.items())])
    tools = getattr(obj, "tools_by_name", None)                  # ToolNode: which tools it holds'''
if new in s: print("  _cache_scope.py: already applied")
else:
    assert s.count(old) == 1, "anchor not found"; p.write_text(s.replace(old, new)); print("  _cache_scope.py: applied")
