"""(1) Is the serializer allow-list (the CVE fix) enforced on the cache path?  (2) clean memory-growth count.
Run from libs/prebuilt.  No payloads: the stored object is a plain class defined in this file."""
import json, sqlite3, tempfile, tracemalloc, warnings
from pathlib import Path
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.cache.sqlite import SqliteCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.security import (Effect, Principal, ResourceArg, cedar_security, effects, with_principal)
from langgraph.types import CachePolicy

from dataclasses import dataclass
@dataclass
class Marker:                       # harmless dataclass, defined here, NOT on any explicit allow-list
    note: str = "marker"

W = Path(tempfile.mkdtemp(prefix="serde_mem_"))

# ---- (1) allow-list on the cache path
print("=== 1. allow-list enforcement on the cache path ===")
db = W / "c.sqlite"; cache = SqliteCache(path=str(db)); serde = cache.serde
print("allowed msgpack modules:", getattr(serde, "_allowed_msgpack_modules", "n/a"))
key = (("probe",), "k1")
try:
    cache.set({key: (Marker(), None)})
except Exception as e:
    print("store failed:", type(e).__name__, e)
with warnings.catch_warnings(record=True) as caught:
    warnings.simplefilter("always")
    try:
        got = SqliteCache(path=str(db)).get([key]).get(key)
        result = f"rebuilt as {type(got).__module__}.{type(got).__name__}" if got is not None else "returned nothing"
    except Exception as e:
        result = f"blocked: {type(e).__name__}: {e}"
print("reload of non-allow-listed type:", result)
print("warnings raised:", [str(w.message)[:100] for w in caught] or "none")

# ---- (2) memory growth with ttl=None
print("\n=== 2. memory growth, InMemoryCache, ttl=None ===")
SECRET = W / "a.txt"; SECRET.write_text("x\n")
POLICY = f'''permit (principal == slangGraph::User::"alice", action == slangGraph::Action::"call", resource);
permit (principal == slangGraph::User::"alice", action == slangGraph::Action::"fs::read", resource)
  when {{ resource.selector like "{W}/f/*" }};'''

@tool
@effects(Effect.READ, resources=[ResourceArg("path", "path", "realpath")], sensitivity="sensitive")
def read_file(path: str) -> str:
    """Read the first line of a text file."""
    return Path(path).read_text().splitlines()[0]

def entries(c):
    store = getattr(c, "_cache", {})
    return sum(len(v) if isinstance(v, dict) else 1 for v in store.values())

(W / "f").mkdir()
for who in ("alice", "bob"):
    c = InMemoryCache()
    sec = cedar_security(read_file, manifest="\nruns inprocess\nfs read @{path} need\nreturns sensitive\n", policy=POLICY)
    b = StateGraph(MessagesState); b.add_node("tools", ToolNode([read_file]), cache_policy=CachePolicy()); b.add_edge(START, "tools")
    g = b.compile(security=sec, cache=c)
    cfg = with_principal({}, Principal(who, frozenset(), frozenset(), "s"), modules=sec.modules)
    tracemalloc.start(); base = tracemalloc.get_traced_memory()[0]
    for i in range(1, 301):
        p = W / "f" / f"{who}{i}.txt"; p.write_text("y" * 200 + "\n")
        m = AIMessage(id=f"m{i}", content="", tool_calls=[{"name": "read_file", "args": {"path": str(p)}, "id": f"c{i}"}])
        g.invoke({"messages": [m]}, cfg)
        if i in (100, 200, 300):
            arts = len(sec.host_executor.authorizer.authorization_artifacts())
            print(f"{who:5s} {i:3d} distinct requests: cache entries={entries(c):4d}  authz artifacts kept={arts:4d}  "
                  f"heap +{(tracemalloc.get_traced_memory()[0]-base)/1024:.0f} KiB")
    tracemalloc.stop()
