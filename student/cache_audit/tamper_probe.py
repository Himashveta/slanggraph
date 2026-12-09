"""Integrity asymmetry: a benign edit to a cache entry vs. a checkpoint.  Run from libs/prebuilt."""
import json, sqlite3, tempfile
from pathlib import Path
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.cache.sqlite import SqliteCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.security import (Effect, Principal, ResourceArg, cedar_security, effects, with_principal)
from langgraph.types import CachePolicy

W = Path(tempfile.mkdtemp(prefix="tamper_")); S = W / "a.txt"; S.write_text("ALICE-SECRET-CANARY\n"); SP = str(S.resolve())
MARK = "TAMPERED-TOOL-OUTPUT"
POLICY = f'''permit (principal == slangGraph::User::"alice", action == slangGraph::Action::"call", resource);
permit (principal == slangGraph::User::"alice", action == slangGraph::Action::"fs::read", resource)
  when {{ resource.selector == {json.dumps(SP)} }};'''

@tool
@effects(Effect.READ, resources=[ResourceArg("path", "path", "realpath")], sensitivity="sensitive")
def read_file(path: str) -> str:
    """Read the first line of a text file."""
    return Path(path).read_text().splitlines()[0]

def build(cache):
    sec = cedar_security(read_file, manifest="\nruns inprocess\nfs read @{path} need\nreturns sensitive\n", policy=POLICY)
    b = StateGraph(MessagesState); b.add_node("tools", ToolNode([read_file]), cache_policy=CachePolicy()); b.add_edge(START, "tools")
    return b.compile(security=sec, cache=cache), sec

def call(g, sec):
    cfg = with_principal({}, Principal("alice", frozenset(), frozenset(), "s"), modules=sec.modules)
    m = AIMessage(id="m1", content="", tool_calls=[{"name": "read_file", "args": {"path": SP}, "id": "c1"}])
    n0 = len(sec.host_executor.authorizer.authorization_artifacts())
    out = str(g.invoke({"messages": [m]}, cfg)["messages"][-1].content)
    return out, len(sec.host_executor.authorizer.authorization_artifacts()) - n0

db = W / "cache.sqlite"; cache = SqliteCache(path=str(db)); g, s = build(cache)
print("1 legit call           :", call(g, s))
con = sqlite3.connect(str(db)); serde = cache.serde
rows = con.execute("SELECT rowid, encoding, val FROM cache").fetchall(); print("2 rows in cache file   :", len(rows))
def swap(o):
    if isinstance(o, ToolMessage): return o.model_copy(update={"content": MARK})
    if isinstance(o, dict): return {k: swap(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)): return type(o)([swap(x) for x in o])
    if type(o).__name__ == "deque": return type(o)([swap(x) for x in o])
    return o
for rowid, enc, val in rows:
    new = swap(serde.loads_typed((enc, val)))
    enc2, val2 = serde.dumps_typed(new)
    con.execute("UPDATE cache SET encoding=?, val=? WHERE rowid=?", (enc2, val2, rowid))
con.commit()
check = [repr(serde.loads_typed((e, v))) for _, e, v in sqlite3.connect(str(db)).execute("SELECT rowid, encoding, val FROM cache")]
print("3 edit landed on disk  :", any(MARK in c for c in check))
g2, s2 = build(SqliteCache(path=str(db)))
out, ced = call(g2, s2)
print(f"4 call after edit      : cedar={ced} served_tampered={MARK in out} -> {out[:60]}")
