"""Does patch v2 reject a tampered cache entry?  Run from libs/prebuilt (with v1 + v2 applied).
The attacker edits the cache file directly (no key): replaces the secret inside the stored entry."""
import json, sqlite3, tempfile
from pathlib import Path
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.cache.sqlite import SqliteCache
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.security import (Effect, Principal, ResourceArg, cedar_security, effects, with_principal)
from langgraph.types import CachePolicy

W = Path(tempfile.mkdtemp(prefix="tamper2_")); S = W / "a.txt"; S.write_text("ALICE-SECRET-CANARY\n"); SP = str(S.resolve())
OLD, NEW = b"ALICE-SECRET-CANARY", b"EVIL!-SECRET-CANARY"      # same length keeps the encoding valid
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

db = W / "cache.sqlite"; g, s = build(SqliteCache(path=str(db)))
print("1 legit call             :", call(g, s))
g, s = build(SqliteCache(path=str(db)))
print("2 repeat (cache hit)     :", call(g, s), "(expect cedar=0: caching still works)")

plain = JsonPlusSerializer(); con = sqlite3.connect(str(db)); edited = 0
for rowid, enc, val in con.execute("SELECT rowid, encoding, val FROM cache").fetchall():
    outer = plain.loads_typed((enc, val))
    if isinstance(outer, dict) and OLD in bytes(outer.get("raw", b"")):
        outer["raw"] = bytes(outer["raw"]).replace(OLD, NEW)            # attacker edit, MAC left as is
        e2, v2 = plain.dumps_typed(outer); con.execute("UPDATE cache SET encoding=?, val=? WHERE rowid=?", (e2, v2, rowid)); edited += 1
    elif OLD in bytes(val):                                              # unsigned (unpatched) layout
        con.execute("UPDATE cache SET val=? WHERE rowid=?", (bytes(val).replace(OLD, NEW), rowid)); edited += 1
con.commit(); print("3 entries edited on disk :", edited)

g, s = build(SqliteCache(path=str(db)))
out, ced = call(g, s)
print(f"4 call after edit        : cedar={ced} served_tampered={NEW.decode() in out} -> {out[:50]}")
print("   expected with v2: cedar=1, served_tampered=False (bad MAC => miss => Cedar runs)")
