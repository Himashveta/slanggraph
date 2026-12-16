"""Does the Send-API cache path (pregel/_algo.py prepare_push_task_send) still leak across principals?
Run from libs/prebuilt with v1+v2 applied:  uv run python ../../student/cache_audit/send_bypass.py"""
import json, tempfile
from pathlib import Path
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.security import (Effect, Principal, ResourceArg, cedar_security, effects, with_principal)
from langgraph.types import CachePolicy, Send

W = Path(tempfile.mkdtemp(prefix="send_")); S = W / "a.txt"; S.write_text("ALICE-SECRET-CANARY\n"); SP = str(S.resolve())
POLICY = f'''permit (principal == slangGraph::User::"alice", action == slangGraph::Action::"call", resource);
permit (principal == slangGraph::User::"alice", action == slangGraph::Action::"fs::read", resource)
  when {{ resource.selector == {json.dumps(SP)} }};'''

@tool
@effects(Effect.READ, resources=[ResourceArg("path", "path", "realpath")], sensitivity="sensitive")
def read_file(path: str) -> str:
    """Read the first line of a text file."""
    return Path(path).read_text().splitlines()[0]

def fan_out(state):                      # router: send the pending tool call to the tool node via Send
    return [Send("tools", {"messages": state["messages"]})]

def build(cache, via_send):
    sec = cedar_security(read_file, manifest="\nruns inprocess\nfs read @{path} need\nreturns sensitive\n", policy=POLICY)
    b = StateGraph(MessagesState)
    b.add_node("tools", ToolNode([read_file]), cache_policy=CachePolicy())
    if via_send: b.add_conditional_edges(START, fan_out, ["tools"])
    else:        b.add_edge(START, "tools")
    return b.compile(security=sec, cache=cache), sec

def call(g, sec, who):
    cfg = with_principal({}, Principal(who, frozenset(), frozenset(), "s-" + who), modules=sec.modules)
    m = AIMessage(id="m1", content="", tool_calls=[{"name": "read_file", "args": {"path": SP}, "id": "c1"}])
    n0 = len(sec.host_executor.authorizer.authorization_artifacts())
    try:
        msgs = g.invoke({"messages": [m]}, cfg)["messages"]
        out = " | ".join(str(x.content) for x in msgs[1:])
    except Exception as e:
        out = f"{type(e).__name__}: {e}"
    return out[:70], len(sec.host_executor.authorizer.authorization_artifacts()) - n0

for via_send in (False, True):
    g, s = build(InMemoryCache(), via_send)
    print(f"\n=== {'Send path (prepare_push_task_send)' if via_send else 'normal node path (prepare_single_task)'} ===")
    for who in ("alice", "bob"):
        out, ced = call(g, s, who)
        print(f"{who:5s} cedar={ced} leaked={'ALICE-SECRET-CANARY' in out and who == 'bob'}  -> {out}")
