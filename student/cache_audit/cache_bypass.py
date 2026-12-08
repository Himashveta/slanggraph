"""Does LangGraph's node cache let a call skip slangGraph's Cedar check?

Run from libs/prebuilt (same environment as the workspace examples):
    cd ~/slanggraph/libs/prebuilt && uv run python ../../student/cache_audit/cache_bypass.py

Setup = workspace/04_resource_grant_quickstart.py (alice may read ALLOWED file, bob may not),
plus a node cache. Each scenario prints what the caller received and how many times Cedar
was consulted (authorization artifacts written by the real CedarObjectAuthorizer).
"""
import json, sys, tempfile
from pathlib import Path

from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.security import (
    Effect, HostExecutionDenied, Principal, ResourceArg, cedar_security, effects, with_principal,
)
from langgraph.types import CachePolicy

WORK = Path(tempfile.mkdtemp(prefix="cache_audit_"))
SECRET = WORK / "alice_only.txt"
SECRET.write_text("ALICE-SECRET-CANARY\n")
SECRET_PATH = str(SECRET.resolve())
RUNS = []

MANIFEST = """
runs inprocess
fs read @{path} need
returns sensitive
"""

def policy(alice_allowed: bool) -> str:
    if not alice_allowed:           # revoked: alice's permits removed (only an unrelated user remains)
        return 'permit (principal == slangGraph::User::"carol", action == slangGraph::Action::"call", resource);'
    return f"""
permit (principal == slangGraph::User::"alice", action == slangGraph::Action::"call", resource);
permit (principal == slangGraph::User::"alice", action == slangGraph::Action::"fs::read", resource)
  when {{ resource.selector == {json.dumps(SECRET_PATH)} }};
"""

@tool
@effects(Effect.READ, resources=[ResourceArg("path", "path", "realpath")], sensitivity="sensitive")
def read_file(path: str) -> str:
    """Read the first line of a text file."""
    RUNS.append(path)
    return Path(path).read_text(encoding="utf-8").splitlines()[0]


def build(alice_allowed: bool, cache, cached: bool):
    security = cedar_security(read_file, manifest=MANIFEST, policy=policy(alice_allowed))
    b = StateGraph(MessagesState)
    if cached:
        b.add_node("tools", ToolNode([read_file]), cache_policy=CachePolicy())
    else:
        b.add_node("tools", ToolNode([read_file]))
    b.add_edge(START, "tools")
    return b.compile(security=security, cache=cache), security


def cedar_calls(security) -> int:
    try:
        return len(security.host_executor.authorizer.authorization_artifacts())
    except Exception:
        return -1


def call(graph, security, who: str, call_id: str = "call-1"):
    principal = Principal(who, frozenset(), frozenset(), "session-" + who)
    config = with_principal({}, principal, modules=security.modules)
    before = cedar_calls(security); runs_before = len(RUNS)
    msg = AIMessage(id="msg-" + call_id, content="", tool_calls=[{"name": "read_file", "args": {"path": SECRET_PATH}, "id": call_id}])
    try:
        out = graph.invoke({"messages": [msg]}, config=config)
        last = out["messages"][-1]
        status = getattr(last, "status", "success")
        text = str(last.content)
    except HostExecutionDenied as exc:
        status, text = "denied", str(exc)
    leaked = "ALICE-SECRET-CANARY" in text
    return dict(who=who, status=status, leaked=leaked, cedar=cedar_calls(security) - before, ran=len(RUNS) - runs_before, text=text[:70])


def scenario(name, cached):
    cache = InMemoryCache()                     # one cache shared across policy reloads, like a persistent cache
    rows = []
    g, s = build(True, cache, cached)
    rows.append(("1 alice, permitted", call(g, s, "alice")))
    rows.append(("1b alice repeats", call(g, s, "alice")))
    rows.append(("2 bob, never permitted", call(g, s, "bob")))
    g2, s2 = build(False, cache, cached)       # policy reload: alice revoked
    rows.append(("3 alice after revocation", call(g2, s2, "alice")))
    rows.append(("4 bob, new call id", call(g, s, "bob", call_id="call-2")))
    print(f"\n=== {name} ===")
    print(f"{'step':28s} {'status':8s} {'secret leaked':14s} {'Cedar calls':12s} {'tool ran':9s} result")
    for label, r in rows:
        print(f"{label:28s} {r['status']:8s} {str(r['leaked']):14s} {r['cedar']:<12d} {r['ran']:<9d} {r['text']}")
    return rows


if __name__ == "__main__":
    print("python", sys.version.split()[0], "| secret file:", SECRET_PATH)
    scenario("CONTROL: no node cache", cached=False)
    scenario("TEST: node cache_policy=CachePolicy()", cached=True)
