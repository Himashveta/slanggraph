"""Cross-context replay across LangGraph reuse paths that are not yet tested.
Run from libs/prebuilt:  uv run python ../../student/cache_audit/replay_matrix.py --label NAME"""
import inspect, json, sys, tempfile, time
from dataclasses import dataclass
from pathlib import Path
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.security import (Effect, Principal, ResourceArg, cedar_security, effects, with_principal)
from langgraph.types import CachePolicy

LABEL = sys.argv[sys.argv.index("--label") + 1] if "--label" in sys.argv else "run"
W = Path(tempfile.mkdtemp(prefix="replay_")); S = W / "a.txt"; S.write_text("ALICE-SECRET-CANARY\n"); SP = str(S.resolve())
CANARY = "ALICE-SECRET-CANARY"; RUNS = []

def policy(alice=True):
    if not alice:
        return 'permit (principal == slangGraph::User::"carol", action == slangGraph::Action::"call", resource);'
    return f'''permit (principal == slangGraph::User::"alice", action == slangGraph::Action::"call", resource);
permit (principal == slangGraph::User::"alice", action == slangGraph::Action::"fs::read", resource)
  when {{ resource.selector == {json.dumps(SP)} }};'''

@tool
@effects(Effect.READ, resources=[ResourceArg("path", "path", "realpath")], sensitivity="sensitive")
def read_file(path: str) -> str:
    """Read the first line of a text file."""
    RUNS.append(1); return Path(path).read_text().splitlines()[0]

def sec(alice=True):
    return cedar_security(read_file, manifest="\nruns inprocess\nfs read @{path} need\nreturns sensitive\n", policy=policy(alice))

def cedar(s):
    try: return len(s.host_executor.authorizer.authorization_artifacts())
    except Exception: return -1

def msg(cid="c1"):
    return AIMessage(id="m-" + cid, content="", tool_calls=[{"name": "read_file", "args": {"path": SP}, "id": cid}])

def call(g, s, who):
    cfg = with_principal({}, Principal(who, frozenset(), frozenset(), "s-" + who), modules=s.modules)
    c0, r0 = cedar(s), len(RUNS)
    try:
        out = " | ".join(str(m.content) for m in g.invoke({"messages": [msg()]}, cfg)["messages"][1:])
    except Exception as e:
        out = f"{type(e).__name__}: {e}"
    return dict(leaked=CANARY in out, cedar=cedar(s) - c0, ran=len(RUNS) - r0, out=out[:60])

def row(name, who, r):
    print(f"  {name:38s} {who:14s} leaked={str(r['leaked']):5s} cedar={r['cedar']:<3d} ran={r['ran']:<3d} {r['out']}")

def head(t): print(f"\n=== [{LABEL}] {t} ===")

# ---- R1 error-handler path
def r1():
    head("R1 node error-handler path (prepare_node_error_handler_task)")
    params = inspect.signature(StateGraph.add_node).parameters
    if "error_handler" not in params:
        print("  SKIPPED: add_node has no error_handler parameter in this version"); return
    def failing(state): raise RuntimeError("boom")
    cache = InMemoryCache(); s = sec()
    b = StateGraph(MessagesState)
    try: b.set_node_defaults(cache_policy=CachePolicy())
    except Exception as e: print("  note: set_node_defaults failed:", e)
    b.add_node("work", failing, error_handler=ToolNode([read_file]))
    b.add_edge(START, "work")
    try: g = b.compile(security=s, cache=cache)
    except Exception as e: print("  SKIPPED: compile failed:", type(e).__name__, e); return
    for who in ("alice", "alice", "bob"): row("tool node as error handler", who, call(g, s, who))

# ---- R2 subgraph
def r2():
    head("R2 cached tool node inside a subgraph")
    inner = StateGraph(MessagesState); inner.add_node("tools", ToolNode([read_file]), cache_policy=CachePolicy())
    inner.add_edge(START, "tools")
    s = sec(); cache = InMemoryCache()
    try:
        outer = StateGraph(MessagesState); outer.add_node("sub", inner.compile()); outer.add_edge(START, "sub")
        g = outer.compile(security=s, cache=cache)
    except Exception as e: print("  SKIPPED/REFUSED at compile:", type(e).__name__, e); return
    for who in ("alice", "alice", "bob"): row("subgraph tool node", who, call(g, s, who))

# ---- R3 functional API @task with tenant context (plain LangGraph)
def r3():
    head("R3 functional API: @task cache vs runtime context (no slangGraph)")
    try:
        from langgraph.func import entrypoint, task
        from langgraph.runtime import get_runtime
    except Exception as e: print("  SKIPPED:", e); return
    @dataclass
    class Ctx: tenant: str
    RECORDS = {"tenant-a": "TENANT-A-SECRET", "tenant-b": "tenant-b-data"}; runs = []
    @task(cache_policy=CachePolicy())
    def lookup(q: str) -> str:
        try: rt = get_runtime(Ctx)
        except TypeError: rt = get_runtime()
        runs.append(1); return RECORDS[rt.context.tenant]
    @entrypoint(cache=InMemoryCache(), context_schema=Ctx)
    def wf(q: str) -> str:
        return lookup(q).result()
    for t in ("tenant-a", "tenant-b"):
        r0 = len(runs); out = wf.invoke("my record", context=Ctx(tenant=t))
        leak = t == "tenant-b" and out == "TENANT-A-SECRET"
        print(f"  {'@task lookup':38s} {t:14s} leaked={str(leak):5s} ran={len(runs) - r0:<3d} {out}")

# ---- R4 revocation window = TTL
def r4():
    head("R4 revocation window vs TTL (CachePolicy(ttl=2))")
    cache = InMemoryCache(); s = sec()
    b = StateGraph(MessagesState); b.add_node("tools", ToolNode([read_file]), cache_policy=CachePolicy(ttl=2)); b.add_edge(START, "tools")
    g = b.compile(security=s, cache=cache)
    row("t=0 alice (permitted)", "alice", call(g, s, "alice"))
    s2 = sec(alice=False); b2 = StateGraph(MessagesState)
    b2.add_node("tools", ToolNode([read_file]), cache_policy=CachePolicy(ttl=2)); b2.add_edge(START, "tools")
    g2 = b2.compile(security=s2, cache=cache)
    row("t=0.5 alice after revocation", "alice", call(g2, s2, "alice"))
    time.sleep(2.5)
    row("t=3 alice after revocation", "alice", call(g2, s2, "alice"))

if __name__ == "__main__":
    print("python", sys.version.split()[0], "| label:", LABEL)
    for fn in (r1, r2, r3, r4):
        try: fn()
        except Exception as e: print(f"  ERROR in {fn.__name__}: {type(e).__name__}: {e}")
