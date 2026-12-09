"""Deeper look at the LangGraph node cache vs. slangGraph's Cedar authorization.

Run from libs/prebuilt:
    cd ~/slanggraph/libs/prebuilt && uv run python ../../student/cache_audit/cache_deep.py
Pass --label NAME to tag the output (e.g. "unpatched" / "patched").

Scenarios (each prints what the caller got, Cedar calls, tool executions, grants recorded):
  A  graph-wide default cache policy: the developer never puts a cache on the tool node itself
  B  denial poisoning: bob (denied) asks first; does alice then receive bob's denial?
  C  persistent SqliteCache: is the secret written to disk, and does revocation survive a restart?
  D  audit trail: does a cache hit leave any authorization grant / artifact behind?
  E  functional API (@task / @entrypoint): does it have a security hook at all?
"""
import inspect, json, os, sys, tempfile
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

LABEL = sys.argv[sys.argv.index("--label") + 1] if "--label" in sys.argv else "run"
WORK = Path(tempfile.mkdtemp(prefix="cache_deep_"))
SECRET = WORK / "alice_only.txt"
SECRET.write_text("ALICE-SECRET-CANARY\n")
SECRET_PATH = str(SECRET.resolve())
CANARY = "ALICE-SECRET-CANARY"
RUNS = []

MANIFEST = """
runs inprocess
fs read @{path} need
returns sensitive
"""


def policy(alice_allowed: bool) -> str:
    if not alice_allowed:  # revoked: alice's permits removed, only an unrelated user remains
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


def graph_default_setter():
    """Find how StateGraph accepts a graph-wide default cache policy in this version."""
    try:
        if "cache_policy" in inspect.signature(StateGraph.__init__).parameters:
            return "init"
    except (TypeError, ValueError):
        pass
    for name in dir(StateGraph):
        if name.startswith("add_") or name.startswith("_"):
            continue
        fn = getattr(StateGraph, name, None)
        if callable(fn):
            try:
                if "cache_policy" in inspect.signature(fn).parameters:
                    return name
            except (TypeError, ValueError):
                continue
    return None


def build(alice_allowed, cache, node_cache=True, graph_default=False):
    security = cedar_security(read_file, manifest=MANIFEST, policy=policy(alice_allowed))
    setter = graph_default_setter() if graph_default else None
    if graph_default and setter == "init":
        b = StateGraph(MessagesState, cache_policy=CachePolicy())
    else:
        b = StateGraph(MessagesState)
        if graph_default and setter:
            getattr(b, setter)(cache_policy=CachePolicy())
        elif graph_default:
            raise RuntimeError("no graph-wide cache_policy setter found in this LangGraph version")
    if node_cache:
        b.add_node("tools", ToolNode([read_file]), cache_policy=CachePolicy())
    else:
        b.add_node("tools", ToolNode([read_file]))
    b.add_edge(START, "tools")
    return b.compile(security=security, cache=cache), security


def counts(security):
    ex = security.host_executor
    try:
        artifacts = len(ex.authorizer.authorization_artifacts())
    except Exception:
        artifacts = -1
    try:
        grants = len(ex.authorization_grants())
    except Exception:
        grants = -1
    return artifacts, grants


def call(graph, security, who, call_id="call-1"):
    principal = Principal(who, frozenset(), frozenset(), "session-" + who)
    config = with_principal({}, principal, modules=security.modules)
    a0, g0 = counts(security)
    r0 = len(RUNS)
    msg = AIMessage(id="msg-" + call_id, content="",
                    tool_calls=[{"name": "read_file", "args": {"path": SECRET_PATH}, "id": call_id}])
    try:
        last = graph.invoke({"messages": [msg]}, config=config)["messages"][-1]
        status, txt = getattr(last, "status", "success"), str(last.content)
    except HostExecutionDenied as exc:
        status, txt = "denied", str(exc)
    a1, g1 = counts(security)
    return dict(status=status, leaked=CANARY in txt, cedar=a1 - a0, grants=g1 - g0,
                ran=len(RUNS) - r0, text=txt[:60])


def table(title, rows):
    print(f"\n=== [{LABEL}] {title} ===")
    print(f"{'step':34s} {'status':8s} {'leaked':7s} {'cedar':6s} {'grant':6s} {'ran':4s} result")
    for label, r in rows:
        print(f"{label:34s} {r['status']:8s} {str(r['leaked']):7s} {r['cedar']:<6d} {r['grants']:<6d} {r['ran']:<4d} {r['text']}")


def scenario_A():
    try:
        cache = InMemoryCache()
        g, s = build(True, cache, node_cache=False, graph_default=True)
    except Exception as exc:
        print(f"\n=== [{LABEL}] A graph-wide default cache policy === SKIPPED: {exc}")
        return
    rows = [("A1 alice (permitted)", call(g, s, "alice")),
            ("A2 bob, same request", call(g, s, "bob"))]
    g2, s2 = build(False, cache, node_cache=False, graph_default=True)
    rows.append(("A3 alice after revocation", call(g2, s2, "alice")))
    table(f"A graph-wide default cache policy (setter: {graph_default_setter()}; no cache on the tool node)", rows)


def scenario_B():
    cache = InMemoryCache()
    g, s = build(True, cache)
    rows = [("B1 bob first (should be denied)", call(g, s, "bob")),
            ("B2 alice, same request", call(g, s, "alice"))]
    table("B denial poisoning: bob asks first", rows)


def scenario_C():
    try:
        from langgraph.cache.sqlite import SqliteCache
    except Exception as exc:
        print(f"\n=== [{LABEL}] C persistent SqliteCache === SKIPPED: {exc}")
        return
    db = WORK / "node_cache.sqlite"
    cache = SqliteCache(path=str(db))
    g, s = build(True, cache)
    rows = [("C1 alice (permitted)", call(g, s, "alice"))]
    raw = db.read_bytes() if db.exists() else b""
    on_disk = CANARY.encode() in raw
    # simulate a restart: new cache object on the same file, policy now revokes alice
    cache2 = SqliteCache(path=str(db))
    g2, s2 = build(False, cache2)
    rows.append(("C2 restart + revoke, alice", call(g2, s2, "alice")))
    rows.append(("C3 restart, bob", call(g2, s2, "bob")))
    table("C persistent SqliteCache (restart = new cache object on same file)", rows)
    print(f"    secret bytes present in cache file on disk: {on_disk}  ({db}, mode {oct(db.stat().st_mode & 0o777) if db.exists() else 'n/a'})")


def scenario_D():
    cache = InMemoryCache()
    g, s = build(True, cache)
    rows = [("D1 alice, first call", call(g, s, "alice")),
            ("D2 alice, cache hit", call(g, s, "alice")),
            ("D3 bob, same request", call(g, s, "bob"))]
    table("D audit trail: grants/artifacts recorded per call", rows)


def scenario_E():
    try:
        from langgraph.func import entrypoint, task
    except Exception as exc:
        print(f"\n=== [{LABEL}] E functional API === SKIPPED: {exc}")
        return
    ep = inspect.signature(entrypoint).parameters
    tk = inspect.signature(task).parameters
    print(f"\n=== [{LABEL}] E functional API ===")
    print(f"    entrypoint(...) parameters: {sorted(ep)}")
    print(f"    task(...) parameters:       {sorted(tk)}")
    print(f"    security hook on entrypoint: {'security' in ep};  cache_policy on task: {'cache_policy' in tk}")


if __name__ == "__main__":
    print("python", sys.version.split()[0], "| label:", LABEL, "| secret:", SECRET_PATH)
    for fn in (scenario_A, scenario_B, scenario_C, scenario_D, scenario_E):
        try:
            fn()
        except Exception as exc:
            print(f"\n=== [{LABEL}] {fn.__name__} === ERROR: {type(exc).__name__}: {exc}")
