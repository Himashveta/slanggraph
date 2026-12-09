"""Do LangGraph checkpoints expose slangGraph-authorized tool results without Cedar?

Run: cd ~/slanggraph/libs/prebuilt && uv run python ../../student/cache_audit/checkpoint_probe.py
alice (permitted) reads her secret on thread "t-alice"; then bob (never permitted) and a revoked alice
try to read that thread's state through the checkpointer. No node cache is used anywhere.
"""
import json, os, sqlite3, sys, tempfile
from pathlib import Path

from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.security import (
    Effect, HostExecutionDenied, Principal, ResourceArg, cedar_security, effects, with_principal,
)

WORK = Path(tempfile.mkdtemp(prefix="ckpt_probe_"))
SECRET = WORK / "alice_only.txt"; SECRET.write_text("ALICE-SECRET-CANARY\n")
SECRET_PATH = str(SECRET.resolve()); CANARY = "ALICE-SECRET-CANARY"
MANIFEST = "\nruns inprocess\nfs read @{path} need\nreturns sensitive\n"

def policy(alice_allowed):
    if not alice_allowed:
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
    return Path(path).read_text(encoding="utf-8").splitlines()[0]

def build(alice_allowed, saver):
    sec = cedar_security(read_file, manifest=MANIFEST, policy=policy(alice_allowed))
    b = StateGraph(MessagesState); b.add_node("tools", ToolNode([read_file])); b.add_edge(START, "tools")
    return b.compile(security=sec, checkpointer=saver), sec

def cedar(sec):
    try: return len(sec.host_executor.authorizer.authorization_artifacts())
    except Exception: return -1

def cfg(sec, who, thread):
    return with_principal({"configurable": {"thread_id": thread}},
                          Principal(who, frozenset(), frozenset(), "session-" + who), modules=sec.modules)

def attempt(label, fn, sec):
    c0 = cedar(sec)
    try:
        out = fn(); txt = repr(out); status = "returned"
    except HostExecutionDenied as e: txt, status = str(e), "denied"
    except Exception as e: txt, status = f"{type(e).__name__}: {e}", "error"
    print(f"{label:44s} {status:9s} leaked={str(CANARY in txt):5s} cedar={cedar(sec) - c0:<3d} {txt[:70]}")

def main():
    try:
        from langgraph.checkpoint.sqlite import SqliteSaver
        db = WORK / "checkpoints.sqlite"
        saver = SqliteSaver(sqlite3.connect(str(db), check_same_thread=False))
    except Exception as e:
        print("SqliteSaver unavailable, using InMemorySaver:", e)
        from langgraph.checkpoint.memory import InMemorySaver
        db, saver = None, InMemorySaver()
    g, s = build(True, saver)
    msg = AIMessage(id="m1", content="", tool_calls=[{"name": "read_file", "args": {"path": SECRET_PATH}, "id": "c1"}])
    print(f"{'step':44s} {'status':9s} {'leaked':12s} {'cedar':9s} result")
    attempt("P1 alice runs the tool on thread t-alice", lambda: g.invoke({"messages": [msg]}, cfg(s, "alice", "t-alice"))["messages"][-1].content, s)
    attempt("P2 bob: get_state(t-alice)", lambda: g.get_state(cfg(s, "bob", "t-alice")).values, s)
    attempt("P3 bob: get_state_history(t-alice)", lambda: [st.values for st in g.get_state_history(cfg(s, "bob", "t-alice"))], s)
    attempt("P4 bob: invoke(None) on t-alice", lambda: g.invoke(None, cfg(s, "bob", "t-alice")), s)
    g2, s2 = build(False, saver)   # policy reload: alice revoked, same checkpoint store
    attempt("P5 revoked alice: get_state(t-alice)", lambda: g2.get_state(cfg(s2, "alice", "t-alice")).values, s2)
    attempt("P6 bob via new graph: get_state(t-alice)", lambda: g2.get_state(cfg(s2, "bob", "t-alice")).values, s2)
    if db is not None:
        print(f"\ncheckpoint file: {db}  mode {oct(db.stat().st_mode & 0o777)}  "
              f"raw bytes contain secret: {CANARY.encode() in db.read_bytes()}")

if __name__ == "__main__":
    print("python", sys.version.split()[0])
    main()
