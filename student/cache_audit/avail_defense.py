"""avail_defense: re-run the availability attacks (availprobe F1-F4) against GuardedCache.

  A1 flood     : 500 organic requests, refused user -> entries, stored bytes (bounded?)
  A2 ttl       : ttl=1 s, 300 requests, wait 2 s, one more request -> entries left (purged?)
  A3 failures  : upstream down then back -> is the error replayed?  (and a normal result still cached?)
  A4 degrade   : victim hit rate under an attacker flood, three set-ups:
                 shared bounded cache | shared GuardedCache | one GuardedCache per user (factory-style)
Run from libs/prebuilt:  uv run python ../../student/cache_audit/avail_defense.py
"""
import sys, tempfile, time, uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guarded_cache import GuardedCache
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.cache.sqlite import SqliteCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy

RUNS, FLAKY, TMP = {"n": 0}, {"down": False}, Path(tempfile.mkdtemp(prefix="availdef_"))


def lookup(state: MessagesState, config: RunnableConfig):
    RUNS["n"] += 1
    call = state["messages"][-1].tool_calls[0]
    body = "error: user not allowed" if config["configurable"].get("user") == "mallory" else f"doc {call['args']['doc_id']}: " + "x" * 1024
    return {"messages": [ToolMessage(content=body, tool_call_id=call["id"])]}


def graph(cache, ttl=None):
    b = StateGraph(MessagesState); b.add_node("lookup", lookup, cache_policy=CachePolicy(ttl=ttl)); b.add_edge(START, "lookup")
    return b.compile(cache=cache)


def req(doc="d-1", organic=True):
    mid, cid = (str(uuid.uuid4()), "c" + uuid.uuid4().hex[:8]) if organic else ("m", "c")
    return {"messages": [AIMessage(id=mid, content="", tool_calls=[{"name": "lookup", "args": {"doc_id": doc}, "id": cid}])]}


def ask(g, user="alice", **kw):
    r0 = RUNS["n"]; g.invoke(req(**kw), {"configurable": {"user": user}}); return RUNS["n"] - r0


def entries(c):
    inner = c.inner if isinstance(c, GuardedCache) else c
    if isinstance(inner, InMemoryCache): return sum(len(v) for v in inner._cache.values())
    return inner._conn.execute("select count(*) from cache").fetchone()[0]


def A1():
    print("\n== A1 flood: 500 organic requests by a refused user ==")
    for name, c in (("InMemoryCache", InMemoryCache()), ("Guarded(max=100)", GuardedCache(InMemoryCache(), max_entries=100))):
        g = graph(c)
        for _ in range(500): ask(g, user="mallory")
        print(f"  {name:22s} entries={entries(c)}")


def A2():
    print("\n== A2 ttl=1 s: 300 requests, wait 2 s, one more request ==")
    for name, c in (("InMemoryCache", InMemoryCache()), ("Guarded(InMemory)", GuardedCache(InMemoryCache(), max_entries=10_000)),
                    ("SqliteCache", SqliteCache(path=str(TMP / "a.sqlite"))), ("Guarded(Sqlite)", GuardedCache(SqliteCache(path=str(TMP / "b.sqlite")), max_entries=10_000))):
        g = graph(c, ttl=1)
        for _ in range(300): ask(g)
        before = entries(c); time.sleep(2); ask(g)
        print(f"  {name:22s} before={before}  after={entries(c)}")


@tool
def fetch_price(doc_id: str) -> str:
    """Fetch a price from an upstream service."""
    RUNS["n"] += 1
    if FLAKY["down"]: raise RuntimeError("upstream timeout")
    return f"price for {doc_id}: 10.00"


def A3():
    print("\n== A3 cached failures: upstream down, then back ==")
    for name, c in (("InMemoryCache", InMemoryCache()), ("Guarded", GuardedCache(InMemoryCache()))):
        b = StateGraph(MessagesState); b.add_node("tools", ToolNode([fetch_price], handle_tool_errors=True), cache_policy=CachePolicy()); b.add_edge(START, "tools")
        g = b.compile(cache=c)
        inp = {"messages": [AIMessage(id="m", content="", tool_calls=[{"name": "fetch_price", "args": {"doc_id": "d"}, "id": "c"}])]}
        FLAKY["down"] = True; g.invoke(inp)
        FLAKY["down"] = False; r0 = RUNS["n"]; out = g.invoke(inp)["messages"][-1]
        r1 = RUNS["n"]; g.invoke(inp); again = RUNS["n"] - r1
        print(f"  {name:22s} after recovery: status={out.status:7s} tool ran={RUNS['n'] - r0 - again}   next call hit={'yes' if again == 0 else 'no'}")


def A4():
    print("\n== A4 victim hit rate (victim reuses 50 hot docs; attacker = refused user, organic ids) ==")
    setups = {
        "shared bounded LRU (no guard)": lambda: ("shared", GuardedCache(InMemoryCache(), max_entries=100, cache_errors=True)),
        "shared Guarded(100)": lambda: ("shared", GuardedCache(InMemoryCache(), max_entries=100)),
        "per-user Guarded(100)": lambda: ("per_user", None),
    }
    for label, make in setups.items():
        row = []
        for rate in (0, 2, 10):
            kind, c = make()
            if kind == "shared":
                g = graph(c); gv = ga = g
            else:
                gv, ga = graph(GuardedCache(InMemoryCache(), max_entries=100)), graph(GuardedCache(InMemoryCache(), max_entries=100))
            for d in range(50): ask(gv, doc=f"hot-{d}", organic=False)
            per_round = []
            for _ in range(10):
                hits = 0
                for d in range(50):
                    for _ in range(rate): ask(ga, user="mallory")
                    hits += ask(gv, doc=f"hot-{d}", organic=False) == 0
                per_round.append(hits / 50)
            row.append(f"{rate:2d}: first {per_round[0]:4.0%} steady {sum(per_round[1:]) / 9:4.0%}")
        print(f"  {label:28s} " + "   ".join(row))


if __name__ == "__main__":
    print("python", sys.version.split()[0])
    for f in (A1, A2, A3, A4):
        f()
