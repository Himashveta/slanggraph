"""availprobe: availability attacks on LangGraph's node cache (flood, TTL, degradation, cached failures, flush).

Run from libs/prebuilt:
    uv run python ../../student/cache_audit/availprobe.py --label unpatched
Plain LangGraph only, except F6 (needs slangGraph + cache_deep.py; skipped if unavailable).

  F1 flood      : identical-intent requests with organic ids (as an LLM produces them): hit rate, growth, amplification
  F2 ttl        : does a TTL bound the cache size, or only the lifetime of entries that are read again?
  F3 cached fail: a transient tool failure, or another user's refusal, cached and served afterwards (CPDoS-style)
  F4 degrade    : bounded LRU backend (model of Redis maxmemory allkeys-lru): victim hit rate under a flood
  F5 flush      : revoking ONE user = clear_cache(node): blast radius on everyone else; clear time vs size
  F6 fix cost   : (slangGraph v2) an unrelated policy edit flushes every user's entries
"""
import os, sys, tempfile, time, uuid
from collections import OrderedDict
from pathlib import Path

from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.cache.sqlite import SqliteCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy

LABEL = sys.argv[sys.argv.index("--label") + 1] if "--label" in sys.argv else "run"
TMP = Path(tempfile.mkdtemp(prefix="availprobe_"))
RUNS = {"n": 0}
SIZE = {"kb": 1}
FLAKY = {"down": False}


def rss_kb():
    for line in open("/proc/self/status"):
        if line.startswith("VmRSS:"): return int(line.split()[1])
    return -1


def entries(cache):
    if isinstance(cache, InMemoryCache): return sum(len(v) for v in cache._cache.values())
    return cache._conn.execute("select count(*) from cache").fetchone()[0]


def stored_bytes(cache):
    if isinstance(cache, InMemoryCache): return sum(len(r) for ns in cache._cache.values() for (_, r, _) in ns.values())
    return cache._conn.execute("select coalesce(sum(length(val)),0) from cache").fetchone()[0]


def lookup(state: MessagesState, config: RunnableConfig):
    RUNS["n"] += 1
    call = state["messages"][-1].tool_calls[0]
    if config["configurable"].get("user") not in ("alice", "bob", "carol"):
        body = "error: user not allowed"
    else:
        body = f"doc {call['args']['doc_id']}: " + "x" * (SIZE["kb"] * 1024)
    return {"messages": [ToolMessage(content=body, tool_call_id=call["id"])]}


def graph(cache, ttl=None, node=lookup):
    b = StateGraph(MessagesState)
    b.set_node_defaults(cache_policy=CachePolicy(ttl=ttl))
    b.add_node("lookup", node)
    b.add_edge(START, "lookup")
    return b.compile(cache=cache)


def req(doc="d-1", organic=True, name="lookup"):
    mid, cid = (str(uuid.uuid4()), "call_" + uuid.uuid4().hex[:24]) if organic else ("m-fixed", "call-fixed")
    return {"messages": [AIMessage(id=mid, content="", tool_calls=[{"name": name, "args": {"doc_id": doc}, "id": cid}])]}


def cfg(user): return {"configurable": {"user": user}}


def ask(g, user="alice", **kw):
    r0 = RUNS["n"]; out = g.invoke(req(**kw), cfg(user)); return out, RUNS["n"] - r0   # ran=0 -> hit


def head(t): print(f"\n=== [{LABEL}] {t} ===")


# ------------------------------------------------------------------ F1
def F1():
    head("F1 flood: 500 identical-intent requests (same user, same tool, same doc)")
    for organic in (False, True):
        for kb in (1, 64):
            SIZE["kb"] = kb; c = InMemoryCache(); g = graph(c); m0 = rss_kb(); sent = 0; hits = 0
            for _ in range(500):
                r = req(organic=organic); sent += len(repr(r))
                _, ran = ask(g, organic=organic); hits += (ran == 0)
            print(f"  ids={'organic (LLM-style)' if organic else 'fixed           '} out={kb:3d}KB  hit-rate={hits / 500:5.1%}  "
                  f"entries={entries(c):4d}  stored={stored_bytes(c) / 1e6:7.2f} MB  amplification={stored_bytes(c) / sent:7.1f}x  "
                  f"RSS +{(rss_kb() - m0) / 1024:.1f} MB")
    SIZE["kb"] = 1; c = InMemoryCache(); g = graph(c)
    for _ in range(500): ask(g, user="mallory")
    print(f"  unpermitted user 'mallory', 500 requests: entries={entries(c)} (refusals are cached too)")


# ------------------------------------------------------------------ F2
def F2():
    head("F2 does a TTL bound the size? (ttl=1 s, 300 organic requests, wait 2 s)")
    for name, c in (("InMemoryCache", InMemoryCache()), ("SqliteCache", SqliteCache(path=str(TMP / "f2.sqlite")))):
        g = graph(c, ttl=1)
        for _ in range(300): ask(g)
        before = entries(c); time.sleep(2)
        ask(g)  # traffic continues: a new organic request reads only its own key
        print(f"  {name:14s} entries before={before}  after expiry + new traffic={entries(c)}   <- expired entries are purged only when their own key is read")


# ------------------------------------------------------------------ F3
@tool
def fetch_price(doc_id: str) -> str:
    """Fetch a price from an upstream service."""
    RUNS["n"] += 1
    if FLAKY["down"]: raise RuntimeError("upstream timeout")
    return f"price for {doc_id}: 10.00"


def F3():
    head("F3 cached failures (CPDoS-style)")
    for name, c in (("InMemoryCache", InMemoryCache()), ("SqliteCache", SqliteCache(path=str(TMP / "f3.sqlite")))):
        b = StateGraph(MessagesState); b.set_node_defaults(cache_policy=CachePolicy())
        b.add_node("tools", ToolNode([fetch_price], handle_tool_errors=True)); b.add_edge(START, "tools")
        g = b.compile(cache=c)
        FLAKY["down"] = True
        r0 = RUNS["n"]; o1 = g.invoke(req(organic=False, name="fetch_price"), cfg("alice"))["messages"][-1]
        FLAKY["down"] = False
        r1 = RUNS["n"]; o2 = g.invoke(req(organic=False, name="fetch_price"), cfg("alice"))["messages"][-1]
        print(f"  {name:14s} upstream down : status={o1.status:7s} {o1.content[:45]!r}")
        print(f"  {name:14s} upstream back : status={o2.status:7s} {o2.content[:45]!r} ran={RUNS['n'] - r1}   <- failure replayed after recovery")
    c = InMemoryCache(); g = graph(c)
    o_m, _ = ask(g, user="mallory", organic=False)
    o_a, ran = ask(g, user="alice", organic=False)
    print(f"  cross-user    : mallory first -> {o_m['messages'][-1].content[:30]!r}; then alice -> {o_a['messages'][-1].content[:30]!r} ran={ran}")


# ------------------------------------------------------------------ F4
class BoundedLRU(InMemoryCache):
    """InMemoryCache with a capacity and LRU eviction: a model of Redis with maxmemory + allkeys-lru."""
    def __init__(self, capacity):
        super().__init__(); self.cap = capacity; self.order = OrderedDict()
    def get(self, keys):
        out = super().get(keys)
        for k in out: self.order.move_to_end((tuple(k[0]), k[1]))
        return out
    def set(self, pairs):
        super().set(pairs)
        for (ns, key) in pairs:
            self.order[(tuple(ns), key)] = None; self.order.move_to_end((tuple(ns), key))
        while len(self.order) > self.cap:
            (ns, key), _ = self.order.popitem(last=False)
            self._cache.get(ns, {}).pop(key, None)


def F4():
    head("F4 degradation with a bounded LRU backend (capacity 100, victim reuses 50 hot keys)")
    for rate in (0, 1, 2, 5, 10):
        c = BoundedLRU(100); g = graph(c); per_round = []
        for d in range(50): ask(g, doc=f"hot-{d}", organic=False)                   # warm the victim's working set
        for rnd in range(10):
            hits = 0
            for d in range(50):
                for _ in range(rate): ask(g, user="mallory")                          # attacker: organic busters, refused
                _, ran = ask(g, doc=f"hot-{d}", organic=False); hits += (ran == 0)
            per_round.append(hits / 50)
        steady = sum(per_round[1:]) / len(per_round[1:])
        print(f"  attacker requests per victim request = {rate:2d}  ->  victim hit rate: first round {per_round[0]:6.1%}, "
              f"steady state (rounds 2-10) {steady:6.1%}")


# ------------------------------------------------------------------ F5
def F5():
    head("F5 revoking ONE user: clear_cache blast radius and cost")
    c = InMemoryCache(); g = graph(c)
    for u in ("alice", "bob", "carol"):
        for d in range(20): ask(g, user=u, doc=f"{u}-{d}", organic=False)
    g.clear_cache(["lookup"])                                                           # the only API: per node, not per user
    hits = sum(ask(g, user=u, doc=f"{u}-{d}", organic=False)[1] == 0 for u in ("bob", "carol") for d in range(20))
    print(f"  admin revokes alice -> clear_cache(['lookup']); bob+carol hits afterwards: {hits}/40  (entries left: {entries(c)})")
    for n in (1000, 10000, 50000):
        c = SqliteCache(path=str(TMP / f"f5_{n}.sqlite")); g = graph(c)
        rows = [((("__pregel_ns_writes", "x", "lookup")), uuid.uuid4().hex) for _ in range(n)]
        c.set({(ns, k): ([("messages", [])], None) for ns, k in rows})
        t0 = time.time(); c.clear([("__pregel_ns_writes", "x", "lookup")]); dt = time.time() - t0
        print(f"  SqliteCache clear of {n:6d} flood entries: {dt * 1000:7.1f} ms   file={os.path.getsize(TMP / f'f5_{n}.sqlite') / 1e6:.1f} MB")


# ------------------------------------------------------------------ F6
def F6():
    head("F6 cost of the authorization fix: unrelated policy edit vs alice's cached entries (slangGraph)")
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent)); import cache_deep as D
        from langgraph.prebuilt.security import Principal, cedar_security, with_principal
    except Exception as e:
        print(f"  skipped: {type(e).__name__}: {e}"); return
    cache = InMemoryCache()
    def build(extra):
        sec = cedar_security(D.read_file, manifest=D.MANIFEST, policy=D.policy(True) + extra)
        b = StateGraph(MessagesState); b.set_node_defaults(cache_policy=CachePolicy())
        b.add_node("tools", ToolNode([D.read_file])); b.add_edge(START, "tools")
        return b.compile(security=sec, cache=cache), sec
    def call(g, sec):
        conf = with_principal({}, Principal("alice", frozenset(), frozenset(), "s-a"), modules=sec.modules)
        n0 = len(D.RUNS); g.invoke({"messages": [AIMessage(id="m", content="", tool_calls=[
            {"name": "read_file", "args": {"path": D.SECRET_PATH}, "id": "c"}])]}, conf); return len(D.RUNS) - n0
    g, s = build(""); call(g, s)
    print(f"  alice repeat, same policy           : ran={call(g, s)}  (0 = hit)")
    g, s = build('\npermit (principal == slangGraph::User::"dave", action == slangGraph::Action::"call", resource);')
    print(f"  after adding an unrelated user's rule: ran={call(g, s)}  (1 = every user's entries invalidated)")


if __name__ == "__main__":
    print("python", sys.version.split()[0], "| label:", LABEL)
    for f in (F1, F2, F3, F4, F5, F6):
        try: f()
        except Exception as e: print(f"\n=== [{LABEL}] {f.__name__} ERROR: {type(e).__name__}: {e}")
