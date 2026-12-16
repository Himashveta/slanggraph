"""proposal_overhead: time per graph call on a cache HIT and a cache MISS, stock vs prototype."""
import importlib.metadata as md, statistics, sys, time, uuid
from langchain_core.messages import AIMessage, HumanMessage
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.types import CachePolicy

PROTO = "scope" in getattr(CachePolicy, "__dataclass_fields__", {})


def node(state): return {"messages": [AIMessage(content="ok")]}


b = StateGraph(MessagesState); b.add_node("n", node, cache_policy=CachePolicy()); b.add_edge(START, "n")
g = b.compile(cache=InMemoryCache())
cfg = {"configurable": {"assistant_id": "a1", "langgraph_auth_user_id": "alice", "tenant": "acme"}}


def bench(fresh_content, n=2000):
    ts = []
    for i in range(n):
        msg = HumanMessage(id="u", content=f"q{i}" if fresh_content else "same")
        t = time.perf_counter(); g.invoke({"messages": [msg]}, cfg); ts.append((time.perf_counter() - t) * 1e6)
    return statistics.median(ts[100:])


g.invoke({"messages": [HumanMessage(id="u", content="same")]}, cfg)
print(f"langgraph {md.version('langgraph')} {'PROTOTYPE' if PROTO else 'STOCK'}: "
      f"median per call  hit={bench(False):.0f} us   miss={bench(True):.0f} us")
