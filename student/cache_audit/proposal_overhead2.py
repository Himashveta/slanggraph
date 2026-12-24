"""proposal_overhead2: median time per graph call, cache HIT and MISS, for a plain node and for a ToolNode
(where the prototype's rebinding and read-only-tool check run). Stock vs prototype; run several times."""
import importlib.metadata as md, statistics, uuid, time
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy
import langgraph.pregel._loop as L

PROTO = "rebind_tool_call_ids" in open(L.__file__).read()

@tool
def lookup(q: str) -> str:
    """Read-only lookup."""
    return f"result for {q}"
lookup.metadata = {"cacheable": True}

def plain(state): return {"messages": [AIMessage(content="ok")]}

def graph(node):
    b = StateGraph(MessagesState); b.add_node("n", node, cache_policy=CachePolicy()); b.add_edge(START, "n")
    return b.compile(cache=InMemoryCache())

cfg = {"configurable": {"assistant_id": "a1", "langgraph_auth_user_id": "alice", "tenant": "acme"}}

def bench(g, make, fresh, n=1500):
    fixed = make("fixed"); ts = []
    g.invoke(fixed, cfg)
    for _ in range(n):
        inp = make(uuid.uuid4().hex) if fresh else fixed
        t = time.perf_counter(); g.invoke(inp, cfg); ts.append(time.perf_counter() - t)
    return statistics.median(ts) * 1e6

plain_in = lambda s: {"messages": [AIMessage(content=s, id="m1")]}
tool_in = lambda s: {"messages": [AIMessage("", id="m1", tool_calls=[{"name": "lookup", "args": {"q": s}, "id": "c1"}])]}
gp, gt = graph(plain), graph(ToolNode([lookup]))
print(f"langgraph {md.version('langgraph')} {'PROTOTYPE' if PROTO else 'STOCK'}: median per call  "
      f"plain hit={bench(gp, plain_in, False):.0f} us miss={bench(gp, plain_in, True):.0f} us   "
      f"ToolNode hit={bench(gt, tool_in, False):.0f} us miss={bench(gt, tool_in, True):.0f} us")
