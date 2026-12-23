"""Does an id-free cache key replay a ToolMessage whose tool_call_id no longer matches the current call?
Provider-shaped check: every ToolMessage must answer a tool_call id in the AIMessage just before it."""
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy

runs = []
@tool
def lookup(q: str) -> str:
    """Look something up."""
    runs.append(q); return f"result for {q}"

lookup.metadata = {"cacheable": True}   # read-only
g = StateGraph(MessagesState)
g.add_node("tools", ToolNode([lookup]), cache_policy=CachePolicy())
g.add_edge(START, "tools")
app = g.compile(cache=InMemoryCache())

def valid(msgs):
    ai = [m for m in msgs if isinstance(m, AIMessage)][-1]
    want = {c["id"] for c in ai.tool_calls}
    got = [m.tool_call_id for m in msgs if isinstance(m, ToolMessage)]
    return all(t in want for t in got), want, got

for turn, call_id in enumerate(["call_A", "call_B", "call_C"], 1):
    out = app.invoke({"messages": [AIMessage("", tool_calls=[{"name": "lookup", "args": {"q": "x"}, "id": call_id}])]})
    ok, want, got = valid(out["messages"])
    print(f"turn {turn}: current call id {sorted(want)}  replayed/real ToolMessage id {got}  tool runs so far {len(runs)}  provider-valid={ok}")
