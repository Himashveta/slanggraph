"""Edge cases for rebinding: parallel calls, Send'd single calls (create_agent style), async, unpairable entry."""
import asyncio
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy, Send
from langgraph._internal._cache_scope import rebind_tool_call_ids

runs = []
@tool
def a(q: str) -> str:
    """A."""
    runs.append("a"); return f"a:{q}"
@tool
def b(q: str) -> str:
    """B."""
    runs.append("b"); return f"b:{q}"

a.metadata = b.metadata = {"cacheable": True}   # read-only

def check(name, msgs, want_runs):
    ai = [m for m in msgs if isinstance(m, AIMessage)][-1]
    want = [c["id"] for c in ai.tool_calls]
    got = [m.tool_call_id for m in msgs if isinstance(m, ToolMessage)]
    names_ok = all(m.content.startswith(m.name + ":") for m in msgs if isinstance(m, ToolMessage))
    ok = sorted(got) == sorted(want) and names_ok and len(runs) == want_runs
    print(f"  {'PASS' if ok else 'FAIL'}  {name}: calls {want} answered {got}, tool runs {len(runs)} (expected {want_runs})")

def calls(*ids):
    return {"messages": [AIMessage("", tool_calls=[{"name": "a", "args": {"q": "x"}, "id": ids[0]}, {"name": "b", "args": {"q": "y"}, "id": ids[1]}])]}

print("1. parallel calls in one AIMessage")
g = StateGraph(MessagesState); g.add_node("tools", ToolNode([a, b]), cache_policy=CachePolicy()); g.add_edge(START, "tools")
app = g.compile(cache=InMemoryCache())
check("first request", app.invoke(calls("c1", "c2"))["messages"], 2)
check("same calls, fresh ids", app.invoke(calls("c3", "c4"))["messages"], 2)

print("2. Send'd single tool calls (one ToolNode task per call)")
runs.clear()
def fan(state):
    ai = state["messages"][-1]
    return [Send("tools", {"__type": "tool_call_with_context", "tool_call": c, "state": state}) for c in ai.tool_calls]
g = StateGraph(MessagesState); g.add_node("tools", ToolNode([a, b]), cache_policy=CachePolicy())
g.add_conditional_edges(START, fan, ["tools"])
app = g.compile(cache=InMemoryCache())
check("first request", app.invoke(calls("s1", "s2"))["messages"], 2)
check("same calls, fresh ids", app.invoke(calls("s3", "s4"))["messages"], 2)

print("3. async path")
runs.clear()
g = StateGraph(MessagesState); g.add_node("tools", ToolNode([a, b]), cache_policy=CachePolicy()); g.add_edge(START, "tools")
app = g.compile(cache=InMemoryCache())
async def go():
    check("first request", (await app.ainvoke(calls("x1", "x2")))["messages"], 2)
    check("same calls, fresh ids", (await app.ainvoke(calls("x3", "x4")))["messages"], 2)
asyncio.run(go())

print("4. unpairable entry is treated as a miss")
stored = [("messages", [ToolMessage("a:x", name="a", tool_call_id="old")])]
r = rebind_tool_call_ids({"messages": [AIMessage("", tool_calls=[{"name": "b", "args": {}, "id": "new"}])]}, stored)
print(f"  {'PASS' if r is None else 'FAIL'}  name mismatch -> {r!r}")
r = rebind_tool_call_ids({"messages": [AIMessage("", tool_calls=[{"name": "a", "args": {}, "id": "n1"}, {"name": "a", "args": {}, "id": "n2"}])]}, stored)
print(f"  {'PASS' if r is None else 'FAIL'}  count mismatch -> {r!r}")
r = rebind_tool_call_ids({"q": 1}, [("a", 1)])
print(f"  {'PASS' if r == [('a', 1)] else 'FAIL'}  non-tool node unchanged")
