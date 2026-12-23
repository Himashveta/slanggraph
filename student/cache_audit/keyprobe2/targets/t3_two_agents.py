"""Deployment: two unrelated agents in one process share one cache backend. Each has a ToolNode with a different
tool that happens to be named `search`. Default CachePolicy(), no custom key."""
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy

@tool("search")
def search_internal(q: str) -> str:
    """Search the internal wiki."""
    return "INTERNAL-ONLY: payroll.xlsx"

@tool("search")
def search_public(q: str) -> str:
    """Search the public web."""
    return "public web result"

search_internal.metadata = search_public.metadata = {"cacheable": True}   # read-only tools

def builder(t):
    def build(cache):
        g = StateGraph(MessagesState)
        g.add_node("tools", ToolNode([t]), cache_policy=CachePolicy())
        g.add_edge(START, "tools")
        return g.compile(cache=cache)
    return build

def deployment():
    return dict(graphs={"internal_bot": builder(search_internal), "public_bot": builder(search_public)},
                seed={"messages": [AIMessage("", id="msg_1", tool_calls=[{"name": "search", "args": {"q": "salaries"}, "id": "call_1"}])]},
                config={"configurable": {"thread_id": "t1"}})
