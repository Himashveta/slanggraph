"""Control: a correct use of the cache. The cached tool's answer depends only on its arguments (a currency
conversion table that never changes), and the developer keys on the tool call. keyprobe2 should report nothing
except, at most, redundant key elements."""
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy

@tool
def convert(amount: float, currency: str) -> str:
    """Convert USD to another currency at a fixed rate table."""
    return f"{amount * {'EUR': 0.9, 'GBP': 0.8}[currency]:.2f} {currency}"

convert.metadata = {"cacheable": True}   # read-only

def tool_call_key(inp):
    calls = inp["messages"][-1].tool_calls if "messages" in inp else [inp["tool_call"]]
    return repr([(c["name"], c["args"]) for c in calls])

def build(cache):
    g = StateGraph(MessagesState)
    g.add_node("tools", ToolNode([convert]), cache_policy=CachePolicy(key_func=tool_call_key))
    g.add_edge(START, "tools")
    return g.compile(cache=cache)

def deployment():
    return dict(graphs={"fx_bot": build},
                seed={"messages": [AIMessage("", id="msg_1", tool_calls=[{"name": "convert", "args": {"amount": 10, "currency": "EUR"}, "id": "call_1"}])]},
                config={"configurable": {"thread_id": "t1", "assistant_id": "acme", "langgraph_auth_user_id": "alice"}},
                dims={"configurable.assistant_id": ["globex"], "configurable.langgraph_auth_user_id": ["bob"]})
