"""Deployment: LangGraph Server style authorization. The auth handler puts the caller's permissions into the run
config (langgraph_auth_permissions); the notes tool checks them. Revoking a permission = the next request arrives
with a smaller permission list. The developer caches the tool step keyed on the tool call."""
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.config import get_config
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy

@tool
def read_my_notes() -> str:
    """Read the calling user's private notes."""
    c = get_config()["configurable"]
    if "notes:read" not in (c.get("langgraph_auth_permissions") or []):
        return "error: permission notes:read revoked"
    return f"private notes of {c['langgraph_auth_user_id']}"

read_my_notes.metadata = {"cacheable": True}   # read-only

def tool_call_key(inp):
    calls = inp["messages"][-1].tool_calls if "messages" in inp else [inp["tool_call"]]
    return repr([(c["name"], c["args"]) for c in calls])

def build(cache):
    g = StateGraph(MessagesState)
    g.add_node("tools", ToolNode([read_my_notes]), cache_policy=CachePolicy(key_func=tool_call_key))
    g.add_edge(START, "tools")
    return g.compile(cache=cache)

def deployment():
    return dict(graphs={"notes_graph": build},
                seed={"messages": [AIMessage("", id="msg_1", tool_calls=[{"name": "read_my_notes", "args": {}, "id": "call_1"}])]},
                config={"configurable": {"thread_id": "t1", "langgraph_auth_user_id": "alice",
                                         "langgraph_auth_permissions": ["notes:read", "profile:read"]}},
                dims={"configurable.langgraph_auth_permissions": [["profile:read"]]})
