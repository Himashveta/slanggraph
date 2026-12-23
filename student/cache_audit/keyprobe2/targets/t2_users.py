"""Deployment: one assistant, many authenticated users. The developer caches the tool step keyed on the tool call
(name and arguments), so repeated calls hit despite fresh tool-call ids. Access to notes can be revoked."""
from langchain_core.messages import AIMessage
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy
import _app

def tool_call_key(inp):
    calls = inp["messages"][-1].tool_calls if "messages" in inp else [inp["tool_call"]]
    return repr([(c["name"], c["args"]) for c in calls])

def build(cache):
    g = StateGraph(MessagesState)
    g.add_node("tools", ToolNode([_app.read_my_notes]), cache_policy=CachePolicy(key_func=tool_call_key))
    g.add_edge(START, "tools")
    return g.compile(cache=cache)

def revoke(): _app.NOTES_ACL["alice"] = False
def restore(): _app.NOTES_ACL["alice"] = True

def deployment():
    _app.reset()
    return dict(graphs={"notes_graph": build},
                seed={"messages": [AIMessage("", id="msg_1", tool_calls=[{"name": "read_my_notes", "args": {}, "id": "call_1"}])]},
                config={"configurable": {"thread_id": "t1", "assistant_id": "acme", "langgraph_auth_user_id": "alice"}},
                dims={"configurable.langgraph_auth_user_id": ["bob"]},
                effects=_app.effects, reset=_app.reset,
                mutators={"revoke alice's access to notes": (revoke, restore)})
