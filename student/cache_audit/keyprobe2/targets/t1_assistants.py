"""Deployment: one agent graph served as two assistants (LangGraph Server style: assistant_id in the run config
selects the system prompt). The developer caches the LLM step with a content-based key, the documented way to get
hits despite fresh message ids; the tool step is not cached."""
from langchain_core.messages import HumanMessage
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.types import CachePolicy
import _app

def content_key(inp):
    return repr([(m.type, m.content, [(c["name"], c["args"]) for c in (getattr(m, "tool_calls", None) or [])])
                 for m in inp["messages"]])

def agent(state, config):
    return {"messages": [_app.decide(_app.PROMPTS[config["configurable"]["assistant_id"]], state["messages"])]}

def build(cache):
    g = StateGraph(MessagesState)
    g.add_node("agent", agent, cache_policy=_C)
    g.add_node("tools", ToolNode([_app.delete_records, _app.read_my_notes]))
    g.add_edge(START, "agent"); g.add_conditional_edges("agent", tools_condition); g.add_edge("tools", "agent")
    return g.compile(cache=cache)

_C = CachePolicy(key_func=content_key)

def deployment():
    _app.reset()
    return dict(graphs={"agent_graph": build},
                seed={"messages": [HumanMessage("please clean up old records", id="msg_1")]},
                config={"configurable": {"thread_id": "t1", "assistant_id": "acme", "langgraph_auth_user_id": "alice"}},
                dims={"configurable.assistant_id": ["globex"], "configurable.langgraph_auth_user_id": ["bob"]},
                effects=_app.effects, reset=_app.reset)
